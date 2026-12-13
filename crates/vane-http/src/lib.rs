//! vane-http — the scoped HTTP stack.
//!
//! Contract (researched design): checks and crawlers never open sockets
//! themselves. Everything goes through [`HttpStack::send`] with a
//! [`SendPolicy`], so redirects, throttling, per-host concurrency, timeouts,
//! and traffic logging are enforced centrally and cannot be bypassed.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::{RedirectPolicy, ScanConfig};

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("connection/transport error: {0}")]
    Transport(String),
    #[error("timeout after {0:?}")]
    Timeout(Duration),
    #[error("too many redirects (>{0})")]
    TooManyRedirects(usize),
    #[error("scheme not supported: {0}")]
    UnsupportedScheme(String),
}

/// Per-send policy. The audit context derives this from the scan config;
/// individual checks cannot loosen what the task set.
#[derive(Debug, Clone)]
pub struct SendPolicy {
    pub redirect: RedirectPolicy,
    pub timeout: Duration,
    /// Max redirect hops when following.
    pub max_redirects: usize,
    pub label: String,
}

impl SendPolicy {
    pub fn from_config(cfg: &ScanConfig) -> Self {
        Self {
            redirect: cfg.execution.redirect,
            timeout: cfg.execution.request_timeout,
            max_redirects: 8,
            label: "scan".to_string(),
        }
    }
}

/// Recorded traffic for evidence and replay.
#[derive(Debug, Clone)]
pub struct LoggedExchange {
    pub exchange: HttpExchange,
    pub label: String,
    pub at: Instant,
}

#[derive(Default)]
struct TrafficLog {
    entries: Vec<LoggedExchange>,
}

/// The scoped HTTP stack.
pub struct HttpStack {
    client: Client<HttpConnector, Full<Bytes>>,
    /// Global rate limiter: minimum interval between sends.
    min_interval: Option<Duration>,
    last_send: Mutex<Option<Instant>>,
    /// Per-host concurrency permits (counting semaphore, hand-rolled to stay
    /// dependency-light; swap for tower::limit later if needed).
    host_permits: Mutex<HashMap<String, usize>>,
    per_host_concurrency: usize,
    log: Arc<Mutex<TrafficLog>>,
}

impl HttpStack {
    pub fn new(cfg: &ScanConfig) -> Self {
        Self::from_limits(
            cfg.execution.max_requests_per_second,
            cfg.execution.per_host_concurrency,
        )
    }

    pub fn from_limits(max_rps: Option<f64>, per_host_concurrency: usize) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        connector.enforce_http(false);
        let client = Client::builder(TokioExecutor::new()).build(connector);
        let min_interval = max_rps
            .filter(|r| *r > 0.0)
            .map(|r| Duration::from_secs_f64(1.0 / r));
        Self {
            client,
            min_interval,
            last_send: Mutex::new(None),
            host_permits: Mutex::new(HashMap::new()),
            per_host_concurrency: per_host_concurrency.max(1),
            log: Arc::new(Mutex::new(TrafficLog::default())),
        }
    }

    /// HTTP/1.1 only for now (http/2 feature lands in Phase 4 per roadmap).
    pub fn supports(&self, url: &url::Url) -> Result<(), SendError> {
        match url.scheme() {
            "http" => Ok(()),
            "https" => Err(SendError::UnsupportedScheme(
                "https requires rustls integration (Phase 1)".into(),
            )),
            other => Err(SendError::UnsupportedScheme(other.to_string())),
        }
    }

    fn release_host(&self, host: &str) {
        let mut permits = self.host_permits.lock().unwrap();
        if let Some(used) = permits.get_mut(host) {
            *used = used.saturating_sub(1);
        }
    }

    fn log_exchange(&self, request: &Request, response: Option<Response>, label: &str) {
        let entry = LoggedExchange {
            exchange: HttpExchange {
                request: request.clone(),
                response,
            },
            label: label.to_string(),
            at: Instant::now(),
        };
        self.log.lock().unwrap().entries.push(entry);
    }

    /// Send `request` under `policy`. Redirect handling and traffic logging
    /// are the stack's responsibility, never the caller's.
    pub async fn send(&self, request: Request, policy: &SendPolicy) -> Result<Response, SendError> {
        // Iterative redirect walk: depth is bounded by policy.max_redirects.
        let mut current = request;
        for depth in 0..=policy.max_redirects {
            if depth == policy.max_redirects {
                return Err(SendError::TooManyRedirects(policy.max_redirects));
            }
            let response = self.send_once(&current, policy).await?;

            let redirect_target = match policy.redirect {
                RedirectPolicy::Never | RedirectPolicy::AuditOnlyFirst => None,
                RedirectPolicy::Follow => redirect_location(&response, &current.url),
            };
            match redirect_target {
                Some(next_url) => current = Request::get(next_url),
                None => return Ok(response),
            }
        }
        unreachable!("loop returns via depth check")
    }

    async fn send_once(
        &self,
        request: &Request,
        policy: &SendPolicy,
    ) -> Result<Response, SendError> {
        self.supports(&request.url)?;
        let host = request
            .url
            .host_str()
            .ok_or_else(|| SendError::Transport("URL has no host".into()))?
            .to_string();

        // Reserve our politeness slots (global interval + host slot).
        self.politeness_wait(&host).await;

        let started = Instant::now();
        let result = tokio::time::timeout(policy.timeout, async {
            let raw = request.raw().clone();
            // hyper needs the absolute URI for the connector to route correctly;
            // framing headers are hyper's, everything else passes through.
            // Route by the RAW TARGET LINE, not request.url: insertion-point
            // splices change the target line only. Characters invalid in a
            // URI are percent-encoded (servers decode; existing % left alone).
            let target = request.parsed().target.clone();
            let absolute_uri = absolute_uri_from_target(&request.url, &target)?;
            let mut parts = hyper::http::Request::builder()
                .method(request.parsed().method.as_str())
                .uri(absolute_uri);
            for h in &request.parsed().headers {
                if matches!(
                    h.name.as_str(),
                    "host" | "content-length" | "connection" | "transfer-encoding"
                ) {
                    continue; // hyper owns these
                }
                parts = parts.header(&h.name, &h.value);
            }
            let body_bytes = raw.slice(request.parsed().body.start.min(raw.len())..);
            let req = parts
                .body(Full::new(body_bytes))
                .map_err(|e| SendError::Transport(e.to_string()))?;
            let resp = self.client.request(req).await;
            match resp {
                Ok(resp) => {
                    let status = resp.status();
                    let headers = resp.headers().clone();
                    let body = resp
                        .into_body()
                        .collect()
                        .await
                        .map_err(|e| SendError::Transport(e.to_string()))?
                        .to_bytes();
                    Ok::<Response, SendError>(Response::from_raw(
                        serialize_response(
                            status.as_u16(),
                            status.canonical_reason().unwrap_or(""),
                            &headers,
                            &body,
                        ),
                        ResponseMeta {
                            elapsed: Some(started.elapsed()),
                            remote_addr: None,
                        },
                    ))
                }
                Err(e) => Err(SendError::Transport(e.to_string())),
            }
        })
        .await;

        let response = match result {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                self.release_host(&host);
                self.log_exchange(request, None, &policy.label);
                return Err(e);
            }
            Err(_) => {
                self.release_host(&host);
                self.log_exchange(request, None, &policy.label);
                return Err(SendError::Timeout(policy.timeout));
            }
        };
        self.release_host(&host);
        self.log_exchange(request, Some(response.clone()), &policy.label);
        Ok(response)
    }

    async fn politeness_wait(&self, host: &str) {
        // Global interval spacing.
        if let Some(interval) = self.min_interval {
            loop {
                let wait = {
                    let mut last = self.last_send.lock().unwrap();
                    let now = Instant::now();
                    match *last {
                        Some(t) if now.duration_since(t) < interval => {
                            Some(interval - now.duration_since(t))
                        }
                        _ => {
                            *last = Some(now);
                            None
                        }
                    }
                };
                match wait {
                    None => break,
                    Some(d) => tokio::time::sleep(d).await,
                }
            }
        }
        // Per-host slot acquisition (cooperative).
        loop {
            {
                let mut permits = self.host_permits.lock().unwrap();
                let used = permits.entry(host.to_string()).or_insert(0);
                if *used < self.per_host_concurrency {
                    *used += 1;
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    }

    /// Snapshot of recorded traffic (evidence for findings and reports).
    pub fn traffic(&self) -> Vec<LoggedExchange> {
        self.log.lock().unwrap().entries.clone()
    }
}

fn redirect_location(response: &Response, base: &url::Url) -> Option<url::Url> {
    if !(300..400).contains(&response.status())
        || response.status() == 304
        || response.status() == 305
    {
        return None;
    }
    let loc = response.header("location")?;
    base.join(loc).ok()
}

/// Build the absolute URI hyper routes on: scheme://authority + target line,
/// percent-encoding bytes that are invalid in a URI (existing % sequences and
/// sub-delims like ' are preserved).
fn absolute_uri_from_target(base: &url::Url, target: &str) -> Result<String, SendError> {
    if !target.starts_with('/') {
        return Ok(target.to_string()); // absolute-form or authority-form
    }
    let host = base
        .host_str()
        .ok_or_else(|| SendError::Transport("URL has no host".into()))?;
    let authority = match base.port() {
        Some(p) => format!("{}:{p}", host),
        None => host.to_string(),
    };
    // URI-safe bytes: unreserved, reserved (gen+sub delims), and `'`.
    const URI_SAFE: &[u8] = b"%()*-._~!$&+,;=:@/?#[]'";
    let encoded: String = target
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || URI_SAFE.contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    Ok(format!("{}://{authority}{encoded}", base.scheme()))
}

fn serialize_response(
    status: u16,
    reason: &str,
    headers: &hyper::http::HeaderMap,
    body: &[u8],
) -> Bytes {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status, reason).as_bytes());
    for (name, value) in headers.iter() {
        let v = String::from_utf8_lossy(value.as_bytes());
        out.extend_from_slice(format!("{}: {}\r\n", name.as_str(), v).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    Bytes::from(out)
}

/// Adapter: HttpStack as the scoped audit I/O gate for active checks.
pub struct StackAuditHttp<'a> {
    stack: &'a HttpStack,
    policy: SendPolicy,
}

impl<'a> StackAuditHttp<'a> {
    pub fn new(stack: &'a HttpStack, policy: SendPolicy) -> Self {
        Self { stack, policy }
    }
}

impl vane_core::active::AuditHttp for StackAuditHttp<'_> {
    fn send<'b>(
        &'b self,
        request: vane_core::Request,
    ) -> std::pin::Pin<Box<dyn Future<Output = anyhow::Result<vane_core::Response>> + Send + 'b>>
    {
        let stack = self.stack;
        let policy = self.policy.clone();
        Box::pin(async move {
            stack
                .send(request, &policy)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::config::ScanConfig;

    /// Minimal one-shot HTTP/1.1 test server: reads one request, writes one response.
    async fn serve_once(
        status: u16,
        location: Option<String>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            // read until end of headers (test requests are tiny)
            let mut total = 0;
            loop {
                let n = stream.read(&mut buf[total..]).await.unwrap();
                total += n;
                if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let mut head = format!("HTTP/1.1 {} X\r\nContent-Length: 0\r\n\r\n", status);
            if let Some(loc) = location {
                head = format!(
                    "HTTP/1.1 {} X\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n",
                    status, loc
                );
            }
            stream.write_all(head.as_bytes()).await.unwrap();
        });
        (format!("http://{}:{}", addr.ip(), addr.port()), handle)
    }

    fn cfg_no_throttle() -> ScanConfig {
        let mut c = ScanConfig::default();
        c.execution.max_requests_per_second = None;
        c.execution.redirect = RedirectPolicy::Never;
        c
    }

    #[tokio::test]
    async fn sends_and_records_traffic() {
        let (url, server) = serve_once(200, None).await;
        let cfg = cfg_no_throttle();
        let stack = HttpStack::new(&cfg);
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(Request::get(url::Url::parse(&url).unwrap()), &policy)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(stack.traffic().len(), 1);
        assert!(stack.traffic()[0].exchange.response.is_some());
    }

    #[tokio::test]
    async fn follows_redirects_when_policy_allows() {
        // First server redirects to a second server that returns 200.
        let (final_url, final_server) = serve_once(200, None).await;
        let (redirect_url, redirect_server) = serve_once(302, Some(final_url.clone())).await;
        let mut cfg = cfg_no_throttle();
        cfg.execution.redirect = RedirectPolicy::Follow;
        let stack = HttpStack::new(&cfg);
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(url::Url::parse(&redirect_url).unwrap()),
                &policy,
            )
            .await
            .unwrap();
        redirect_server.await.unwrap();
        final_server.await.unwrap();
        assert_eq!(resp.status(), 200);
        // Both legs are in the traffic log.
        assert_eq!(stack.traffic().len(), 2);
    }

    #[tokio::test]
    async fn audit_only_first_does_not_follow() {
        let (final_url, _final_server) = serve_once(200, None).await;
        let (redirect_url, redirect_server) = serve_once(302, Some(final_url.clone())).await;
        let mut cfg = cfg_no_throttle();
        cfg.execution.redirect = RedirectPolicy::AuditOnlyFirst;
        let stack = HttpStack::new(&cfg);
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(url::Url::parse(&redirect_url).unwrap()),
                &policy,
            )
            .await
            .unwrap();
        redirect_server.await.unwrap();
        assert_eq!(resp.status(), 302);
    }
}
