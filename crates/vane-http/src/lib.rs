//! vane-http — the scoped HTTP stack.
//!
//! Contract (researched design): checks and crawlers never open sockets
//! themselves. Everything goes through [`HttpStack::send`] with a
//! [`SendPolicy`], so redirects, throttling, per-host concurrency, timeouts,
//! and traffic logging are enforced centrally and cannot be bypassed.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::Connect;
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vane_core::active::RawProbeOutcome;
use vane_core::config::{HttpConfig, LoginStep, TlsConfig};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::SessionConfig;
use vane_core::{RedirectPolicy, ScanConfig};

pub mod cookie;
mod gate;
mod onetime;
mod proxy;
mod raw_h2;
mod rewrite;
mod websocket;

pub use websocket::WsOutcome;

use cookie::CookieJar;
use proxy::{connect_tunnel_stream, ProxyConnector, ProxyRuntime};
use rewrite::RewriteRuntime;

#[derive(Debug, thiserror::Error)]
pub enum StackInitError {
    #[error("invalid TLS configuration: {0}")]
    TlsConfig(String),
    #[error("invalid HTTP configuration: {0}")]
    HttpConfig(String),
    #[error("invalid proxy configuration: {0}")]
    ProxyConfig(String),
    #[error("invalid rewrite configuration: {0}")]
    RewriteConfig(String),
    #[error("{role} PEM file '{path}': {detail}")]
    TlsPem {
        role: &'static str,
        path: String,
        detail: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// The connection could not be established: the request was never sent.
    #[error("connection/transport error: {0}")]
    Connect(String),
    #[error("connection/transport error: {0}")]
    Transport(String),
    /// The request could not be built (bad URI or header): nothing was sent.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// The request is addressed to a host outside the scan target: refused.
    #[error("out of scope: {0} is not the scan target")]
    OffSite(String),
    #[error("timeout after {0:?}")]
    Timeout(Duration),
    /// Still rate limited after every retry. The response says nothing about
    /// the probe, so checks must not interpret it.
    #[error("rate limited by the target (429)")]
    Throttled,
    #[error("too many redirects (>{0})")]
    TooManyRedirects(usize),
    #[error("scheme not supported: {0}")]
    UnsupportedScheme(String),
}

impl SendError {
    /// Refused before anything was sent; says nothing about the target.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::InvalidRequest(_) | Self::OffSite(_))
    }
}

/// Per-send policy. The audit context derives this from the scan config;
/// individual checks cannot loosen what the task set.
#[derive(Debug, Clone)]
pub struct SendPolicy {
    pub redirect: RedirectPolicy,
    pub timeout: Duration,
    /// Max redirect hops when following.
    pub max_redirects: usize,
    /// Follow redirects that leave the target's origin. Off for scans: a
    /// third party the target links to is not in scope.
    pub follow_off_site: bool,
    pub label: String,
}

impl SendPolicy {
    pub fn from_config(cfg: &ScanConfig) -> Self {
        Self {
            redirect: cfg.execution.redirect,
            timeout: cfg.execution.request_timeout,
            max_redirects: 8,
            follow_off_site: false,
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

/// Bounded ring of recent exchanges: memory stays flat on large scans.
#[derive(Default)]
struct TrafficLog {
    entries: std::collections::VecDeque<LoggedExchange>,
}

/// Outcome of the pre-scan login (also exposed for CLI progress).
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub authenticated: bool,
    pub login_status: Option<u16>,
    pub cookie_count: usize,
    pub message: String,
}

struct SessionRuntime {
    cfg: SessionConfig,
    login_url: url::Url,
    /// One-time codes, or what is wrong with their configuration.
    codes: Option<Result<onetime::OneTimeCodes, String>>,
}

impl SessionRuntime {
    /// Whether logging in takes a one-time code.
    fn wants_code(&self) -> bool {
        let steps = self.cfg.steps.iter().flat_map(|s| s.fields.values());
        self.cfg
            .extra_fields
            .values()
            .chain(steps)
            .any(|v| v.contains("{totp}"))
    }
}

type DirectClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;
type ProxyClient = Client<HttpsConnector<ProxyConnector>, Full<Bytes>>;

/// Parallel sessions opened for the active audit at most.
const MAX_SESSIONS: usize = 10;

/// Pages tried when looking for one that proves a login is alive, and how
/// many words only the logged-in user must see on it.
const PROOF_CANDIDATES: usize = 12;
const PROOF_WORDS: usize = 3;

/// Extra slot in which a replacement for a hung session logs in, while the
/// other requests of the old session go on.
const SPARE_SLOT: usize = MAX_SESSIONS;

/// How long a login that was just seen to hold is not checked again.
const LOGIN_CONFIRMED: Duration = Duration::from_secs(1);

tokio::task_local! {
    static SESSION_SLOT: usize;
}

/// Run `work` with every request it sends in session `slot`, so a sequence of
/// requests (token, then submit) stays in one session.
pub async fn in_session<F: Future>(slot: usize, work: F) -> F::Output {
    SESSION_SLOT.scope(slot, work).await
}

/// One client session on the target.
#[derive(Default)]
struct SessionSlot {
    cookies: Mutex<CookieJar>,
    /// Incremented after every completed login; lets concurrent callers detect
    /// that someone else already re-authenticated since their request failed.
    login_epoch: AtomicU64,
    /// When the last automatic re-login happened (login storm guard).
    last_reauth: Mutex<Option<Instant>>,
    /// When the session was last given up because a request hung in it.
    left: Mutex<Option<Instant>>,
    /// When the check page last showed that the login still holds.
    confirmed: Mutex<Option<Instant>>,
}

/// The scoped HTTP stack.
pub struct HttpStack {
    client: DirectClient,
    /// HTTP/2 prior-knowledge (h2c) cleartext client, present when enabled.
    client_h2c: Option<DirectClient>,
    /// Proxied HTTP/1.1+h2 client (forward-form HTTP, CONNECT tunnel for HTTPS).
    client_proxy: Option<ProxyClient>,
    /// Proxied h2c client: CONNECT tunnel, then HTTP/2 prior knowledge.
    client_proxy_h2c: Option<ProxyClient>,
    /// Validated proxy settings, present when `[proxy] url` is configured.
    proxy: Option<ProxyRuntime>,
    /// Compiled request/response rewrite rules, present when `[rewrite]` has
    /// at least one enabled rule.
    rewrite: Option<RewriteRuntime>,
    /// Whether cleartext h2c prior knowledge is enabled.
    http_h2c: bool,
    /// TLS client configuration shared with raw (non-hyper) HTTPS probes.
    tls_config: Arc<rustls::ClientConfig>,
    /// Global rate limiter: minimum interval between sends.
    min_interval: Option<Duration>,
    /// Earliest instant the next rate-limited send may start.
    next_send: Mutex<Option<Instant>>,
    /// Adaptive per-host concurrency gates.
    gates: Mutex<HashMap<String, Arc<gate::HostGate>>>,
    per_host_concurrency: usize,
    counters: Counters,
    log: Arc<Mutex<TrafficLog>>,
    /// Session cookies, applied to every send (crawl, passive, active, login).
    ///
    /// Many servers handle one request per session at a time (PHP locks its
    /// session file), so the audit spreads work over several sessions. Slot 0
    /// is the crawl's; see [`in_session`].
    slots: Vec<SessionSlot>,
    /// Slots in use.
    open_slots: AtomicUsize,
    /// Login configuration when a session is enabled.
    session: Option<SessionRuntime>,
    session_info: Mutex<Option<SessionInfo>>,
    /// Serialises concurrent re-authentication attempts.
    login_lock: tokio::sync::Mutex<()>,
    /// Static headers added to every request to a trusted origin.
    static_headers: Vec<(String, String)>,
    /// Origins that may receive configured credentials (static headers,
    /// session token, pre-seeded cookies) and count as on-site for
    /// redirects. Empty: the origin each request was first addressed to.
    trusted: Mutex<Vec<url::Url>>,
    /// Token captured from a JSON login response: (header name, value).
    auth_token: Mutex<Option<(String, String)>>,
    limits: BodyLimits,
}

#[derive(Default)]
struct Counters {
    answered: AtomicUsize,
    throttled: AtomicUsize,
    failed: AtomicUsize,
}

/// Requests made so far, see [`HttpStack::load`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Load {
    /// Requests answered, including throttled ones.
    pub answered: usize,
    /// Answers refusing the request for load reasons (429, 503).
    pub throttled: usize,
    /// Timeouts and connection failures.
    pub failed: usize,
    /// Requests currently allowed in flight to the asked-about server.
    pub parallel: usize,
}

/// Attempts granted to rate-limited requests unless retries are disabled.
const THROTTLE_RETRIES: u32 = 6;

/// Response handling limits.
#[derive(Debug, Clone, Copy)]
struct BodyLimits {
    max_response_bytes: usize,
    decompress: bool,
    retries: u32,
    traffic_log_limit: usize,
}

impl BodyLimits {
    fn from_config(http: &HttpConfig) -> Self {
        Self {
            max_response_bytes: http.max_response_bytes.max(1024),
            decompress: http.decompress,
            retries: http.retries,
            traffic_log_limit: http.traffic_log_limit.max(1),
        }
    }
}

impl HttpStack {
    pub fn new(cfg: &ScanConfig) -> Result<Self, StackInitError> {
        if cfg.http.h2c && !cfg.http.http2 {
            return Err(StackInitError::HttpConfig(
                "http.h2c requires http.http2 = true".into(),
            ));
        }
        let proxy = ProxyRuntime::from_config(&cfg.proxy).map_err(StackInitError::ProxyConfig)?;
        let rewrite =
            RewriteRuntime::from_config(&cfg.rewrite).map_err(StackInitError::RewriteConfig)?;
        let tls_config = build_tls_config(&cfg.tls)?;
        let mut stack = Self::with_transport_config(
            cfg.execution.max_requests_per_second,
            cfg.execution.per_host_concurrency,
            tls_config,
            &cfg.http,
            proxy,
            rewrite,
        );
        if !cfg.session.cookies.is_empty() {
            for slot in &stack.slots {
                slot.cookies
                    .lock()
                    .unwrap()
                    .set_globals(&cfg.session.cookies);
            }
        }
        if cfg.session.enabled {
            if let Some(login) = cfg
                .session
                .login_url
                .as_ref()
                .and_then(|u| url::Url::parse(u).ok())
            {
                stack.session = Some(SessionRuntime {
                    cfg: cfg.session.clone(),
                    login_url: login,
                    codes: cfg.session.totp_secret.as_ref().map(|secret| {
                        onetime::OneTimeCodes::new(
                            secret,
                            cfg.session.totp_digits,
                            cfg.session.totp_period_secs,
                        )
                    }),
                });
            }
        }
        Ok(stack)
    }

    pub fn from_limits(max_rps: Option<f64>, per_host_concurrency: usize) -> Self {
        Self::with_transport_config(
            max_rps,
            per_host_concurrency,
            default_tls_config(),
            &HttpConfig::default(),
            None,
            None,
        )
    }

    fn with_transport_config(
        max_rps: Option<f64>,
        per_host_concurrency: usize,
        tls_config: rustls::ClientConfig,
        http: &HttpConfig,
        proxy: Option<ProxyRuntime>,
        rewrite: Option<RewriteRuntime>,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        connector.set_nodelay(true);
        connector.enforce_http(false);
        let direct_https = https_connector(connector, &tls_config, http.http2);
        let client = build_client(direct_https.clone());
        let http_h2c = http.http2 && http.h2c;
        let client_h2c = http_h2c.then(|| build_h2c_client(direct_https));

        let (client_proxy, client_proxy_h2c) = match proxy.as_ref() {
            Some(proxy) => {
                let forward =
                    ProxyConnector::new(proxy.proxy_uri.clone(), proxy.auth.clone(), false);
                let client_proxy = build_client(https_connector(forward, &tls_config, http.http2));
                let client_proxy_h2c = if http_h2c {
                    let tunnel =
                        ProxyConnector::new(proxy.proxy_uri.clone(), proxy.auth.clone(), true);
                    Some(build_h2c_client(https_connector(
                        tunnel,
                        &tls_config,
                        http.http2,
                    )))
                } else {
                    None
                };
                (Some(client_proxy), client_proxy_h2c)
            }
            None => (None, None),
        };

        let min_interval = max_rps
            .filter(|r| *r > 0.0)
            .map(|r| Duration::from_secs_f64(1.0 / r));
        Self {
            client,
            client_h2c,
            client_proxy,
            client_proxy_h2c,
            proxy,
            rewrite,
            http_h2c,
            tls_config: Arc::new(tls_config),
            min_interval,
            next_send: Mutex::new(None),
            counters: Counters::default(),
            gates: Mutex::new(HashMap::new()),
            per_host_concurrency: per_host_concurrency.max(1),
            log: Arc::new(Mutex::new(TrafficLog::default())),
            slots: (0..=SPARE_SLOT).map(|_| SessionSlot::default()).collect(),
            open_slots: AtomicUsize::new(1),
            session: None,
            session_info: Mutex::new(None),
            login_lock: tokio::sync::Mutex::new(()),
            static_headers: http
                .headers
                .iter()
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect(),
            auth_token: Mutex::new(None),
            trusted: Mutex::new(Vec::new()),
            limits: BodyLimits::from_config(http),
        }
    }

    /// HTTP over `http://` and `https://` (HTTP/1.1 plus HTTP/2 via ALPN or
    /// opt-in h2c; TLS via rustls, with trust roots and protocol bounds from
    /// [`TlsConfig`]).
    pub fn supports(&self, url: &url::Url) -> Result<(), SendError> {
        match url.scheme() {
            "http" | "https" => Ok(()),
            other => Err(SendError::UnsupportedScheme(other.to_string())),
        }
    }

    /// Restrict configured credentials and redirect following to `target`
    /// (plus the configured login and session-check origins).
    pub fn trust_target(&self, target: &url::Url) {
        let mut trusted = self.trusted.lock().unwrap();
        trusted.push(target.clone());
        if let Some(session) = &self.session {
            trusted.push(session.login_url.clone());
            trusted.extend(
                session
                    .cfg
                    .check_url
                    .as_ref()
                    .and_then(|u| url::Url::parse(u).ok()),
            );
        }
    }

    /// Once bound to a target, the stack refuses every other destination, so
    /// no check or template can make the scanner contact a third party.
    fn check_scope(&self, dest: &url::Url) -> Result<(), SendError> {
        let trusted = self.trusted.lock().unwrap();
        if trusted.is_empty() || trusted.iter().any(|t| same_site(dest, t)) {
            return Ok(());
        }
        Err(SendError::OffSite(dest.host_str().unwrap_or("?").into()))
    }

    /// Whether `dest` is on-site for a request first addressed to `home`.
    fn is_trusted(&self, dest: &url::Url, home: &url::Url) -> bool {
        let trusted = self.trusted.lock().unwrap();
        if trusted.is_empty() {
            return same_site(dest, home);
        }
        trusted.iter().any(|t| same_site(dest, t))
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
        let mut log = self.log.lock().unwrap();
        while log.entries.len() >= self.limits.traffic_log_limit {
            log.entries.pop_front();
        }
        log.entries.push_back(entry);
    }

    /// Send `request` under `policy`. Redirect handling, session cookies,
    /// re-authentication, and traffic logging are the stack's responsibility,
    /// never the caller's.
    pub async fn send(&self, request: Request, policy: &SendPolicy) -> Result<Response, SendError> {
        Ok(self.send_to(request, policy).await?.0)
    }

    /// [`Self::send`], also returning the address the response came from,
    /// which differs from the request's when redirects were followed.
    pub async fn send_to(
        &self,
        request: Request,
        policy: &SendPolicy,
    ) -> Result<(Response, url::Url), SendError> {
        let mut reauthed = false;
        loop {
            let epoch = self.slot().login_epoch.load(Ordering::Relaxed);
            let started = Instant::now();
            let (response, redirected_to_login, address) =
                match self.walk_to(request.clone(), policy).await {
                    Err(e @ SendError::Timeout(_)) => {
                        self.leave_session(started, epoch).await;
                        return Err(e);
                    }
                    other => other?,
                };
            if !reauthed
                && self.session.is_some()
                && (self.looks_logged_out(&response, redirected_to_login).await
                    || (self.sent_to_login(&response, &address, policy)
                        && self.login_is_gone(epoch).await))
                && self.try_reauth(epoch).await
            {
                reauthed = true;
                continue;
            }
            return Ok((response, address));
        }
    }

    /// Continue in a new session after a request timed out. The server may
    /// still be working on it, and many (PHP by default) make every other
    /// request of the same session wait until it is done.
    ///
    /// Requests of the old session that time out later (they `started` before
    /// the change) do not trigger another one.
    async fn leave_session(&self, started: Instant, epoch: u64) {
        let slot = self.slot();
        {
            let mut left = slot.left.lock().unwrap();
            if left.is_some_and(|t| t >= started) {
                return;
            }
            // Logging in again has to be possible first.
            if self.session.as_ref().is_some_and(|r| !r.cfg.reauth) {
                return;
            }
            *left = Some(Instant::now());
        }
        if self.session.is_none() {
            slot.cookies.lock().unwrap().clear();
            slot.login_epoch.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let _guard = self.login_lock.lock().await;
        if slot.login_epoch.load(Ordering::Relaxed) != epoch || !self.may_reauth() {
            return;
        }
        // The old session stays in use until the new one works: requests sent
        // without any would only see the login page.
        let spare = &self.slots[SPARE_SLOT];
        spare.cookies.lock().unwrap().clear();
        let new = in_session(SPARE_SLOT, Box::pin(self.login())).await;
        if matches!(new, Ok(info) if info.authenticated) {
            let cookies = std::mem::take(&mut *spare.cookies.lock().unwrap());
            *slot.cookies.lock().unwrap() = cookies;
            slot.login_epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Login storm guard: a target that keeps answering "logged out" (broken
    /// session handling, lockout) is not logged in to again on every request.
    fn may_reauth(&self) -> bool {
        if !self.reauth_is_due() {
            return false;
        }
        *self.slot().last_reauth.lock().unwrap() = Some(Instant::now());
        true
    }

    /// Whether the last automatic re-login is long enough ago for another.
    fn reauth_is_due(&self) -> bool {
        let Some(runtime) = &self.session else {
            return false;
        };
        let min_gap = Duration::from_secs(runtime.cfg.reauth_min_interval_secs);
        let last = *self.slot().last_reauth.lock().unwrap();
        last.is_none_or(|t| t.elapsed() >= min_gap)
    }

    /// Whether a redirect that was not followed (attacks stop at the first
    /// answer) points to the login page. Failed logins do that by themselves.
    fn sent_to_login(&self, response: &Response, address: &url::Url, policy: &SendPolicy) -> bool {
        !matches!(policy.redirect, RedirectPolicy::Follow)
            && !self.is_login_url(address)
            && redirect_location(response, address).is_some_and(|to| self.is_login_url(&to))
    }

    /// Whether the login really ended. A test payload can cause a redirect to
    /// the login page too, so the configured `check_url` has the last word.
    async fn login_is_gone(&self, epoch: u64) -> bool {
        let _guard = self.login_lock.lock().await;
        let slot = self.slot();
        if slot.login_epoch.load(Ordering::Relaxed) != epoch {
            return true;
        }
        let confirmed = *slot.confirmed.lock().unwrap();
        if !self.reauth_is_due() || confirmed.is_some_and(|t| t.elapsed() < LOGIN_CONFIRMED) {
            return false;
        }
        if self.session_still_valid().await == Some(true) {
            *slot.confirmed.lock().unwrap() = Some(Instant::now());
            return false;
        }
        true
    }

    /// Session-expiry detection. `401`, a redirect to the login URL, or the
    /// configured logged-out indicator mean "logged out". A `403` is normally
    /// an authorization decision (WAF block, CSRF rejection, forbidden
    /// resource) and only counts when the configured `check_url` confirms the
    /// session is gone — otherwise every blocked probe would trigger a login.
    async fn looks_logged_out(&self, response: &Response, redirected_to_login: bool) -> bool {
        let Some(runtime) = &self.session else {
            return false;
        };
        if response.status() == 401 || redirected_to_login {
            return true;
        }
        if let Some(indicator) = &runtime.cfg.logged_out_indicator {
            if !indicator.is_empty() && response.body_contains(indicator.as_bytes()) {
                return true;
            }
        }
        if response.status() == 403 {
            return !self.session_still_valid().await.unwrap_or(true);
        }
        false
    }

    /// The session of the current [`in_session`] scope (slot 0 outside one).
    fn slot(&self) -> &SessionSlot {
        let open = self.open_slots.load(Ordering::Relaxed);
        let slot = SESSION_SLOT.try_with(|s| *s).unwrap_or(0);
        let usable = slot < open || slot == SPARE_SLOT;
        &self.slots[if usable { slot } else { 0 }]
    }

    /// Open parallel sessions on `target` for the active audit and return how
    /// many are usable with [`in_session`].
    ///
    /// Authenticated scans log in once per session. Some applications allow
    /// one session per user and end the first when a second begins, so it has
    /// to be shown that the first one survived: with `session.check_url`, or
    /// with one of `pages` that looks different without the login. Without
    /// either, or with a token session (which has no session state on the
    /// server to wait for), the scan stays on one.
    pub async fn open_sessions(&self, target: &url::Url, pages: &[url::Url]) -> usize {
        let wanted = MAX_SESSIONS.min(self.per_host_concurrency);
        let mut proof = None;
        if let Some(runtime) = &self.session {
            let logged_in = self.session_info().is_some_and(|info| info.authenticated);
            if !logged_in
                || runtime.cfg.token_json_path.is_some()
                // Each login would wait for a new code.
                || runtime.wants_code()
            {
                return 1;
            }
            if runtime.cfg.check_url.is_none() {
                proof = self.page_of_the_account(pages).await;
                if proof.is_none() {
                    return 1;
                }
            }
        }
        for slot in 1..wanted {
            self.open_slots.store(slot + 1, Ordering::Relaxed);
            let opened = in_session(slot, async {
                if self.session.is_some() {
                    matches!(self.login().await, Ok(info) if info.authenticated)
                } else {
                    // Receive the initial cookies before any probe is judged.
                    let policy = SendPolicy {
                        redirect: RedirectPolicy::Follow,
                        timeout: Duration::from_secs(20),
                        max_redirects: 8,
                        follow_off_site: false,
                        label: "session-open".into(),
                    };
                    self.walk(Request::get(target.clone()), &policy)
                        .await
                        .is_ok()
                }
            })
            .await;
            let first_alive = slot > 1
                || match &proof {
                    Some((page, own)) => {
                        self.words_of(page).await.is_some_and(|w| own.is_subset(&w))
                    }
                    None => {
                        self.session.is_none() || self.session_still_valid().await == Some(true)
                    }
                };
            if !opened || !first_alive {
                self.open_slots.store(slot, Ordering::Relaxed);
                if !first_alive {
                    let _ = self.login().await;
                }
                return slot;
            }
        }
        wanted.max(1)
    }

    /// One of `pages` that shows the logged-in user something nobody else
    /// sees, and the words it takes to recognise it.
    async fn page_of_the_account(&self, pages: &[url::Url]) -> Option<(url::Url, HashSet<String>)> {
        for page in pages.iter().take(PROOF_CANDIDATES) {
            let (Some(mut own), Some(again)) =
                (self.words_of(page).await, self.words_of(page).await)
            else {
                continue;
            };
            self.slots[SPARE_SLOT].cookies.lock().unwrap().clear();
            // Refused without a login: everything on the page is the user's.
            let public = in_session(SPARE_SLOT, self.words_of(page))
                .await
                .unwrap_or_default();
            own.retain(|w| again.contains(w) && !public.contains(w));
            if own.len() >= PROOF_WORDS {
                return Some((page.clone(), own));
            }
        }
        None
    }

    /// Words of the page at `url`, or `None` if it is refused or fails.
    async fn words_of(&self, url: &url::Url) -> Option<HashSet<String>> {
        let policy = SendPolicy {
            redirect: RedirectPolicy::Follow,
            timeout: Duration::from_secs(20),
            max_redirects: 8,
            follow_off_site: false,
            label: "session-check".into(),
        };
        let (response, _) = self.walk(Request::get(url.clone()), &policy).await.ok()?;
        if response.status() >= 400 {
            return None;
        }
        let text = String::from_utf8_lossy(response.body()).into_owned();
        let words = text.split(|c: char| !c.is_alphanumeric());
        // Longer ones with digits are tokens that change with the session.
        let stable = |w: &&str| w.len() > 1 && !(w.len() > 5 && w.contains(char::is_numeric));
        Some(words.filter(stable).map(str::to_lowercase).collect())
    }

    /// Probe the configured `check_url`. `None` when no check URL is set.
    async fn session_still_valid(&self) -> Option<bool> {
        let runtime = self.session.as_ref()?;
        let url = runtime.cfg.check_url.as_ref()?;
        let url = url::Url::parse(url).ok()?;
        let policy = SendPolicy {
            redirect: RedirectPolicy::Follow,
            timeout: Duration::from_secs(20),
            max_redirects: 8,
            follow_off_site: true,
            label: "session-check".into(),
        };
        let (resp, to_login) = self.walk(Request::get(url), &policy).await.ok()?;
        if to_login || resp.status() == 401 || resp.status() == 403 {
            return Some(false);
        }
        if let Some(out) = &runtime.cfg.logged_out_indicator {
            if !out.is_empty() && resp.body_contains(out.as_bytes()) {
                return Some(false);
            }
        }
        if let Some(ok) = &runtime.cfg.success_indicator {
            return Some(resp.body_contains(ok.as_bytes()));
        }
        Some(true)
    }

    /// Follow redirects for one request. Returns the final response and whether
    /// any hop redirected to the login URL (a session-expiry signal).
    async fn walk(
        &self,
        request: Request,
        policy: &SendPolicy,
    ) -> Result<(Response, bool), SendError> {
        let (response, to_login, _) = self.walk_to(request, policy).await?;
        Ok((response, to_login))
    }

    /// [`Self::walk`], also returning the address of the final response.
    async fn walk_to(
        &self,
        request: Request,
        policy: &SendPolicy,
    ) -> Result<(Response, bool, url::Url), SendError> {
        let home = request.url.clone();
        let mut current = request;
        let mut login_redirect = false;
        for depth in 0..=policy.max_redirects {
            if depth == policy.max_redirects {
                return Err(SendError::TooManyRedirects(policy.max_redirects));
            }
            let response = self.send_with_retry(&current, policy, &home).await?;

            let redirect_target = match policy.redirect {
                RedirectPolicy::Never | RedirectPolicy::AuditOnlyFirst => None,
                RedirectPolicy::Follow => redirect_location(&response, &current.url),
            };
            match redirect_target {
                Some(next_url) => {
                    if self.is_login_url(&next_url) {
                        login_redirect = true;
                    }
                    if !policy.follow_off_site && !self.is_trusted(&next_url, &home) {
                        return Ok((response, login_redirect, current.url));
                    }
                    current = Request::get(next_url);
                }
                None => return Ok((response, login_redirect, current.url)),
            }
        }
        unreachable!("loop returns via depth check")
    }

    /// Password of the account the stack logs in with.
    pub fn account_password(&self) -> Option<&str> {
        self.session.as_ref()?.cfg.password.as_deref()
    }

    /// True when the stack was configured with a login.
    pub fn session_enabled(&self) -> bool {
        self.session.is_some()
    }

    pub fn session_info(&self) -> Option<SessionInfo> {
        self.session_info.lock().unwrap().clone()
    }

    /// Token captured from a JSON login response, without its prefix.
    pub fn session_token(&self) -> Option<String> {
        let runtime = self.session.as_ref()?;
        let (_, value) = self.auth_token.lock().unwrap().clone()?;
        Some(
            value
                .strip_prefix(runtime.cfg.token_prefix.as_str())
                .unwrap_or(&value)
                .to_string(),
        )
    }

    /// The current session: its number, and how often it has logged in.
    pub fn session_state(&self) -> (usize, u64) {
        let open = self.open_slots.load(Ordering::Relaxed);
        let slot = SESSION_SLOT.try_with(|s| *s).unwrap_or(0);
        let slot = if slot < open { slot } else { 0 };
        (slot, self.slots[slot].login_epoch.load(Ordering::Relaxed))
    }

    /// Cookies the session sends to `url`.
    pub fn cookies_for(&self, url: &url::Url) -> Vec<(String, String)> {
        let header = self
            .slot()
            .cookies
            .lock()
            .unwrap()
            .apply(url, None, true, &[]);
        header
            .unwrap_or_default()
            .split("; ")
            .filter_map(|c| c.split_once('='))
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    /// Cookie names currently held (never values).
    pub fn cookie_names(&self) -> Vec<String> {
        self.slot().cookies.lock().unwrap().names()
    }

    /// Perform the configured login and store the resulting cookies.
    pub async fn login(&self) -> Result<SessionInfo, SendError> {
        let Some(runtime) = &self.session else {
            return Ok(SessionInfo {
                authenticated: false,
                login_status: None,
                cookie_count: self.slot().cookies.lock().unwrap().len(),
                message: "no login configured".into(),
            });
        };
        let policy = SendPolicy {
            redirect: RedirectPolicy::Follow,
            timeout: Duration::from_secs(20),
            max_redirects: 8,
            follow_off_site: true,
            label: "session-login".into(),
        };
        let failed = |status: Option<u16>, message: String| SessionInfo {
            authenticated: false,
            login_status: status,
            cookie_count: self.slot().cookies.lock().unwrap().len(),
            message,
        };
        // Everything the configured values may refer to.
        let mut values = vec![
            (
                "{username}",
                runtime.cfg.username.clone().unwrap_or_default(),
            ),
            (
                "{password}",
                runtime.cfg.password.clone().unwrap_or_default(),
            ),
        ];
        let wants_code = runtime.wants_code();
        match &runtime.codes {
            Some(Ok(codes)) if wants_code => values.push(("{totp}", codes.next().await)),
            Some(Err(problem)) => return Ok(self.record_login(failed(None, problem.clone()))),
            None if wants_code => {
                let message = "{totp} is used but session.totp_secret is not set";
                return Ok(self.record_login(failed(None, message.into())));
            }
            _ => {}
        }

        // Pre-login fetch: collect the login form's hidden fields (CSRF
        // tokens, view state, nonces) and any pre-session cookies, and post
        // to the form's own action when it has one.
        let mut prefill = LoginForm::default();
        let is_post = !runtime.cfg.login_method.trim().eq_ignore_ascii_case("GET");
        if runtime.cfg.fetch_login_form && is_post {
            let get = SendPolicy {
                label: "session-login-form".into(),
                ..policy.clone()
            };
            if let Ok((page, _)) = self
                .walk(Request::get(runtime.login_url.clone()), &get)
                .await
            {
                if page.status() < 400 {
                    prefill = extract_login_form(
                        &String::from_utf8_lossy(page.body()),
                        &runtime.login_url,
                        &runtime.cfg.password_field,
                    );
                }
            }
        }
        let request = build_login_request(&runtime.cfg, &runtime.login_url, &prefill, &values)?;
        let (mut response, _, mut page_url) = self.walk_to(request, &policy).await?;
        let mut token_ok = self.capture_token(&runtime.cfg, &response);

        for (i, step) in runtime.cfg.steps.iter().enumerate() {
            if let Some(token) = self.session_token() {
                values.retain(|(name, _)| *name != "{token}");
                values.push(("{token}", token));
            }
            let request = match build_step(step, &runtime.login_url, &page_url, &response, &values)
            {
                Ok(request) => request,
                Err(problem) => {
                    let message = format!("login step {}: {problem}", i + 1);
                    return Ok(self.record_login(failed(Some(response.status()), message)));
                }
            };
            (response, _, page_url) = self.walk_to(request, &policy).await?;
            token_ok |= self.capture_token(&runtime.cfg, &response);
            let expected = step
                .expect
                .as_ref()
                .is_none_or(|text| response.body_contains(text.as_bytes()));
            if response.status() >= 400 || !expected {
                let message = format!(
                    "login step {} did not succeed (status {})",
                    i + 1,
                    response.status()
                );
                return Ok(self.record_login(failed(Some(response.status()), message)));
            }
        }
        let status = response.status();
        let token_ok = token_ok || runtime.cfg.token_json_path.is_none();

        let status_ok = runtime
            .cfg
            .success_status
            .map(|expected| expected == status)
            .unwrap_or(status < 400);
        let indicator_ok = runtime
            .cfg
            .success_indicator
            .as_ref()
            .map(|needle| response.body_contains(needle.as_bytes()))
            .unwrap_or(true);
        let authenticated = status_ok && indicator_ok && token_ok;

        let cookie_count = self.slot().cookies.lock().unwrap().len();
        let message = if authenticated {
            format!("login succeeded (status {status}, {cookie_count} cookie(s))")
        } else {
            format!("login did not authenticate (status {status})")
        };
        let info = SessionInfo {
            authenticated,
            login_status: Some(status),
            cookie_count,
            message,
        };
        Ok(self.record_login(info))
    }

    fn record_login(&self, info: SessionInfo) -> SessionInfo {
        *self.session_info.lock().unwrap() = Some(info.clone());
        if info.authenticated {
            self.slot().login_epoch.fetch_add(1, Ordering::Relaxed);
        }
        info
    }

    /// Keep the token of a JSON login response, if this is one.
    fn capture_token(&self, cfg: &SessionConfig, response: &Response) -> bool {
        let token = cfg
            .token_json_path
            .as_deref()
            .and_then(|path| json_token(response.body(), path));
        let Some(token) = token else {
            return false;
        };
        *self.auth_token.lock().unwrap() = Some((
            cfg.token_header.clone(),
            format!("{}{}", cfg.token_prefix, token),
        ));
        true
    }

    /// Re-login after an unauthenticated response. Concurrent callers share a
    /// single login: if the epoch moved since `epoch_before`, another task has
    /// already re-authenticated and this caller can simply retry.
    async fn try_reauth(&self, epoch_before: u64) -> bool {
        let Some(runtime) = &self.session else {
            return false;
        };
        if !runtime.cfg.reauth {
            return false;
        }
        let _guard = self.login_lock.lock().await;
        if self.slot().login_epoch.load(Ordering::Relaxed) != epoch_before {
            return true;
        }
        if !self.may_reauth() {
            return false;
        }
        matches!(self.login().await, Ok(info) if info.authenticated)
    }

    fn is_login_url(&self, candidate: &url::Url) -> bool {
        self.session.as_ref().is_some_and(|runtime| {
            runtime.login_url.host_str() == candidate.host_str()
                && runtime.login_url.path() == candidate.path()
        })
    }

    /// [`Self::send_once`] with retries and exponential backoff (250 ms,
    /// 500 ms, …), honouring a `Retry-After` delay of up to 30 s.
    ///
    /// A request that may already have been processed is only repeated when
    /// its method is safe: re-sending a `POST` after a timeout could submit an
    /// order or a message twice. Requests that provably were not processed
    /// (connection never established, `429`) are retried for every method.
    /// Timeouts are not retried: what took the server that long once will take
    /// it again, while occupying one of its workers.
    /// Rate limiting gets extra attempts: the adaptive gate is slowing down
    /// meanwhile, and giving up would silently skip a check.
    async fn send_with_retry(
        &self,
        request: &Request,
        policy: &SendPolicy,
        home: &url::Url,
    ) -> Result<Response, SendError> {
        let method = request.parsed().method.to_ascii_uppercase();
        let safe = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
        let mut attempt = 0u32;
        loop {
            let result = self.send_once(request, policy, home).await;
            let retryable = match &result {
                Err(SendError::Connect(_)) => true,
                Err(SendError::Transport(_)) => safe,
                Ok(resp) => resp.status() == 429 || (safe && resp.status() == 503),
                Err(_) => false,
            };
            let throttled = matches!(&result, Ok(resp) if resp.status() == 429);
            let retries = if throttled && self.limits.retries > 0 {
                self.limits.retries.max(THROTTLE_RETRIES)
            } else {
                self.limits.retries
            };
            if !retryable || attempt >= retries {
                return result;
            }
            let backoff = Duration::from_millis(250u64 << attempt.min(6));
            let wait = match &result {
                Ok(resp) => retry_after(resp).unwrap_or(backoff),
                Err(_) => backoff,
            };
            tokio::time::sleep(wait.min(Duration::from_secs(30))).await;
            attempt += 1;
        }
    }

    async fn send_once(
        &self,
        request: &Request,
        policy: &SendPolicy,
        home: &url::Url,
    ) -> Result<Response, SendError> {
        self.supports(&request.url)?;
        // Request rewrite rules run before hyper builds the outbound message;
        // the rewritten request is what goes on the wire and into the traffic
        // log. `walk` keeps the original URL for redirect/cookie resolution.
        let rewritten_request = self
            .rewrite
            .as_ref()
            .map(|runtime| runtime.rewrite_request(request));
        let request = rewritten_request.as_ref().unwrap_or(request);
        if request.url.host_str().is_none() {
            return Err(SendError::InvalidRequest("URL has no host".into()));
        }
        if !policy.follow_off_site {
            self.check_scope(&request.url)?;
        }

        // Host slot, then rate slot; the permit is held until the response
        // body has been read.
        // A login that replaces a hung session goes first: the requests waiting
        // here still belong to that session and would each hang as well.
        let first_in_line = SESSION_SLOT.try_with(|s| *s) == Ok(SPARE_SLOT);
        let gate = match first_in_line {
            true => gate::HostGate::new(1),
            false => self.gate(&request.url),
        };
        let permit = gate.acquire().await;
        self.rate_wait().await;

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
            let uri: hyper::Uri = absolute_uri
                .parse()
                .map_err(|e| SendError::InvalidRequest(format!("URI '{absolute_uri}': {e}")))?;
            let proxied = self
                .proxy
                .as_ref()
                .is_some_and(|proxy| proxy.should_proxy(&uri));
            let is_http = request.url.scheme() == "http";
            // Forward-proxied plain HTTP uses absolute-form; CONNECT tunnels
            // (HTTPS and h2c) carry proxy auth in the CONNECT handshake only,
            // never in the tunneled destination request.
            let proxy_auth = if proxied && is_http && !self.http_h2c {
                self.proxy.as_ref().and_then(|proxy| proxy.auth.as_ref())
            } else {
                None
            };
            // Judge trust on the URL actually connected to: an absolute-form
            // request target can point away from `request.url`.
            let dest = url::Url::parse(&absolute_uri).unwrap_or_else(|_| request.url.clone());
            let trusted = self.is_trusted(&dest, home);
            // An absolute-form target naming another host asks *this* server
            // to act as a proxy for it. Connect to the server under test and
            // send the target as written; never contact the named host.
            let as_proxy = if !target.starts_with('/') && !same_site(&dest, &request.url) {
                if dest.scheme() != "http" || request.url.scheme() != "http" || self.proxy.is_some()
                {
                    return Err(SendError::InvalidRequest(format!(
                        "absolute-form target '{target}' can only be sent directly over http"
                    )));
                }
                let origin = request.url[..url::Position::BeforePath]
                    .parse()
                    .map_err(|e| SendError::InvalidRequest(format!("target origin: {e}")))?;
                let connector = ProxyConnector::new(origin, None, false);
                Some(build_client(https_connector(
                    connector,
                    &self.tls_config,
                    false,
                )))
            } else {
                None
            };
            let cookie_header = self.slot().cookies.lock().unwrap().apply(
                &dest,
                request.header("cookie"),
                trusted,
                request.tampered_cookies(),
            );
            let mut parts = hyper::http::Request::builder()
                .method(request.parsed().method.as_str())
                .uri(uri);
            for h in &request.parsed().headers {
                if matches!(
                    h.name.as_str(),
                    "host" | "content-length" | "connection" | "transfer-encoding" | "cookie"
                ) {
                    continue; // hyper owns framing; the jar owns cookies
                }
                if proxy_auth.is_some() && h.name.as_str() == "proxy-authorization" {
                    continue; // configured proxy credentials take precedence
                }
                parts = parts.header(&h.name, &h.value);
            }
            if let Some(cookie) = &cookie_header {
                parts = parts.header("cookie", cookie);
            }
            // Session token, static headers, and content negotiation are
            // only added when the request does not carry its own value, so
            // probes that deliberately set these headers are never altered.
            let has = |name: &str| request.header(name).is_some();
            if let Some((name, value)) = self.auth_token.lock().unwrap().clone() {
                if trusted && !has(&name) {
                    parts = parts.header(name.as_str(), value.as_str());
                }
            }
            for (name, value) in &self.static_headers {
                if trusted && !has(name) {
                    parts = parts.header(name.as_str(), value.as_str());
                }
            }
            if self.limits.decompress && !has("accept-encoding") {
                parts = parts.header("accept-encoding", "gzip, deflate, br");
            }
            if let Some(auth) = proxy_auth {
                parts = parts.header("proxy-authorization", auth);
            }
            let body_bytes = raw.slice(request.parsed().body.start.min(raw.len())..);
            let req = parts
                .body(Full::new(body_bytes))
                .map_err(|e| SendError::InvalidRequest(e.to_string()))?;
            let resp = if let Some(client) = &as_proxy {
                client.request(req).await
            } else if proxied {
                if is_http {
                    if self.http_h2c {
                        self.client_proxy_h2c
                            .as_ref()
                            .expect("proxied h2c client built with proxy runtime")
                            .request(req)
                            .await
                    } else {
                        self.client_proxy
                            .as_ref()
                            .expect("proxy client built with proxy runtime")
                            .request(req)
                            .await
                    }
                } else {
                    self.client_proxy
                        .as_ref()
                        .expect("proxy client built with proxy runtime")
                        .request(req)
                        .await
                }
            } else if is_http {
                self.client_h2c
                    .as_ref()
                    .unwrap_or(&self.client)
                    .request(req)
                    .await
            } else {
                self.client.request(req).await
            };
            match resp {
                Ok(resp) => {
                    if proxied && resp.status().as_u16() == 407 {
                        return Err(SendError::Transport(
                            "proxy error: proxy authentication required (407)".into(),
                        ));
                    }
                    let status = resp.status();
                    let mut headers = resp.headers().clone();
                    let limit = self.limits.max_response_bytes;
                    let mut body_in = resp.into_body();
                    let mut raw_body: Vec<u8> = Vec::new();
                    let mut truncated = false;
                    while let Some(frame) = body_in.frame().await {
                        let frame = frame.map_err(|e| SendError::Transport(error_chain(&e)))?;
                        if let Ok(data) = frame.into_data() {
                            let room = limit.saturating_sub(raw_body.len());
                            if data.len() > room {
                                raw_body.extend_from_slice(&data[..room]);
                                truncated = true;
                                break; // stop reading: the rest is discarded
                            }
                            raw_body.extend_from_slice(&data);
                        }
                    }
                    let body = finish_body(&mut headers, raw_body, truncated, &self.limits);
                    let response = Response::from_raw(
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
                    );
                    // Response rewrite rules run before redirect/cookie
                    // handling, traffic logging, and checks see the response.
                    Ok::<Response, SendError>(match &self.rewrite {
                        Some(runtime) => runtime.rewrite_response(&response),
                        None => response,
                    })
                }
                Err(e) if e.is_connect() => Err(SendError::Connect(error_chain(&e))),
                Err(e) => Err(SendError::Transport(error_chain(&e))),
            }
        })
        .await;

        let response = match result {
            Ok(Ok(resp)) => {
                self.counters.answered.fetch_add(1, Ordering::Relaxed);
                if matches!(resp.status(), 429 | 503) {
                    self.counters.throttled.fetch_add(1, Ordering::Relaxed);
                    if resp.status() == 429 {
                        permit.refused();
                    } else {
                        permit.overloaded();
                    }
                } else {
                    permit.succeeded();
                }
                resp
            }
            Ok(Err(e)) => {
                if matches!(e, SendError::Connect(_) | SendError::Transport(_)) {
                    self.counters.failed.fetch_add(1, Ordering::Relaxed);
                    permit.overloaded();
                }
                self.log_exchange(request, None, &policy.label);
                return Err(e);
            }
            Err(_) => {
                self.counters.failed.fetch_add(1, Ordering::Relaxed);
                permit.overloaded();
                self.log_exchange(request, None, &policy.label);
                return Err(SendError::Timeout(policy.timeout));
            }
        };
        // Store session cookies before logging: every hop (including login and
        // redirect legs) contributes its Set-Cookie to the jar. They belong to
        // the address asked for: a request that asks the server for a page of
        // another host carries no cookies, and the new session it is given
        // must not replace the scan's own.
        {
            let asked = absolute_uri_from_target(&request.url, &request.parsed().target)
                .ok()
                .and_then(|uri| url::Url::parse(&uri).ok());
            let asked = asked.as_ref().unwrap_or(&request.url);
            let mut jar = self.slot().cookies.lock().unwrap();
            for set_cookie in response.headers_all("set-cookie") {
                // Do not let the answer to a test payload change the session.
                let name = set_cookie.split('=').next().unwrap_or("").trim();
                if request.tampered_cookies().iter().any(|t| t == name) {
                    continue;
                }
                jar.store_set_cookie(asked, set_cookie);
            }
        }
        self.log_exchange(request, Some(response.clone()), &policy.label);
        Ok(response)
    }

    /// Requests made so far, and how many `dest`'s server is trusted with at
    /// a time right now.
    pub fn load(&self, dest: &url::Url) -> Load {
        let count = |c: &AtomicUsize| c.load(Ordering::Relaxed);
        Load {
            answered: count(&self.counters.answered),
            throttled: count(&self.counters.throttled),
            failed: count(&self.counters.failed),
            parallel: self.gate(dest).limit().max(1),
        }
    }

    /// The gate of `dest`'s server. Ports are separate servers: a refused
    /// connection to a closed port says nothing about the scanned one.
    fn gate(&self, dest: &url::Url) -> Arc<gate::HostGate> {
        let key = format!(
            "{}:{}",
            dest.host_str().unwrap_or("").to_ascii_lowercase(),
            dest.port_or_known_default().unwrap_or(0)
        );
        let mut gates = self.gates.lock().unwrap();
        Arc::clone(
            gates
                .entry(key)
                .or_insert_with(|| gate::HostGate::new(self.per_host_concurrency)),
        )
    }

    /// Wait for this send's slot under the global rate cap (if any). Slots
    /// are reserved up front, so concurrent callers are spaced exactly.
    async fn rate_wait(&self) {
        let Some(interval) = self.min_interval else {
            return;
        };
        let at = {
            let mut next = self.next_send.lock().unwrap();
            let now = Instant::now();
            let at = next.map_or(now, |t| t.max(now));
            *next = Some(at + interval);
            at
        };
        tokio::time::sleep_until(at.into()).await;
    }

    /// Send raw request bytes over a fresh TCP connection to `url` and read
    /// HTTP responses until one completes (plus a short idle grace for extra
    /// pipelined/smuggled responses), EOF, or `timeout`. Used by smuggling /
    /// desync checks that must control framing bytes directly; the same global
    /// rate limit and per-host slot as `send` are acquired for the exchange.
    pub async fn send_raw(
        &self,
        url: &url::Url,
        payload: &[u8],
        read_timeout: Duration,
    ) -> Result<RawProbeOutcome, SendError> {
        let (host, port, secure, proxy) = self.raw_route(url)?;
        let permit = self.gate(url).acquire().await;
        self.rate_wait().await;
        let outcome = self
            .send_raw_inner(&host, port, secure, payload, read_timeout, proxy)
            .await;
        drop(permit);
        outcome
    }

    /// Connect to `host`, through the proxy if there is one, and start TLS for
    /// `secure`. `alpn` replaces the protocols offered; the one the server
    /// chose is returned.
    async fn open_raw(
        &self,
        host: &str,
        port: u16,
        secure: bool,
        read_timeout: Duration,
        proxy: Option<&ProxyRuntime>,
        alpn: Option<&[u8]>,
    ) -> Result<(Box<dyn RawStream>, Option<Vec<u8>>), SendError> {
        let plain: Box<dyn RawStream> = match proxy {
            Some(proxy) => Box::new(
                connect_tunnel_stream(
                    &proxy.proxy_uri,
                    proxy.auth.as_ref(),
                    host,
                    port,
                    read_timeout,
                )
                .await
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::TimedOut {
                        SendError::Timeout(read_timeout)
                    } else {
                        SendError::Transport(e.to_string())
                    }
                })?,
            ),
            None => Box::new(
                tokio::time::timeout(read_timeout, tokio::net::TcpStream::connect((host, port)))
                    .await
                    .map_err(|_| SendError::Timeout(read_timeout))?
                    .map_err(|e| SendError::Transport(e.to_string()))?,
            ),
        };
        if !secure {
            return Ok((plain, None));
        }
        let config = match alpn {
            Some(protocol) => {
                let mut config = (*self.tls_config).clone();
                config.alpn_protocols = vec![protocol.to_vec()];
                Arc::new(config)
            }
            None => Arc::clone(&self.tls_config),
        };
        let stream = tls_handshake(&config, host, plain, read_timeout).await?;
        let chosen = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok((Box::new(stream), chosen))
    }

    /// Host, port, whether TLS is used, and the proxy, for a raw connection.
    fn raw_route(
        &self,
        url: &url::Url,
    ) -> Result<(String, u16, bool, Option<&ProxyRuntime>), SendError> {
        self.supports(url)?;
        self.check_scope(url)?;
        let secure = url.scheme() == "https";
        let host = url
            .host_str()
            .ok_or_else(|| SendError::Transport("URL has no host".into()))?
            .to_string();
        let port = url
            .port_or_known_default()
            .unwrap_or(if secure { 443 } else { 80 });
        let proxy = match self.proxy.as_ref() {
            Some(proxy) => {
                let uri: hyper::Uri = url.as_str().parse().map_err(|e| {
                    SendError::Transport(format!("invalid URL for proxy routing '{url}': {e}"))
                })?;
                proxy.should_proxy(&uri).then_some(proxy)
            }
            None => None,
        };
        Ok((host, port, secure, proxy))
    }

    async fn send_raw_inner(
        &self,
        host: &str,
        port: u16,
        secure: bool,
        payload: &[u8],
        read_timeout: Duration,
        proxy: Option<&ProxyRuntime>,
    ) -> Result<RawProbeOutcome, SendError> {
        let (mut stream, _) = self
            .open_raw(host, port, secure, read_timeout, proxy, None)
            .await?;
        tokio::time::timeout(read_timeout, stream.write_all(payload))
            .await
            .map_err(|_| SendError::Timeout(read_timeout))?
            .map_err(|e| SendError::Transport(e.to_string()))?;
        let sent_at = Instant::now();
        let deadline = sent_at + read_timeout;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut first_byte_elapsed = None;
        let mut deadline_hit = false;
        loop {
            let statuses = parse_raw_statuses(&buf);
            let now = Instant::now();
            if now >= deadline {
                deadline_hit = statuses.is_empty();
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let waiting_for_more = !statuses.is_empty();
            let wait = if waiting_for_more {
                remaining.min(Duration::from_millis(100))
            } else {
                remaining
            };
            if wait.is_zero() {
                deadline_hit = statuses.is_empty();
                break;
            }
            match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if first_byte_elapsed.is_none() {
                        first_byte_elapsed = Some(sent_at.elapsed());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 64 * 1024 {
                        break;
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if !waiting_for_more {
                        deadline_hit = true;
                    }
                    break;
                }
            }
        }
        let statuses = parse_raw_statuses(&buf);
        Ok(RawProbeOutcome {
            timed_out: deadline_hit && statuses.is_empty(),
            statuses,
            raw: buf,
            first_byte_elapsed,
            elapsed: sent_at.elapsed(),
        })
    }

    /// Snapshot of recorded traffic (evidence for findings and reports).
    pub fn traffic(&self) -> Vec<LoggedExchange> {
        self.log.lock().unwrap().entries.iter().cloned().collect()
    }
}

async fn tls_handshake<S>(
    tls_config: &Arc<rustls::ClientConfig>,
    host: &str,
    stream: S,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>, SendError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let name = host.trim_start_matches('[').trim_end_matches(']');
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|e| SendError::Transport(format!("invalid TLS server name '{host}': {e}")))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls_config));
    tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| SendError::Timeout(timeout))?
        .map_err(|e| SendError::Transport(format!("TLS handshake failed: {e}")))
}

trait RawStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RawStream for T {}

#[allow(deprecated)] // ring avoids a C/cmake toolchain build; PQ KEX is not required here
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn default_tls_config() -> rustls::ClientConfig {
    build_tls_config(&TlsConfig::default()).expect("default TLS configuration is valid")
}

fn https_connector<C>(
    connector: C,
    tls_config: &rustls::ClientConfig,
    http2: bool,
) -> HttpsConnector<C> {
    let base = HttpsConnectorBuilder::new()
        .with_tls_config(tls_config.clone())
        .https_or_http();
    if http2 {
        base.enable_http1().enable_http2().wrap_connector(connector)
    } else {
        base.enable_http1().wrap_connector(connector)
    }
}

fn build_client<C>(connector: C) -> Client<C, Full<Bytes>>
where
    C: Connect + Clone,
{
    Client::builder(TokioExecutor::new()).build(connector)
}

fn build_h2c_client<C>(connector: C) -> Client<C, Full<Bytes>>
where
    C: Connect + Clone,
{
    let mut builder = Client::builder(TokioExecutor::new());
    builder.http2_only(true);
    builder.build(connector)
}

fn build_tls_config(tls: &TlsConfig) -> Result<rustls::ClientConfig, StackInitError> {
    let provider = Arc::new(crypto_provider());
    let versions = protocol_versions(tls.min_version.as_deref(), tls.max_version.as_deref())?;
    let client_auth = load_client_auth(tls)?;

    let builder = rustls::ClientConfig::builder_with_provider(provider.clone());
    let builder = match versions {
        Some(versions) => builder.with_protocol_versions(versions),
        None => builder.with_safe_default_protocol_versions(),
    }
    .map_err(|e| StackInitError::TlsConfig(format!("protocol versions: {e}")))?;

    if tls.insecure {
        tracing::warn!("TLS certificate verification is disabled (tls.insecure = true)");
        let verifier = AcceptAnyServerCert { provider };
        let builder = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        finish_client_auth(builder, client_auth)
    } else {
        let roots = build_root_store(tls.ca_file.as_deref())?;
        let builder = builder.with_root_certificates(roots);
        finish_client_auth(builder, client_auth)
    }
}

type ClientAuthBuilder =
    rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>;

fn finish_client_auth(
    builder: ClientAuthBuilder,
    auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<rustls::ClientConfig, StackInitError> {
    match auth {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| StackInitError::TlsConfig(format!("client certificate/key: {e}"))),
        None => Ok(builder.with_no_client_auth()),
    }
}

fn load_client_auth(
    tls: &TlsConfig,
) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>, StackInitError> {
    match (&tls.client_cert, &tls.client_key) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(StackInitError::TlsConfig(
            "tls.client_cert requires tls.client_key".into(),
        )),
        (None, Some(_)) => Err(StackInitError::TlsConfig(
            "tls.client_key requires tls.client_cert".into(),
        )),
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs("client certificate", cert_path)?;
            if certs.is_empty() {
                return Err(StackInitError::TlsPem {
                    role: "client certificate",
                    path: cert_path.clone(),
                    detail: "no certificates found".into(),
                });
            }
            let key =
                PrivateKeyDer::from_pem_file(key_path).map_err(|e| StackInitError::TlsPem {
                    role: "client key",
                    path: key_path.clone(),
                    detail: e.to_string(),
                })?;
            Ok(Some((certs, key)))
        }
    }
}

fn load_certs(
    role: &'static str,
    path: &str,
) -> Result<Vec<CertificateDer<'static>>, StackInitError> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|e| StackInitError::TlsPem {
        role,
        path: path.to_string(),
        detail: e.to_string(),
    })?;
    iter.map(|item| {
        item.map_err(|e| StackInitError::TlsPem {
            role,
            path: path.to_string(),
            detail: e.to_string(),
        })
    })
    .collect()
}

fn build_root_store(ca_file: Option<&str>) -> Result<RootCertStore, StackInitError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let certs = load_certs("CA bundle", path)?;
        if certs.is_empty() {
            return Err(StackInitError::TlsPem {
                role: "CA bundle",
                path: path.to_string(),
                detail: "no certificates found".into(),
            });
        }
        for cert in certs {
            roots.add(cert).map_err(|e| StackInitError::TlsPem {
                role: "CA bundle",
                path: path.to_string(),
                detail: format!("invalid CA certificate: {e}"),
            })?;
        }
    }
    Ok(roots)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum TlsVersion {
    V12,
    V13,
}

fn version_label(version: TlsVersion) -> &'static str {
    match version {
        TlsVersion::V12 => "1.2",
        TlsVersion::V13 => "1.3",
    }
}

fn parse_tls_version(raw: &str) -> Option<TlsVersion> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1.2" | "tls1.2" | "tlsv1.2" | "tls12" => Some(TlsVersion::V12),
        "1.3" | "tls1.3" | "tlsv1.3" | "tls13" => Some(TlsVersion::V13),
        _ => None,
    }
}

static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
static TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

fn protocol_versions(
    min: Option<&str>,
    max: Option<&str>,
) -> Result<Option<&'static [&'static rustls::SupportedProtocolVersion]>, StackInitError> {
    let parse = |label: &str, raw: &str| {
        parse_tls_version(raw).ok_or_else(|| {
            StackInitError::TlsConfig(format!(
                "unsupported TLS {label} '{raw}' (expected \"1.2\" or \"1.3\")"
            ))
        })
    };
    let min = min.map(|raw| parse("min_version", raw)).transpose()?;
    let max = max.map(|raw| parse("max_version", raw)).transpose()?;
    if let (Some(lo), Some(hi)) = (min, max) {
        if lo > hi {
            return Err(StackInitError::TlsConfig(format!(
                "tls.min_version {} is above tls.max_version {}",
                version_label(lo),
                version_label(hi)
            )));
        }
    }
    let effective_min = min.unwrap_or(TlsVersion::V12);
    let effective_max = max.unwrap_or(TlsVersion::V13);
    Ok(match (effective_min, effective_max) {
        (TlsVersion::V12, TlsVersion::V12) => Some(TLS12_ONLY),
        (TlsVersion::V13, TlsVersion::V13) => Some(TLS13_ONLY),
        _ if min.is_none() && max.is_none() => None,
        _ => Some(TLS12_AND_13),
    })
}

/// Verifier used only when `tls.insecure = true`: accepts any server
/// certificate while still checking the handshake signature.
#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Same scheme, host, and port; an upgrade from default-port `http` to
/// default-port `https` on the same host also counts. A downgrade never does.
fn same_site(dest: &url::Url, home: &url::Url) -> bool {
    let same_host = match (dest.host_str(), home.host_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let (dp, hp) = (dest.port_or_known_default(), home.port_or_known_default());
    same_host
        && ((dest.scheme() == home.scheme() && dp == hp)
            || (home.scheme() == "http"
                && dest.scheme() == "https"
                && hp == Some(80)
                && dp == Some(443)))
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

/// Build the configured login request. Credentials are form-encoded and sent
/// exactly once per login; they never enter the traffic log as a finding.
/// Hidden fields and action of the login form found on the login page.
#[derive(Debug, Default, Clone, PartialEq)]
struct LoginForm {
    fields: Vec<(String, String)>,
    action: Option<url::Url>,
}

/// Locate the form holding the password field (by name, else any
/// `type=password` input) and collect its pre-filled fields: hidden inputs
/// and any other named input that carries a value (submit buttons, tenant
/// selectors). Credential inputs are left to the configured values.
fn extract_login_form(html: &str, page_url: &url::Url, password_field: &str) -> LoginForm {
    extract_form(html, page_url, |ty, name| {
        ty.eq_ignore_ascii_case("password") || name == password_field
    })
    .unwrap_or_default()
}

/// The first form with an input for which `wanted(type, name)` holds.
fn extract_form(
    html: &str,
    page_url: &url::Url,
    wanted: impl Fn(&str, &str) -> bool,
) -> Option<LoginForm> {
    let doc = scraper::Html::parse_document(html);
    let form_sel = scraper::Selector::parse("form").expect("static selector");
    let input_sel =
        scraper::Selector::parse("input, button[name], select[name]").expect("static selector");
    let mut chosen = None;
    for form in doc.select(&form_sel) {
        let has_input = form.select(&input_sel).any(|i| {
            let v = i.value();
            wanted(
                v.attr("type").unwrap_or("text"),
                v.attr("name").unwrap_or(""),
            )
        });
        if has_input {
            chosen = Some(form);
            break;
        }
    }
    let form = chosen?;
    let mut fields = Vec::new();
    for input in form.select(&input_sel) {
        let v = input.value();
        let Some(name) = v.attr("name").filter(|n| !n.is_empty()) else {
            continue;
        };
        let ty = v.attr("type").unwrap_or("text").to_ascii_lowercase();
        if ty == "password"
            || matches!(ty.as_str(), "checkbox" | "radio") && v.attr("checked").is_none()
        {
            continue;
        }
        match v.attr("value") {
            Some(value) => fields.push((name.to_string(), value.to_string())),
            None if ty == "hidden" => fields.push((name.to_string(), String::new())),
            None => {}
        }
    }
    let action = form
        .value()
        .attr("action")
        .filter(|a| !a.trim().is_empty())
        .and_then(|a| page_url.join(a.trim()).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"));
    Some(LoginForm { fields, action })
}

/// Resolve a dot path (`data.token`, `tokens.0.value`) in a JSON body to a
/// string (numbers are rendered).
fn json_token(body: &[u8], path: &str) -> Option<String> {
    let mut cur: serde_json::Value = serde_json::from_slice(body).ok()?;
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        cur = match cur {
            serde_json::Value::Object(mut m) => m.remove(seg)?,
            serde_json::Value::Array(mut a) => {
                let i: usize = seg.parse().ok()?;
                if i < a.len() {
                    a.swap_remove(i)
                } else {
                    return None;
                }
            }
            _ => return None,
        };
    }
    match cur {
        serde_json::Value::String(s) if !s.is_empty() => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Build the configured login request. Field precedence (later wins):
/// pre-filled form fields, then credentials, then `extra_fields`.
fn build_login_request(
    cfg: &SessionConfig,
    login_url: &url::Url,
    prefill: &LoginForm,
    values: &[(&str, String)],
) -> Result<Request, SendError> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut set = |k: &str, v: &str| {
        if let Some(slot) = fields.iter_mut().find(|(n, _)| n == k) {
            slot.1 = v.to_string();
        } else {
            fields.push((k.to_string(), v.to_string()));
        }
    };
    for (k, v) in &prefill.fields {
        set(k, v);
    }
    if let Some(user) = &cfg.username {
        set(&cfg.username_field, user);
    }
    if let Some(pass) = &cfg.password {
        set(&cfg.password_field, pass);
    }
    for (k, v) in &cfg.extra_fields {
        set(k, &fill_in(v, values));
    }
    let target = prefill.action.as_ref().unwrap_or(login_url);
    let json = cfg.login_body_format.trim().eq_ignore_ascii_case("json");
    Ok(form_request(target, &cfg.login_method, &fields, json))
}

/// `text` with every placeholder replaced by its value.
fn fill_in(text: &str, values: &[(&str, String)]) -> String {
    values
        .iter()
        .fold(text.to_string(), |t, (name, value)| t.replace(name, value))
}

/// The request of one further login step. `page` is what the previous request
/// led to, at `page_url`.
fn build_step(
    step: &LoginStep,
    login_url: &url::Url,
    page_url: &url::Url,
    page: &Response,
    values: &[(&str, String)],
) -> Result<Request, String> {
    let form = extract_form(
        &String::from_utf8_lossy(page.body()),
        page_url,
        |ty, name| match step.fields.is_empty() {
            true => !name.is_empty() || ty.eq_ignore_ascii_case("submit"),
            false => step.fields.contains_key(name),
        },
    );
    let url = match &step.url {
        Some(url) => Some(
            login_url
                .join(&fill_in(url, values))
                .map_err(|e| format!("invalid url: {e}"))?,
        ),
        None => None,
    };
    let default = match url.is_some() && step.fields.is_empty() {
        true => "GET",
        false => "POST",
    };
    let method = step.method.as_deref().unwrap_or(default);
    // Opening a page takes nothing from the previous one.
    let opens = url.is_some() && step.fields.is_empty();
    let form = match (form, &url) {
        (_, Some(_)) if opens => LoginForm::default(),
        (Some(form), _) => form,
        (None, Some(_)) => LoginForm::default(),
        (None, None) => {
            return Err("the previous page has no form with these fields; set its url".into());
        }
    };
    let target = url.or(form.action).unwrap_or_else(|| page_url.clone());
    let mut fields = form.fields;
    for (name, value) in &step.fields {
        fields.retain(|(n, _)| n != name);
        fields.push((name.clone(), fill_in(value, values)));
    }
    let json = step
        .body_format
        .as_deref()
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("json"));
    Ok(form_request(&target, method, &fields, json))
}

fn form_request(
    target: &url::Url,
    method: &str,
    fields: &[(String, String)],
    json: bool,
) -> Request {
    let method = method.trim().to_ascii_uppercase();
    if method == "GET" {
        let encoded = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in fields {
                serializer.append_pair(k, v);
            }
            serializer.finish()
        };
        let mut url = target.clone();
        if !encoded.is_empty() {
            let query = match url.query() {
                Some(existing) => format!("{existing}&{encoded}"),
                None => encoded,
            };
            url.set_query(Some(&query));
        }
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            origin_form(&url),
            host_header(&url)
        );
        Request::from_raw(url, Bytes::from(head.into_bytes()))
    } else {
        let (content_type, body) = if json {
            let map: serde_json::Map<String, serde_json::Value> = fields
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                .collect();
            (
                "application/json",
                serde_json::Value::Object(map).to_string(),
            )
        } else {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in fields {
                serializer.append_pair(k, v);
            }
            ("application/x-www-form-urlencoded", serializer.finish())
        };
        let head = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            origin_form(target),
            host_header(target),
            body.len(),
            body
        );
        Request::from_raw(target.clone(), Bytes::from(head.into_bytes()))
    }
}

fn origin_form(url: &url::Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    }
}

fn host_header(url: &url::Url) -> String {
    match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    }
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
    const URI_SAFE: &[u8] = b"%()*-._~!$&+,;=:@/?[]'";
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

/// `Retry-After` in delta-seconds form (HTTP-date form is ignored).
fn retry_after(resp: &Response) -> Option<Duration> {
    let v = resp.header("retry-after")?.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(v))
}

/// Decode `Content-Encoding` (bounded) and fix framing headers so checks see
/// the entity body exactly as a browser would.
fn finish_body(
    headers: &mut hyper::http::HeaderMap,
    raw: Vec<u8>,
    truncated: bool,
    limits: &BodyLimits,
) -> Bytes {
    let encoding = headers
        .get(hyper::http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase());
    let mut body = raw;
    let mut truncated = truncated;
    if limits.decompress {
        if let Some(enc) = encoding.as_deref() {
            if let Some((decoded, cut)) = decode_body(enc, &body, limits.max_response_bytes) {
                body = decoded;
                truncated |= cut;
                headers.remove(hyper::http::header::CONTENT_ENCODING);
            }
        }
    }
    if truncated {
        headers.insert(
            "x-vane-truncated",
            hyper::http::HeaderValue::from_static("1"),
        );
    }
    if headers.contains_key(hyper::http::header::CONTENT_LENGTH) || truncated {
        headers.insert(
            hyper::http::header::CONTENT_LENGTH,
            hyper::http::HeaderValue::from(body.len()),
        );
    }
    headers.remove(hyper::http::header::TRANSFER_ENCODING);
    Bytes::from(body)
}

/// Decode one content coding into at most `limit` bytes. Returns `None` for
/// unknown codings or corrupt data (the raw body is then kept as-is).
fn decode_body(encoding: &str, data: &[u8], limit: usize) -> Option<(Vec<u8>, bool)> {
    use std::io::Read;
    fn bounded(mut r: impl Read, limit: usize) -> Option<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        let read = (&mut r).take(limit as u64 + 1).read_to_end(&mut out).ok()?;
        let cut = read > limit;
        out.truncate(limit);
        Some((out, cut))
    }
    match encoding {
        "gzip" | "x-gzip" => bounded(flate2::read::MultiGzDecoder::new(data), limit),
        "deflate" => bounded(flate2::read::ZlibDecoder::new(data), limit)
            .or_else(|| bounded(flate2::read::DeflateDecoder::new(data), limit)),
        "br" => bounded(brotli_decompressor::Decompressor::new(data, 4096), limit),
        "identity" | "" => None,
        _ => None,
    }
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

/// Render an error and its full source chain so connector/proxy causes survive
/// hyper's terse `Display` (`client error (Connect)`).
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn chunked_end(data: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    loop {
        let line_end_rel = find_bytes(&data[pos..], b"\r\n")?;
        let line_end = pos + line_end_rel;
        let line = std::str::from_utf8(&data[pos..line_end]).ok()?;
        let size_text = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            if data[pos..].starts_with(b"\r\n") {
                return Some(pos + 2);
            }
            let trailer_end = find_bytes(&data[pos..], b"\r\n\r\n")?;
            return Some(pos + trailer_end + 4);
        }
        let end = pos.checked_add(size)?.checked_add(2)?;
        if end > data.len() {
            return None;
        }
        pos = end;
    }
}

/// Parse complete HTTP/1.x responses from the front of `buf` in order. Stops
/// at the first incomplete or malformed response; returns the status codes of
/// the complete ones. Close-delimited responses (no Content-Length / chunked)
/// count as complete once their headers arrive.
fn parse_raw_statuses(buf: &[u8]) -> Vec<u16> {
    let mut statuses = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(head_rel) = find_bytes(&buf[pos..], b"\r\n\r\n") else {
            break;
        };
        let head_end = pos + head_rel + 4;
        let head = &buf[pos..pos + head_rel];
        let first_line_end = head
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(head.len());
        let first_line = String::from_utf8_lossy(&head[..first_line_end]);
        let mut parts = first_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        let Some(code) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
            break;
        };
        if !version.starts_with("HTTP/1.") {
            break;
        }
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for line in head.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(line);
            let line = line.trim_end_matches('\r');
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim().to_ascii_lowercase();
                if name == "content-length" {
                    content_length = value.trim().parse().ok();
                }
                if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
        }
        let no_body = (100..200).contains(&code) || code == 204 || code == 304;
        if no_body {
            statuses.push(code);
            pos = head_end;
            continue;
        }
        if chunked {
            match chunked_end(&buf[head_end..]) {
                Some(len) => {
                    pos = head_end + len;
                    statuses.push(code);
                }
                None => break,
            }
        } else if let Some(len) = content_length {
            let end = head_end.saturating_add(len);
            if end > buf.len() {
                break;
            }
            pos = end;
            statuses.push(code);
        } else {
            statuses.push(code);
            break;
        }
    }
    statuses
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
    fn cookies_for(&self, url: &url::Url) -> Vec<(String, String)> {
        self.stack.cookies_for(url)
    }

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
                .and_then(|resp| match resp.status() {
                    429 => Err(SendError::Throttled),
                    _ => Ok(resp),
                })
                .map_err(anyhow::Error::new)
        })
    }

    fn send_raw<'b>(
        &'b self,
        url: url::Url,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = anyhow::Result<vane_core::active::RawProbeOutcome>> + Send + 'b>,
    > {
        let stack = self.stack;
        Box::pin(async move {
            stack
                .send_raw(&url, &payload, timeout)
                .await
                .map_err(anyhow::Error::new)
        })
    }

    fn send_h2<'b>(
        &'b self,
        url: url::Url,
        probe: vane_core::active::H2Probe,
        timeout: Duration,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = anyhow::Result<vane_core::active::H2ProbeOutcome>> + Send + 'b>,
    > {
        let stack = self.stack;
        Box::pin(async move {
            stack
                .send_h2(&url, &probe, timeout)
                .await
                .map_err(anyhow::Error::new)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::config::{ProxyConfig, ScanConfig};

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
        let stack = HttpStack::new(&cfg).unwrap();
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
        let stack = HttpStack::new(&cfg).unwrap();
        let mut policy = SendPolicy::from_config(&cfg);
        policy.follow_off_site = true; // the servers listen on two ports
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
        let stack = HttpStack::new(&cfg).unwrap();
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

    // ------------------------------------------------------ session fixtures

    #[derive(Default)]
    struct AuthState {
        generation: std::sync::atomic::AtomicU64,
        logins: std::sync::atomic::AtomicU64,
    }

    impl AuthState {
        fn expire(&self) {
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn logins(&self) -> u64 {
            self.logins.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    async fn read_http(stream: &mut tokio::net::TcpStream) -> (String, String) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        while let Ok(n) = stream.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head_end = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap_or(buf.len());
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (n, v) = line.split_once(':')?;
                n.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let mut body = buf[head_end..].to_vec();
        while body.len() < content_length {
            let Ok(n) = stream.read(&mut chunk).await else {
                break;
            };
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_length);
        (head, String::from_utf8_lossy(&body).to_string())
    }

    fn header_value(head: &str, name: &str) -> Option<String> {
        head.lines().find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    }

    /// Login fixture: `POST /login` sets `sid=s<generation>`; `/protected`
    /// only answers 200 while the presented cookie matches the generation.
    async fn auth_server() -> (String, Arc<AuthState>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(AuthState::default());
        let shared = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let state = shared.clone();
                tokio::spawn(async move {
                    let (head, body) = read_http(&mut stream).await;
                    let target = head.split_whitespace().nth(1).unwrap_or("/");
                    let path = target.split('?').next().unwrap_or("/");
                    let current = state.generation.load(std::sync::atomic::Ordering::SeqCst);

                    let response = match path {
                        "/login" => {
                            let valid = body.contains("username=ada")
                                && body.contains("password=selene");
                            if valid {
                                let next = state
                                    .generation
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                    + 1;
                                state
                                    .logins
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                format!(
                                    "HTTP/1.1 302 Found\r\nLocation: /\r\nSet-Cookie: sid=s{next}; Path=/; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                            } else {
                                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            }
                        }
                        "/" => {
                            let welcome = if header_value(&head, "cookie")
                                .is_some_and(|c| c.contains(&format!("sid=s{current}")))
                            {
                                "Welcome home"
                            } else {
                                "login form"
                            };
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{welcome}",
                                welcome.len()
                            )
                        }
                        "/protected" => {
                            let authed = header_value(&head, "cookie")
                                .is_some_and(|c| c.contains(&format!("sid=s{current}")));
                            if authed {
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nsecret area".to_string()
                            } else {
                                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            }
                        }
                        "/area" | "/always" => {
                            let authed = header_value(&head, "cookie")
                                .is_some_and(|c| c.contains(&format!("sid=s{current}")));
                            if authed && path == "/area" {
                                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\narea".to_string()
                            } else {
                                "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            }
                        }
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{}:{}", addr.ip(), addr.port()), state)
    }

    fn session_cfg(base: &str) -> ScanConfig {
        let mut cfg = cfg_no_throttle();
        cfg.session.enabled = true;
        cfg.session.login_url = Some(format!("{base}/login"));
        cfg.session.username = Some("ada".into());
        cfg.session.password = Some("selene".into());
        cfg.session.success_indicator = Some("Welcome".into());
        cfg
    }

    #[tokio::test]
    async fn a_login_can_take_a_one_time_code_and_further_steps() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (head, body) = read_http(&mut stream).await;
                let line = head.lines().next().unwrap_or("").to_string();
                log.lock().unwrap().push(format!("{line} {body}"));
                let page = match line.split(' ').nth(1).unwrap_or("/") {
                    "/login" if body.contains("password=selene") => {
                        "<form method=post action=/code><input type=hidden name=state value=s1><input name=code></form>"
                    }
                    "/code" if body.contains("state=s1") => "choose a tenant",
                    "/tenant/7" => "Welcome",
                    _ => "login form",
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
        let mut cfg = session_cfg(&base);
        cfg.session.totp_secret = Some("GEZDGNBVGY3TQOJQ".into());
        cfg.session.steps = vec![
            LoginStep {
                fields: [("code".to_string(), "{totp}".to_string())].into(),
                expect: Some("tenant".into()),
                ..Default::default()
            },
            LoginStep {
                url: Some("/tenant/7".into()),
                ..Default::default()
            },
        ];
        let info = HttpStack::new(&cfg).unwrap().login().await.unwrap();
        let log = seen.lock().unwrap().join("\n");
        assert!(info.authenticated, "{info:?}\n{log}");
        let code = log.split("&code=").nth(1).unwrap_or("");
        let digits = code.bytes().take_while(u8::is_ascii_digit).count();
        assert_eq!(digits, 6, "{log}");
        assert!(log.contains("GET /tenant/7"), "{log}");

        // A step that fails is named, and the login does not count.
        cfg.session.totp_secret = None;
        let info = HttpStack::new(&cfg).unwrap().login().await.unwrap();
        assert!(!info.authenticated && info.message.contains("totp_secret"));
        cfg.session.steps.remove(0);
        cfg.session.steps[0].expect = Some("something else".into());
        let info = HttpStack::new(&cfg).unwrap().login().await.unwrap();
        assert!(!info.authenticated && info.message.contains("step 1"));
    }

    #[tokio::test]
    async fn login_stores_cookies_and_unlocks_protected_route() {
        let (base, state) = auth_server().await;
        let cfg = session_cfg(&base);
        let stack = HttpStack::new(&cfg).unwrap();
        let info = stack.login().await.unwrap();
        assert!(info.authenticated, "{info:?}");
        assert_eq!(info.login_status, Some(200));
        assert!(stack.cookie_names().contains(&"sid".to_string()));
        assert_eq!(state.logins(), 1);

        let policy = SendPolicy::from_config(&cfg);
        let response = stack
            .send(
                Request::get(format!("{base}/protected").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.body(), b"secret area");
    }

    #[tokio::test]
    async fn expired_session_reauthenticates_and_retries_once() {
        let (base, state) = auth_server().await;
        let cfg = session_cfg(&base);
        let stack = HttpStack::new(&cfg).unwrap();
        assert!(stack.login().await.unwrap().authenticated);

        let policy = SendPolicy::from_config(&cfg);
        let protected: url::Url = format!("{base}/protected").parse().unwrap();
        assert_eq!(
            stack
                .send(Request::get(protected.clone()), &policy)
                .await
                .unwrap()
                .status(),
            200
        );

        // Server-side session expiry: the next protected request is 401.
        state.expire();
        let response = stack.send(Request::get(protected), &policy).await.unwrap();
        assert_eq!(response.status(), 200, "retry after re-login must succeed");
        assert_eq!(state.logins(), 2, "exactly one re-login");
        assert!(stack.session_info().is_some_and(|info| info.authenticated));
    }

    #[tokio::test]
    async fn asking_for_another_host_does_not_replace_the_session() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut number = 0;
            while let Ok((mut stream, _)) = listener.accept().await {
                let (head, _) = read_http(&mut stream).await;
                let mut set = String::new();
                if header_value(&head, "cookie").is_none() {
                    number += 1;
                    set = format!("Set-Cookie: sid=s{number}; path=/\r\n");
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\n{set}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
        let cfg = cfg_no_throttle();
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let url: url::Url = format!("{base}/").parse().unwrap();
        stack
            .send(Request::get(url.clone()), &policy)
            .await
            .unwrap();
        let own = vec![("sid".to_string(), "s1".to_string())];
        assert_eq!(stack.cookies_for(&url), own);

        let raw = "GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let request = Request::from_raw(url.clone(), Bytes::from(raw));
        let answer = stack.send(request, &policy).await.unwrap();
        assert!(answer
            .header("set-cookie")
            .is_some_and(|c| c.contains("s2")));
        assert_eq!(stack.cookies_for(&url), own);
    }

    #[tokio::test]
    async fn a_lost_login_is_noticed_without_following_the_redirect() {
        let (base, state) = auth_server().await;
        let mut cfg = session_cfg(&base);
        cfg.session.check_url = Some(format!("{base}/"));
        let stack = HttpStack::new(&cfg).unwrap();
        assert!(stack.login().await.unwrap().authenticated);
        let mut policy = SendPolicy::from_config(&cfg);
        policy.redirect = RedirectPolicy::AuditOnlyFirst;
        let get = |path: &str| Request::get(format!("{base}{path}").parse().unwrap());

        // A page that always redirects to the login does not mean it is lost.
        for _ in 0..3 {
            let response = stack.send(get("/always"), &policy).await.unwrap();
            assert_eq!(response.status(), 302);
        }
        assert_eq!(state.logins(), 1);

        state.expire();
        tokio::time::sleep(LOGIN_CONFIRMED).await;
        let (one, two, three) = tokio::join!(
            stack.send(get("/area"), &policy),
            stack.send(get("/area"), &policy),
            stack.send(get("/area"), &policy),
        );
        for response in [one, two, three] {
            assert_eq!(response.unwrap().status(), 200);
        }
        assert_eq!(state.logins(), 2, "one login for all of them");
    }

    #[tokio::test]
    async fn the_old_session_is_used_until_the_new_one_works() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let logins = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let locked = Arc::new(Mutex::new(HashSet::<String>::new()));
        let (count, no) = (logins.clone(), refused.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (count, no, locked) = (count.clone(), no.clone(), locked.clone());
                tokio::spawn(async move {
                    let (head, _) = read_http(&mut stream).await;
                    let cookie = header_value(&head, "cookie").unwrap_or_default();
                    let known = cookie.contains("sid=s") && cookie.contains("level=low");
                    // Like PHP: a request that never ends holds up the others.
                    let id = cookie.split("sid=").nth(1).unwrap_or("").to_string();
                    if locked.lock().unwrap().contains(&id) && !head.contains("/page") {
                        return std::future::pending::<()>().await;
                    }
                    let mut set = String::new();
                    let status = if head.starts_with("GET /hang") {
                        locked.lock().unwrap().insert(id);
                        return std::future::pending::<()>().await;
                    } else if head.starts_with("POST /login") {
                        let n = count.fetch_add(1, Ordering::SeqCst);
                        if n > 0 {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                        set = format!("Set-Cookie: sid=s{n}\r\n");
                        "200 OK"
                    } else if head.starts_with("GET /login") || known {
                        "200 OK"
                    } else {
                        no.fetch_add(1, Ordering::SeqCst);
                        "403 Forbidden"
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\n{set}Content-Length: 7\r\nConnection: close\r\n\r\nWelcome"
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        let mut cfg = session_cfg(&base);
        cfg.session.cookies.insert("level".into(), "low".into());
        let stack = HttpStack::new(&cfg).unwrap();
        assert!(stack.login().await.unwrap().authenticated);
        let mut policy = SendPolicy::from_config(&cfg);
        policy.timeout = Duration::from_millis(200);
        let get = |path: &str| Request::get(format!("{base}{path}").parse().unwrap());
        let others = async {
            for _ in 0..30 {
                let page = stack.send(get("/page"), &policy).await.unwrap();
                assert_eq!(page.status(), 200);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        let (hung, ()) = tokio::join!(stack.send(get("/hang"), &policy), others);
        assert!(matches!(hung, Err(SendError::Timeout(_))));
        assert_eq!(logins.load(Ordering::SeqCst), 2, "a new session was made");
        assert_eq!(refused.load(Ordering::SeqCst), 0);

        // With many requests waiting in the hung session, the login that
        // helps them all does not wait behind them.
        cfg.session.reauth_min_interval_secs = 0;
        cfg.execution.per_host_concurrency = 2;
        let stack = Arc::new(HttpStack::new(&cfg).unwrap());
        assert!(stack.login().await.unwrap().authenticated);
        let started = Instant::now();
        let mut waiting = tokio::task::JoinSet::new();
        for path in std::iter::once("/hang").chain([("/other"); 30]) {
            let (stack, policy, request) = (stack.clone(), policy.clone(), get(path));
            waiting.spawn(async move { stack.send(request, &policy).await.is_ok() });
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        waiting.join_all().await;
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn wrong_credentials_are_reported_not_hidden() {
        let (base, _state) = auth_server().await;
        let mut cfg = session_cfg(&base);
        cfg.session.password = Some("wrong".into());
        let stack = HttpStack::new(&cfg).unwrap();
        let info = stack.login().await.unwrap();
        assert!(!info.authenticated);
        assert_eq!(info.login_status, Some(401));
        assert!(!stack.cookie_names().contains(&"sid".to_string()));
    }
    #[test]
    fn supports_http_and_https_but_rejects_other_schemes() {
        let stack = HttpStack::from_limits(None, 1);
        assert!(stack.supports(&"http://t.test/".parse().unwrap()).is_ok());
        assert!(stack.supports(&"https://t.test/".parse().unwrap()).is_ok());
        let err = stack
            .supports(&"ws://t.test/".parse().unwrap())
            .unwrap_err();
        assert!(format!("{err}").contains("ws"));
    }

    struct TestPki {
        ca_pem: String,
        ca_der: CertificateDer<'static>,
        server_cert_der: CertificateDer<'static>,
        server_key_der: PrivateKeyDer<'static>,
        client_cert_pem: String,
        client_key_pem: String,
    }

    fn test_pki() -> TestPki {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose,
        };

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "vane test CA");
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        server_params
            .distinguished_name
            .push(DnType::CommonName, "127.0.0.1");
        server_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        server_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let server_key = KeyPair::generate().unwrap();
        let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();
        let server_key_der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            server_key.serialize_der(),
        ));

        let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "vane test client");
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let client_key = KeyPair::generate().unwrap();
        let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

        TestPki {
            ca_pem,
            ca_der,
            server_cert_der: server_cert.der().clone(),
            server_key_der,
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        }
    }

    fn tls_server_config(
        pki: &TestPki,
        require_client_cert: bool,
        tls13_only: bool,
    ) -> rustls::ServerConfig {
        let provider = Arc::new(crypto_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone());
        let builder = if tls13_only {
            builder
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
        } else {
            builder.with_safe_default_protocol_versions().unwrap()
        };
        let key = pki.server_key_der.clone_key();
        let chain = vec![pki.server_cert_der.clone()];
        if require_client_cert {
            let mut roots = RootCertStore::empty();
            roots.add(pki.ca_der.clone()).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)
                .unwrap()
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap()
        }
    }

    fn serve_tls_once(
        config: rustls::ServerConfig,
        status_line: &'static str,
        body: &'static [u8],
    ) -> (u16, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        let acceptor = TlsAcceptor::from(Arc::new(config));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) = acceptor.accept(tcp).await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let mut total = 0;
            loop {
                if total >= buf.len() {
                    break;
                }
                let Ok(n) = stream.read(&mut buf[total..]).await else {
                    return;
                };
                total += n;
                if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
        });
        (addr.port(), handle)
    }

    fn write_pem(dir: &tempfile::TempDir, name: &str, contents: &str) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn https_trusts_custom_ca_and_presents_client_cert() {
        let pki = test_pki();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = write_pem(&dir, "ca.pem", &pki.ca_pem);
        let cert_path = write_pem(&dir, "client.pem", &pki.client_cert_pem);
        let key_path = write_pem(&dir, "client-key.pem", &pki.client_key_pem);

        // Custom CA + client cert against an mTLS endpoint: succeeds.
        let (port, handle) =
            serve_tls_once(tls_server_config(&pki, true, false), "200 OK", b"secure-ok");
        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path.clone());
        cfg.tls.client_cert = Some(cert_path.clone());
        cfg.tls.client_key = Some(key_path);
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"secure-ok");

        // Default Mozilla roots must reject the private test CA.
        let (port, handle) = serve_tls_once(
            tls_server_config(&pki, false, false),
            "200 OK",
            b"secure-ok",
        );
        let default_stack = HttpStack::from_limits(None, 1);
        let err = default_stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap_err();
        handle.await.unwrap();
        assert!(
            matches!(err, SendError::Connect(_) | SendError::Transport(_)),
            "private CA must fail Mozilla-root verification: {err:?}"
        );

        // Custom CA alone is rejected by the mTLS server.
        let (port, handle) =
            serve_tls_once(tls_server_config(&pki, true, false), "200 OK", b"secure-ok");
        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path);
        let ca_only_stack = HttpStack::new(&cfg).unwrap();
        let err = ca_only_stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap_err();
        handle.await.unwrap();
        assert!(
            matches!(err, SendError::Connect(_) | SendError::Transport(_)),
            "mTLS endpoint must reject a client without a certificate: {err:?}"
        );
    }

    #[tokio::test]
    async fn insecure_tls_accepts_untrusted_and_raw_https_probe_works() {
        let pki = test_pki();

        let (port, handle) = serve_tls_once(
            tls_server_config(&pki, false, false),
            "200 OK",
            b"insecure-ok",
        );
        let mut cfg = cfg_no_throttle();
        cfg.tls.insecure = true;
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"insecure-ok");

        // Raw framing probes now run over TLS with the same TLS settings.
        let (port, handle) =
            serve_tls_once(tls_server_config(&pki, false, false), "200 OK", b"raw-ok");
        let url: url::Url = format!("https://127.0.0.1:{port}/").parse().unwrap();
        let outcome = stack
            .send_raw(
                &url,
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                Duration::from_millis(500),
            )
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(outcome.statuses, vec![200]);
        assert!(outcome.raw.windows(6).any(|w| w == b"raw-ok"));
        assert!(!outcome.timed_out);
    }

    #[tokio::test]
    async fn tls_version_bounds_are_enforced() {
        let pki = test_pki();

        // Server speaks TLS 1.3 only; a client capped at 1.2 must fail.
        let (port, handle) =
            serve_tls_once(tls_server_config(&pki, false, true), "200 OK", b"tls13");
        let mut cfg = cfg_no_throttle();
        cfg.tls.insecure = true;
        cfg.tls.max_version = Some("1.2".into());
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let err = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap_err();
        handle.await.unwrap();
        assert!(
            matches!(err, SendError::Connect(_) | SendError::Transport(_)),
            "TLS 1.2-only client must fail against a TLS 1.3-only server: {err:?}"
        );

        // Pinning min_version to 1.3 succeeds against the same server.
        let (port, handle) =
            serve_tls_once(tls_server_config(&pki, false, true), "200 OK", b"tls13");
        let mut cfg = cfg_no_throttle();
        cfg.tls.insecure = true;
        cfg.tls.min_version = Some("1.3".into());
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"tls13");
    }

    fn expect_init_err(cfg: &ScanConfig) -> StackInitError {
        match HttpStack::new(cfg) {
            Ok(_) => panic!("expected TLS configuration error"),
            Err(err) => err,
        }
    }

    /// TLS test server offering ALPN `h2` or `http/1.1`; responds with the
    /// version hyper saw so the client can prove which protocol was used.
    fn serve_tls_version_once(pki: &TestPki) -> (u16, tokio::task::JoinHandle<()>) {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio_rustls::TlsAcceptor;

        let mut sc = tls_server_config(pki, false, false);
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(sc));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
            let service = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let body = format!("{:?}", req.version());
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(200)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            });
            if negotiated_h2 {
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            } else {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            }
        });
        (addr.port(), handle)
    }

    #[tokio::test]
    async fn https_negotiates_h2_via_alpn_and_can_force_http1() {
        let pki = test_pki();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = write_pem(&dir, "ca.pem", &pki.ca_pem);

        // Default config offers h2 + http/1.1; the server selects h2.
        let (port, handle) = serve_tls_version_once(&pki);
        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path.clone());
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.abort();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"HTTP/2.0");

        // Disabling HTTP/2 omits ALPN h2; the same server handles HTTP/1.1.
        let (port, handle) = serve_tls_version_once(&pki);
        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path);
        cfg.http.http2 = false;
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.abort();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"HTTP/1.1");
    }

    #[tokio::test]
    async fn h2c_prior_knowledge_cleartext_http2_works() {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let service = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let body = format!("{:?}", req.version());
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(200)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), service)
                .await;
        });

        let mut cfg = cfg_no_throttle();
        cfg.http.h2c = true;
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(
                    format!("http://127.0.0.1:{}/", addr.port())
                        .parse()
                        .unwrap(),
                ),
                &policy,
            )
            .await
            .unwrap();
        handle.abort();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"HTTP/2.0");
    }

    #[tokio::test]
    async fn h2c_disabled_keeps_cleartext_on_http1() {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let service = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(200)
                        .body(Full::new(Bytes::from_static(b"h2c-only")))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), service)
                .await;
        });

        let mut cfg = cfg_no_throttle();
        cfg.http.h2c = false;
        cfg.execution.request_timeout = Duration::from_millis(500);
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let result = stack
            .send(
                Request::get(
                    format!("http://127.0.0.1:{}/", addr.port())
                        .parse()
                        .unwrap(),
                ),
                &policy,
            )
            .await;
        handle.abort();
        assert!(result.is_err(), "h2c server must reject HTTP/1.1 request");
    }

    #[test]
    fn tls_config_validation_reports_clear_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir
            .path()
            .join("missing.pem")
            .to_string_lossy()
            .into_owned();

        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(missing.clone());
        let err = expect_init_err(&cfg);
        assert!(
            matches!(
                err,
                StackInitError::TlsPem {
                    role: "CA bundle",
                    ..
                }
            ),
            "expected CA PEM error: {err}"
        );
        assert!(err.to_string().contains(&missing));

        let empty = write_pem(&dir, "empty.pem", "");
        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(empty);
        let err = expect_init_err(&cfg);
        assert!(err.to_string().contains("no certificates found"));

        let mut cfg = cfg_no_throttle();
        cfg.tls.client_cert = Some("client.pem".into());
        let err = expect_init_err(&cfg);
        assert!(err.to_string().contains("requires tls.client_key"));

        let mut cfg = cfg_no_throttle();
        cfg.tls.client_key = Some("client-key.pem".into());
        let err = expect_init_err(&cfg);
        assert!(err.to_string().contains("requires tls.client_cert"));

        let mut cfg = cfg_no_throttle();
        cfg.tls.min_version = Some("1.3".into());
        cfg.tls.max_version = Some("1.2".into());
        let err = expect_init_err(&cfg);
        assert!(err.to_string().contains("above"));

        let mut cfg = cfg_no_throttle();
        cfg.tls.min_version = Some("1.0".into());
        let err = expect_init_err(&cfg);
        assert!(err.to_string().contains("unsupported TLS min_version"));
    }

    #[test]
    fn http_config_validation_requires_http2_for_h2c() {
        let mut cfg = cfg_no_throttle();
        cfg.http.http2 = false;
        cfg.http.h2c = true;
        let err = expect_init_err(&cfg);
        assert!(
            matches!(err, StackInitError::HttpConfig(_)),
            "expected HTTP config error: {err}"
        );
        assert!(err.to_string().contains("http.h2c requires http.http2"));
    }

    #[test]
    fn absolute_uri_encodes_fragment_delimiter_in_target() {
        let base: url::Url = "http://t.test/".parse().unwrap();
        let uri = absolute_uri_from_target(&base, "/ssi?expr=<!--#exec-->").unwrap();
        assert!(
            uri.contains("%23"),
            "fragment delimiter must be encoded: {uri}"
        );
        assert!(!uri.contains('#'), "{uri}");
    }

    #[test]
    fn raw_status_parser_handles_content_length_chunked_and_partial() {
        let first = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let chunked =
            b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let second = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let mut buf = Vec::new();
        buf.extend_from_slice(first);
        assert_eq!(parse_raw_statuses(&buf), vec![200]);
        buf.extend_from_slice(chunked);
        assert_eq!(parse_raw_statuses(&buf), vec![200, 201]);
        buf.extend_from_slice(second);
        assert_eq!(parse_raw_statuses(&buf), vec![200, 201, 404]);
        // Incomplete body is not counted.
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert!(parse_raw_statuses(partial).is_empty());
        // A chunked body truncated mid-chunk is not counted.
        let partial_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        assert!(parse_raw_statuses(partial_chunk).is_empty());
    }

    #[tokio::test]
    async fn raw_probe_reads_one_and_multiple_responses_and_times_out() {
        // Server 1: sends a complete response, then a second response shortly
        // after (as a desynced server would); raw probe should capture both.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let cfg = cfg_no_throttle();
        let stack = HttpStack::new(&cfg).unwrap();
        let url: url::Url = format!("http://{}:{}/", addr.ip(), addr.port())
            .parse()
            .unwrap();
        let outcome = stack
            .send_raw(
                &url,
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
                Duration::from_millis(500),
            )
            .await
            .unwrap();
        assert_eq!(outcome.statuses, vec![200, 404]);
        assert!(outcome.first_byte_elapsed.is_some());
        assert!(!outcome.timed_out);
        assert!(outcome.raw.windows(9).any(|w| w == b"Not Found"));

        // Server 2: accepts and reads, then stalls past the probe timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let url: url::Url = format!("http://{}:{}/", addr.ip(), addr.port())
            .parse()
            .unwrap();
        let outcome = stack
            .send_raw(
                &url,
                b"POST / HTTP/1.1\r\nHost: x\r\n\r\n",
                Duration::from_millis(80),
            )
            .await
            .unwrap();
        assert!(outcome.timed_out);
        assert!(outcome.statuses.is_empty());
        assert!(outcome.first_byte_elapsed.is_none());
        assert!(outcome.elapsed >= Duration::from_millis(70));
    }

    // ------------------------------------------------------ proxy fixtures

    #[derive(Debug, Clone)]
    struct ProxyHit {
        method: String,
        target: String,
        proxy_auth: Option<String>,
        host: Option<String>,
    }

    async fn spawn_proxy(
        required_auth: Option<&str>,
    ) -> (u16, Arc<Mutex<Vec<ProxyHit>>>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let required_auth = required_auth.map(str::to_string);
        let shared = hits.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    continue;
                };
                let hits = shared.clone();
                let required = required_auth.clone();
                tokio::spawn(async move {
                    let _ = serve_proxy_connection(&mut client, hits, required).await;
                });
            }
        });
        (addr.port(), hits, handle)
    }

    async fn serve_proxy_connection(
        client: &mut tokio::net::TcpStream,
        hits: Arc<Mutex<Vec<ProxyHit>>>,
        required_auth: Option<String>,
    ) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let (head, body) = read_http(client).await;
        let mut first_line = head.lines().next().unwrap_or("").split_whitespace();
        let method = first_line.next().unwrap_or("").to_string();
        let target = first_line.next().unwrap_or("").to_string();
        let version = first_line.next().unwrap_or("HTTP/1.1").to_string();
        let proxy_auth = header_value(&head, "proxy-authorization");
        let host = header_value(&head, "host");
        hits.lock().unwrap().push(ProxyHit {
            method: method.clone(),
            target: target.clone(),
            proxy_auth: proxy_auth.clone(),
            host,
        });
        if let Some(expected) = required_auth.as_deref() {
            if proxy_auth.as_deref() != Some(expected) {
                client
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"vane-test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                let _ = client.shutdown().await;
                return Ok(());
            }
        }
        if method == "CONNECT" {
            let (upstream_host, upstream_port) = target.rsplit_once(':').ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad CONNECT target")
            })?;
            let upstream_port: u16 = upstream_port.parse().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad CONNECT port")
            })?;
            let mut upstream =
                tokio::net::TcpStream::connect((upstream_host, upstream_port)).await?;
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            client.flush().await?;
            let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
            return Ok(());
        }
        let uri: hyper::Uri = target.parse().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "bad forward target")
        })?;
        let upstream_host = uri.host().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "forward target has no host",
            )
        })?;
        let upstream_port = uri.port_u16().unwrap_or(80);
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let mut upstream = tokio::net::TcpStream::connect((upstream_host, upstream_port)).await?;
        let mut forwarded = format!("{method} {path} {version}\r\n");
        for line in head.lines().skip(1) {
            if line.is_empty() {
                continue;
            }
            let Some((name, _)) = line.split_once(':') else {
                continue;
            };
            if matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "proxy-authorization" | "proxy-connection" | "connection"
            ) {
                continue;
            }
            forwarded.push_str(line);
            forwarded.push_str("\r\n");
        }
        forwarded.push_str("Connection: close\r\n\r\n");
        upstream.write_all(forwarded.as_bytes()).await?;
        if !body.is_empty() {
            upstream.write_all(body.as_bytes()).await?;
        }
        upstream.flush().await?;
        let mut response = Vec::new();
        upstream.read_to_end(&mut response).await?;
        client.write_all(&response).await?;
        let _ = client.shutdown().await;
        Ok(())
    }

    async fn serve_capture_once(
        body: &'static [u8],
    ) -> (
        String,
        Arc<Mutex<Option<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(None));
        let shared = captured.clone();
        let handle = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let (head, body_in) = read_http(&mut stream).await;
            *shared.lock().unwrap() = Some(format!("{head}\n{body_in}"));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
        });
        (
            format!("http://{}:{}", addr.ip(), addr.port()),
            captured,
            handle,
        )
    }

    fn serve_tls_h2_probe_once(pki: &TestPki) -> (u16, tokio::task::JoinHandle<()>) {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio_rustls::TlsAcceptor;

        let mut sc = tls_server_config(pki, false, false);
        sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(sc));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
            let service = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let body = format!(
                    "{:?};proxy-auth={}",
                    req.version(),
                    req.headers().contains_key("proxy-authorization")
                );
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(200)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            });
            if negotiated_h2 {
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            } else {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            }
        });
        (addr.port(), handle)
    }

    fn serve_h2c_probe_once() -> (u16, tokio::task::JoinHandle<()>) {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let service = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let body = format!(
                    "{:?};proxy-auth={}",
                    req.version(),
                    req.headers().contains_key("proxy-authorization")
                );
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(200)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), service)
                .await;
        });
        (addr.port(), handle)
    }

    fn serve_raw_http_once() -> (u16, Arc<Mutex<Vec<u8>>>, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let shared = captured.clone();
        let handle = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let mut total = 0usize;
            while total < buf.len() {
                let Ok(n) = stream.read(&mut buf[total..]).await else {
                    break;
                };
                total += n;
                if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            *shared.lock().unwrap() = buf[..total].to_vec();
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nraw-tunnel",
                )
                .await;
            let _ = stream.shutdown().await;
        });
        (addr.port(), captured, handle)
    }

    #[test]
    fn proxy_config_validation_and_no_proxy_matching() {
        let empty = ProxyConfig::default();
        assert!(ProxyRuntime::from_config(&empty).unwrap().is_none());

        let cfg = ProxyConfig {
            url: Some("http://user:secret@127.0.0.1:8080".into()),
            no_proxy: vec![
                "localhost".into(),
                ".internal.test".into(),
                "10.0.0.0/8".into(),
                "example.org".into(),
            ],
        };
        let runtime = ProxyRuntime::from_config(&cfg).unwrap().unwrap();
        assert_eq!(runtime.auth.as_ref().unwrap(), "Basic dXNlcjpzZWNyZXQ=");
        assert!(runtime.should_proxy(&"http://public.test/".parse().unwrap()));
        assert!(runtime.should_proxy(&"https://public.test/".parse().unwrap()));
        assert!(!runtime.should_proxy(&"http://localhost/".parse().unwrap()));
        assert!(!runtime.should_proxy(&"http://localhost:1234/".parse().unwrap()));
        assert!(!runtime.should_proxy(&"http://api.internal.test/".parse().unwrap()));
        assert!(!runtime.should_proxy(&"http://10.1.2.3/".parse().unwrap()));
        assert!(!runtime.should_proxy(&"http://example.org/".parse().unwrap()));
        assert!(!runtime.should_proxy(&"http://sub.example.org/".parse().unwrap()));
        assert!(runtime.should_proxy(&"http://notexample.org/".parse().unwrap()));

        // Scheme-less host:port defaults to http://; `*` bypasses everything.
        let star = ProxyConfig {
            url: Some("127.0.0.1:8080".into()),
            no_proxy: vec!["*".into()],
        };
        let runtime = ProxyRuntime::from_config(&star).unwrap().unwrap();
        assert_eq!(runtime.proxy_uri.port_u16(), Some(8080));
        assert!(!runtime.should_proxy(&"http://anything.test/".parse().unwrap()));

        let trailing = ProxyConfig {
            url: Some("http://127.0.0.1:8080/".into()),
            no_proxy: Vec::new(),
        };
        assert!(ProxyRuntime::from_config(&trailing).unwrap().is_some());

        for (url, needle) in [
            ("", "empty"),
            ("   ", "empty"),
            ("socks5://127.0.0.1:1080", "only http://"),
            ("https://proxy.test:443", "only http://"),
            ("http://", "host"),
            ("http://127.0.0.1:0", "non-zero"),
            ("http://127.0.0.1:8080/path", "without path"),
            ("http://127.0.0.1:8080/?q=1", "without path"),
            ("http://127.0.0.1:8080/#fragment", "without path"),
        ] {
            let cfg = ProxyConfig {
                url: Some(url.into()),
                no_proxy: Vec::new(),
            };
            let err = ProxyRuntime::from_config(&cfg).unwrap_err();
            assert!(
                err.contains(needle),
                "proxy url {url:?} error {err:?} should mention {needle:?}"
            );
        }

        // Credentials in rejected URLs are never echoed back.
        for url in [
            "https://user:supersecret@proxy.test:443",
            "http://user:supersecret@127.0.0.1:0",
            "http://user:supersecret@127.0.0.1:notaport",
            "http://user:supersecret@127.0.0.1:8080/path",
            "socks5://user:supersecret@proxy.test:1080",
        ] {
            let cfg = ProxyConfig {
                url: Some(url.into()),
                no_proxy: Vec::new(),
            };
            let err = ProxyRuntime::from_config(&cfg).unwrap_err();
            assert!(!err.contains("supersecret"), "userinfo leaked: {err}");
            assert!(!err.contains("user:"), "userinfo leaked: {err}");
        }
    }

    #[tokio::test]
    async fn http_forward_proxy_uses_absolute_form_and_basic_auth() {
        let (origin, captured, origin_handle) = serve_capture_once(b"via-forward").await;
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;

        let mut cfg = cfg_no_throttle();
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let url: url::Url = format!("{origin}/hello?x=1").parse().unwrap();
        let resp = stack.send(Request::get(url), &policy).await.unwrap();
        origin_handle.await.unwrap();

        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"via-forward");
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "GET");
        assert_eq!(hits[0].target, format!("{origin}/hello?x=1"));
        assert_eq!(hits[0].proxy_auth.as_deref(), Some(expected_auth));
        assert_eq!(hits[0].host.as_deref(), origin.strip_prefix("http://"));
        drop(hits);

        let origin_head = captured.lock().unwrap().clone().unwrap();
        assert!(
            origin_head.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
            "origin must receive origin-form target: {origin_head}"
        );
        assert!(
            header_value(&origin_head, "proxy-authorization").is_none(),
            "proxy credentials must not reach the origin: {origin_head}"
        );
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn redirects_and_session_login_run_through_forward_proxy() {
        let (origin, state) = auth_server().await;
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;
        let mut cfg = session_cfg(&origin);
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let info = stack.login().await.unwrap();
        assert!(info.authenticated, "{info:?}");
        assert_eq!(info.login_status, Some(200));
        assert_eq!(state.logins(), 1);

        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("{origin}/protected").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"secret area");

        let hits = hits.lock().unwrap();
        assert!(hits.len() >= 3, "login redirect + protected: {hits:?}");
        for hit in hits.iter() {
            // `/login` is fetched once (GET, hidden-field prefetch) and then
            // posted; everything else is a GET.
            if hit.target.ends_with("/login") {
                assert!(matches!(hit.method.as_str(), "GET" | "POST"), "{hit:?}");
            } else {
                assert_eq!(hit.method, "GET");
            }
            assert!(
                hit.target.starts_with(&origin),
                "forward proxy requires absolute-form target: {}",
                hit.target
            );
            assert_eq!(hit.proxy_auth.as_deref(), Some(expected_auth));
        }
        assert!(hits
            .iter()
            .any(|h| h.target.ends_with("/login") && h.method == "POST"));
        assert!(hits.iter().any(|h| h.target.ends_with("/protected")));
        assert!(!stack.traffic().is_empty());
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn https_connect_tunnel_custom_ca_and_mtls_work() {
        let pki = test_pki();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = write_pem(&dir, "ca.pem", &pki.ca_pem);
        let cert_path = write_pem(&dir, "client.pem", &pki.client_cert_pem);
        let key_path = write_pem(&dir, "client-key.pem", &pki.client_key_pem);
        let (port, handle) = serve_tls_once(
            tls_server_config(&pki, true, false),
            "200 OK",
            b"mtls-proxy-ok",
        );
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;

        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path);
        cfg.tls.client_cert = Some(cert_path);
        cfg.tls.client_key = Some(key_path);
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"mtls-proxy-ok");

        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "CONNECT");
        assert_eq!(hits[0].target, format!("127.0.0.1:{port}"));
        assert_eq!(hits[0].proxy_auth.as_deref(), Some(expected_auth));
        drop(hits);
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn https_connect_keeps_alpn_h2_and_hides_proxy_auth() {
        let pki = test_pki();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = write_pem(&dir, "ca.pem", &pki.ca_pem);
        let (port, handle) = serve_tls_h2_probe_once(&pki);
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;

        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path);
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("https://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.abort();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"HTTP/2.0;proxy-auth=false");

        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "CONNECT");
        assert_eq!(hits[0].target, format!("127.0.0.1:{port}"));
        assert_eq!(hits[0].proxy_auth.as_deref(), Some(expected_auth));
        drop(hits);
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn h2c_over_proxy_tunnels_with_connect() {
        let (port, handle) = serve_h2c_probe_once();
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;

        let mut cfg = cfg_no_throttle();
        cfg.http.h2c = true;
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("http://127.0.0.1:{port}/").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.abort();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"HTTP/2.0;proxy-auth=false");

        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "CONNECT");
        assert_eq!(hits[0].target, format!("127.0.0.1:{port}"));
        assert_eq!(hits[0].proxy_auth.as_deref(), Some(expected_auth));
        drop(hits);
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn proxy_auth_failures_surface_as_transport_errors() {
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, _hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;

        // Forward HTTP proxy 407.
        let mut cfg = cfg_no_throttle();
        cfg.proxy.url = Some(format!("http://127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let err = stack
            .send(
                Request::get("http://127.0.0.1:9/".parse().unwrap()),
                &policy,
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, SendError::Connect(_) | SendError::Transport(_))
                && msg.contains("proxy error")
                && msg.contains("(407)"),
            "forward 407 must be a proxy transport error: {msg}"
        );

        // CONNECT 407.
        let err = stack
            .send(
                Request::get("https://127.0.0.1:9/".parse().unwrap()),
                &policy,
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, SendError::Connect(_) | SendError::Transport(_))
                && msg.contains("proxy error")
                && msg.contains("(407)"),
            "CONNECT 407 must be a proxy transport error: {msg}"
        );

        // Refused proxy connection surfaces the connector cause.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let mut cfg = cfg_no_throttle();
        cfg.proxy.url = Some(format!("http://127.0.0.1:{dead_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let err = stack
            .send(
                Request::get("http://127.0.0.1:9/".parse().unwrap()),
                &policy,
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(err, SendError::Connect(_) | SendError::Transport(_))
                && msg.contains("proxy error"),
            "dead proxy must be a proxy transport error: {msg}"
        );
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn no_proxy_bypasses_forward_proxy() {
        let (origin, _captured, origin_handle) = serve_capture_once(b"direct-hit").await;
        let (proxy_port, hits, proxy_handle) = spawn_proxy(None).await;
        let mut cfg = cfg_no_throttle();
        cfg.proxy.url = Some(format!("http://127.0.0.1:{proxy_port}"));
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("{origin}/direct").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        origin_handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"direct-hit");
        assert!(
            hits.lock().unwrap().is_empty(),
            "no_proxy destination must bypass the proxy"
        );
        proxy_handle.abort();
    }

    #[tokio::test]
    async fn raw_probes_tunnel_http_and_https_through_connect() {
        // Plain HTTP raw probe must be tunneled with CONNECT and preserve bytes.
        let (origin_port, captured, origin_handle) = serve_raw_http_once();
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw==";
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;
        let mut cfg = cfg_no_throttle();
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let url: url::Url = format!("http://127.0.0.1:{origin_port}/raw?x=1")
            .parse()
            .unwrap();
        let payload =
            b"GET /raw?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Probe: exact\r\nConnection: close\r\n\r\n";
        let outcome = stack
            .send_raw(&url, payload, Duration::from_millis(500))
            .await
            .unwrap();
        origin_handle.await.unwrap();
        assert_eq!(outcome.statuses, vec![200]);
        assert!(outcome.raw.windows(10).any(|w| w == b"raw-tunnel"));
        assert_eq!(
            captured.lock().unwrap().as_slice(),
            payload,
            "raw probe bytes must be preserved through CONNECT"
        );
        {
            let hits = hits.lock().unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].method, "CONNECT");
            assert_eq!(hits[0].target, format!("127.0.0.1:{origin_port}"));
            assert_eq!(hits[0].proxy_auth.as_deref(), Some(expected_auth));
        }
        proxy_handle.abort();

        // HTTPS raw probe: CONNECT tunnel, TLS with custom CA, then raw bytes.
        let pki = test_pki();
        let dir = tempfile::tempdir().unwrap();
        let ca_path = write_pem(&dir, "ca.pem", &pki.ca_pem);
        let (tls_port, tls_handle) = serve_tls_once(
            tls_server_config(&pki, false, false),
            "200 OK",
            b"raw-https-tunnel",
        );
        let (proxy_port, hits, proxy_handle) = spawn_proxy(Some(expected_auth)).await;
        let mut cfg = cfg_no_throttle();
        cfg.tls.ca_file = Some(ca_path);
        cfg.proxy.url = Some(format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"));
        let stack = HttpStack::new(&cfg).unwrap();
        let url: url::Url = format!("https://127.0.0.1:{tls_port}/").parse().unwrap();
        let outcome = stack
            .send_raw(
                &url,
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                Duration::from_millis(500),
            )
            .await
            .unwrap();
        tls_handle.await.unwrap();
        assert_eq!(outcome.statuses, vec![200]);
        assert!(outcome.raw.windows(16).any(|w| w == b"raw-https-tunnel"));
        let hits = hits.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "CONNECT");
        assert_eq!(hits[0].target, format!("127.0.0.1:{tls_port}"));
        assert_eq!(hits[0].proxy_auth.as_deref(), Some(expected_auth));
        drop(hits);
        proxy_handle.abort();
    }

    // ------------------------------------------------------ rewrite fixtures

    async fn read_full_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let Ok(n) = stream.read(&mut chunk).await else {
                return buf;
            };
            if n == 0 {
                return buf;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]);
        let content_length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < head_end + content_length {
            let Ok(n) = stream.read(&mut chunk).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf
    }

    async fn serve_capture_request_once(
        response: &'static [u8],
    ) -> (String, Arc<Mutex<Vec<u8>>>, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let shared = captured.clone();
        let handle = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let raw = read_full_request(&mut stream).await;
            *shared.lock().unwrap() = raw;
            let _ = stream.write_all(response).await;
            let _ = stream.shutdown().await;
        });
        (
            format!("http://{}:{}", addr.ip(), addr.port()),
            captured,
            handle,
        )
    }

    async fn serve_redirect_rewrite_flow(
    ) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let shared = captured.clone();
        let handle = tokio::spawn(async move {
            for index in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let raw = read_full_request(&mut stream).await;
                let text = String::from_utf8_lossy(&raw).to_string();
                let target = text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                shared.lock().unwrap().push(text);
                let response = if index == 0 {
                    "HTTP/1.1 302 Found\r\nLocation: /old-target\r\nSet-Cookie: sid=old; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else if target.starts_with("/new-target") {
                    "HTTP/1.1 200 OK\r\nX-Powered-By: old\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (
            format!("http://{}:{}", addr.ip(), addr.port()),
            captured,
            handle,
        )
    }

    #[test]
    fn rewrite_config_validation_surfaces_at_stack_init() {
        let mut cfg = cfg_no_throttle();
        cfg.rewrite.rules = vec![vane_core::config::RewriteRule {
            pattern: "(".into(),
            replacement: "x".into(),
            ..Default::default()
        }];
        let err = match HttpStack::new(&cfg) {
            Ok(_) => panic!("invalid rewrite regex must fail stack init"),
            Err(err) => err,
        };
        assert!(
            matches!(err, StackInitError::RewriteConfig(_)),
            "expected rewrite config error: {err}"
        );
        assert!(
            err.to_string().contains("rewrite rule #1")
                && err.to_string().contains("invalid regex"),
            "error should identify rule and regex failure: {err}"
        );

        cfg.rewrite.rules = vec![vane_core::config::RewriteRule {
            pattern: String::new(),
            replacement: "x".into(),
            ..Default::default()
        }];
        let err = match HttpStack::new(&cfg) {
            Ok(_) => panic!("empty rewrite pattern must fail stack init"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("empty"), "{err}");
    }

    #[tokio::test]
    async fn request_rewrite_applies_headers_body_and_target() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let (origin, captured, handle) = serve_capture_request_once(response).await;
        let mut cfg = cfg_no_throttle();
        cfg.rewrite.rules = vec![
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Request,
                part: vane_core::RewritePart::Headers,
                pattern: r"(?m)^POST /old\?x=1 HTTP/1\.1".into(),
                replacement: "POST /new?x=1 HTTP/1.1".into(),
                ..Default::default()
            },
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Request,
                part: vane_core::RewritePart::Headers,
                pattern: r"(?m)^X-Rewrite: [^\r\n]*".into(),
                replacement: "X-Rewrite: replaced".into(),
                ..Default::default()
            },
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Request,
                part: vane_core::RewritePart::Body,
                pattern: "hello".into(),
                replacement: "a brand new body".into(),
                regex: false,
                ..Default::default()
            },
        ];
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let raw = b"POST /old?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Rewrite: original\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        let original = Request::from_raw(
            format!("{origin}/old?x=1").parse().unwrap(),
            Bytes::from_static(raw),
        );
        let resp = stack.send(original.clone(), &policy).await.unwrap();
        handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"ok");

        let seen = String::from_utf8_lossy(&captured.lock().unwrap()).to_string();
        assert!(
            seen.starts_with("POST /new?x=1 HTTP/1.1\r\n"),
            "rewritten target line must be sent: {seen}"
        );
        assert_eq!(
            header_value(&seen, "x-rewrite").as_deref(),
            Some("replaced")
        );
        assert!(
            seen.ends_with("a brand new body"),
            "rewritten request body must be sent: {seen}"
        );
        let expected_body_len = "a brand new body".len().to_string();
        assert_eq!(
            header_value(&seen, "content-length").as_deref(),
            Some(expected_body_len.as_str())
        );
        assert_eq!(original.raw().as_ref(), raw, "caller request is untouched");

        let log = stack.traffic();
        assert_eq!(log.len(), 1);
        let logged = String::from_utf8_lossy(log[0].exchange.request.raw()).to_string();
        assert!(
            logged.contains("POST /new?x=1 HTTP/1.1")
                && logged.contains("X-Rewrite: replaced")
                && logged.ends_with("a brand new body"),
            "traffic log must record the effective rewritten request: {logged}"
        );
    }

    #[tokio::test]
    async fn response_rewrite_applies_before_redirects_cookies_and_checks() {
        let (origin, captured, handle) = serve_redirect_rewrite_flow().await;
        let mut cfg = cfg_no_throttle();
        cfg.execution.redirect = RedirectPolicy::Follow;
        cfg.rewrite.rules = vec![
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Response,
                part: vane_core::RewritePart::Headers,
                pattern: r"(?mi)^location: [^\r\n]*".into(),
                replacement: "location: /new-target".into(),
                ..Default::default()
            },
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Response,
                part: vane_core::RewritePart::Headers,
                pattern: "sid=old".into(),
                replacement: "sid=new".into(),
                regex: false,
                ..Default::default()
            },
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Response,
                part: vane_core::RewritePart::Headers,
                pattern: r"(?mi)^x-powered-by: old".into(),
                replacement: "x-powered-by: new".into(),
                ..Default::default()
            },
            vane_core::config::RewriteRule {
                direction: vane_core::RewriteDirection::Response,
                part: vane_core::RewritePart::Body,
                pattern: "hello".into(),
                replacement: "hello rewritten".into(),
                regex: false,
                ..Default::default()
            },
        ];
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("{origin}/start").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.body(), b"hello rewritten");
        assert_eq!(resp.header("x-powered-by"), Some("new"));
        let expected_len = "hello rewritten".len().to_string();
        assert_eq!(
            resp.header("content-length"),
            Some(expected_len.as_str()),
            "rewritten body length must be reflected in Content-Length"
        );

        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen[0].starts_with("GET /start HTTP/1.1\r\n"),
            "first hop: {}",
            seen[0]
        );
        assert!(
            seen[1].starts_with("GET /new-target HTTP/1.1\r\n"),
            "rewritten Location must drive the redirect: {}",
            seen[1]
        );
        assert!(
            seen[1].to_ascii_lowercase().contains("cookie: sid=new"),
            "rewritten Set-Cookie must feed the jar: {}",
            seen[1]
        );
        drop(seen);

        let log = stack.traffic();
        assert_eq!(log.len(), 2);
        let final_logged = log[1].exchange.response.as_ref().unwrap();
        assert_eq!(final_logged.body(), b"hello rewritten");
        assert_eq!(final_logged.header("x-powered-by"), Some("new"));
    }

    #[tokio::test]
    async fn raw_probes_bypass_rewrite_rules() {
        let (port, captured, handle) = serve_raw_http_once();
        let mut cfg = cfg_no_throttle();
        cfg.rewrite.rules = vec![vane_core::config::RewriteRule {
            direction: vane_core::RewriteDirection::Request,
            part: vane_core::RewritePart::Headers,
            pattern: "GET /raw".into(),
            replacement: "POST /rewritten".into(),
            ..Default::default()
        }];
        let stack = HttpStack::new(&cfg).unwrap();
        let url: url::Url = format!("http://127.0.0.1:{port}/raw?x=1").parse().unwrap();
        let payload = b"GET /raw?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let outcome = stack
            .send_raw(&url, payload, Duration::from_millis(500))
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(outcome.statuses, vec![200]);
        assert_eq!(
            captured.lock().unwrap().as_slice(),
            payload,
            "raw framing probes must stay byte-exact under rewrite rules"
        );
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn login_form_extraction_keeps_hidden_fields_and_action() {
        let html = r#"
            <form action="/search"><input name="q"></form>
            <form method="post" action="/session/new">
              <input type="hidden" name="csrf_token" value="t0k3n">
              <input type="hidden" name="__VIEWSTATE" value="vs">
              <input type="text" name="username">
              <input type="password" name="password">
              <input type="checkbox" name="remember">
              <button name="commit" value="Sign in">Sign in</button>
            </form>"#;
        let base: url::Url = "https://app.test/login".parse().unwrap();
        let form = extract_login_form(html, &base, "password");
        assert_eq!(
            form.fields,
            vec![
                ("csrf_token".to_string(), "t0k3n".to_string()),
                ("__VIEWSTATE".to_string(), "vs".to_string()),
                ("commit".to_string(), "Sign in".to_string()),
            ]
        );
        assert_eq!(
            form.action.unwrap().as_str(),
            "https://app.test/session/new"
        );
    }

    #[test]
    fn login_request_merges_prefill_credentials_and_json() {
        let mut cfg = SessionConfig {
            username: Some("alice".into()),
            password: Some("pw".into()),
            ..SessionConfig::default()
        };
        let url: url::Url = "http://app.test/api/login".parse().unwrap();
        let prefill = LoginForm {
            fields: vec![
                ("csrf".into(), "abc".into()),
                ("username".into(), "x".into()),
            ],
            action: None,
        };
        let req = build_login_request(&cfg, &url, &prefill, &[]).unwrap();
        let text = String::from_utf8_lossy(req.raw()).to_string();
        assert!(
            text.ends_with("csrf=abc&username=alice&password=pw"),
            "{text}"
        );
        cfg.login_body_format = "json".into();
        let req = build_login_request(&cfg, &url, &LoginForm::default(), &[]).unwrap();
        let text = String::from_utf8_lossy(req.raw()).to_string();
        assert!(text.contains("Content-Type: application/json"));
        assert!(
            text.ends_with(r#"{"password":"pw","username":"alice"}"#)
                || text.ends_with(r#"{"username":"alice","password":"pw"}"#),
            "{text}"
        );
    }

    #[test]
    fn json_token_paths() {
        let body = br#"{"data":{"token":"abc"},"list":[{"v":7}]}"#;
        assert_eq!(json_token(body, "data.token").as_deref(), Some("abc"));
        assert_eq!(json_token(body, "list.0.v").as_deref(), Some("7"));
        assert_eq!(json_token(body, "data.missing"), None);
        assert_eq!(json_token(b"not json", "a"), None);
    }

    #[test]
    fn decompression_is_bounded() {
        use std::io::Write;
        let plain = vec![b'a'; 100_000];
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&plain).unwrap();
        let gz = enc.finish().unwrap();
        let (out, cut) = decode_body("gzip", &gz, 1_000_000).unwrap();
        assert_eq!(out.len(), 100_000);
        assert!(!cut);
        // Bomb guard: decoded output stops at the limit.
        let (out, cut) = decode_body("gzip", &gz, 4_096).unwrap();
        assert_eq!(out.len(), 4_096);
        assert!(cut);
        assert!(decode_body("gzip", b"not gzip", 100).is_none());
    }

    #[test]
    fn finish_body_strips_encoding_and_fixes_length() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"<html>hello</html>").unwrap();
        let gz = enc.finish().unwrap();
        let mut headers = hyper::http::HeaderMap::new();
        headers.insert("content-encoding", "gzip".parse().unwrap());
        headers.insert("content-length", gz.len().into());
        let limits = BodyLimits::from_config(&HttpConfig::default());
        let body = finish_body(&mut headers, gz, false, &limits);
        assert_eq!(&body[..], b"<html>hello</html>");
        assert!(headers.get("content-encoding").is_none());
        assert_eq!(headers.get("content-length").unwrap(), "18");
    }

    async fn token_server() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut total = 0;
                    loop {
                        let Ok(n) = stream.read(&mut buf[total..]).await else {
                            return;
                        };
                        total += n;
                        if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..total]).to_string();
                    let lower = head.to_ascii_lowercase();
                    let out = if head.starts_with("GET /login ") {
                        let body = "<form method=post action=/api/login><input type=hidden name=csrf value=c5rf><input name=username><input type=password name=password></form>";
                        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    } else if head.starts_with("POST /api/login ") {
                        let body = r#"{"data":{"token":"t0k"}}"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    } else if lower.contains("authorization: bearer t0k")
                        && lower.contains("x-api-key: k1")
                    {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_string()
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    };
                    let _ = stream.write_all(out.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn json_token_login_and_static_headers_apply_to_every_request() {
        let origin = token_server().await;
        let mut cfg = ScanConfig::default();
        cfg.execution.max_requests_per_second = None;
        cfg.http.headers.insert("X-Api-Key".into(), "k1".into());
        cfg.session.enabled = true;
        cfg.session.login_url = Some(format!("{origin}/login"));
        cfg.session.username = Some("alice".into());
        cfg.session.password = Some("pw".into());
        cfg.session.token_json_path = Some("data.token".into());
        let stack = HttpStack::new(&cfg).unwrap();
        let info = stack.login().await.unwrap();
        assert!(info.authenticated, "{info:?}");
        let policy = SendPolicy::from_config(&cfg);
        let resp = stack
            .send(
                Request::get(format!("{origin}/me").parse().unwrap()),
                &policy,
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        // The login POST went to the form's action and carried its CSRF field.
        let login = stack
            .traffic()
            .into_iter()
            .find(|e| e.exchange.request.parsed().method == "POST")
            .unwrap();
        let raw = String::from_utf8_lossy(login.exchange.request.raw()).to_string();
        assert!(raw.starts_with("POST /api/login "), "{raw}");
        assert!(
            raw.ends_with("csrf=c5rf&username=alice&password=pw"),
            "{raw}"
        );
    }

    /// Answers every request with `reply` and records the request heads.
    async fn recorder(reply: String) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (origin, seen)
    }

    const EMPTY_OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    fn credentialed_cfg() -> ScanConfig {
        let mut cfg = ScanConfig::default();
        cfg.http.headers.insert("X-Api-Key".into(), "s3cret".into());
        cfg.session.cookies.insert("sid".into(), "s3cret".into());
        cfg
    }

    #[tokio::test]
    async fn credentials_never_reach_another_origin() {
        let (other, other_seen) = recorder(EMPTY_OK.into()).await;
        let (target, target_seen) = recorder(format!(
            "HTTP/1.1 302 Found\r\nLocation: {other}/cb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ))
        .await;
        for bound in [false, true] {
            let cfg = credentialed_cfg();
            let stack = HttpStack::new(&cfg).unwrap();
            if bound {
                stack.trust_target(&target.parse().unwrap());
            }
            let mut policy = SendPolicy::from_config(&cfg);

            // Scan policy: the off-site redirect is reported, not followed.
            other_seen.lock().unwrap().clear();
            let req = Request::get(format!("{target}/go").parse().unwrap());
            let resp = stack.send(req.clone(), &policy).await.unwrap();
            assert_eq!(resp.status(), 302);
            assert!(other_seen.lock().unwrap().is_empty());

            // Even when following is allowed, credentials stay behind.
            policy.follow_off_site = true;
            stack.send(req, &policy).await.unwrap();
            let seen = other_seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 1);
            assert!(!seen[0].contains("s3cret"), "{}", seen[0]);
        }
        assert!(target_seen
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.contains("x-api-key: s3cret") && r.contains("sid=s3cret")));

        // Bound to a target, requests addressed elsewhere are refused.
        let stack = HttpStack::new(&credentialed_cfg()).unwrap();
        stack.trust_target(&target.parse().unwrap());
        other_seen.lock().unwrap().clear();
        let policy = SendPolicy::from_config(&ScanConfig::default());
        let elsewhere: url::Url = format!("{other}/x").parse().unwrap();
        let err = stack
            .send(Request::get(elsewhere.clone()), &policy)
            .await
            .unwrap_err();
        assert!(matches!(err, SendError::OffSite(_)), "{err:?}");
        assert!(stack
            .send_raw(
                &elsewhere,
                b"GET / HTTP/1.1\r\n\r\n",
                Duration::from_secs(1)
            )
            .await
            .is_err());
        assert!(other_seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn open_proxy_probes_go_to_the_target_not_the_named_host() {
        let (other, other_seen) = recorder(EMPTY_OK.into()).await;
        let (target, target_seen) = recorder(EMPTY_OK.into()).await;
        let cfg = credentialed_cfg();
        let stack = HttpStack::new(&cfg).unwrap();
        stack.trust_target(&target.parse().unwrap());
        let probe = Request::from_raw(
            target.parse().unwrap(),
            Bytes::from(format!("GET {other}/meta HTTP/1.1\r\nHost: x\r\n\r\n")),
        );
        let resp = stack
            .send(probe, &SendPolicy::from_config(&cfg))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(
            other_seen.lock().unwrap().is_empty(),
            "named host contacted"
        );
        let seen = target_seen.lock().unwrap();
        assert!(
            seen[0].starts_with(&format!("get {other}/meta ")),
            "{}",
            seen[0]
        );
        assert!(!seen[0].contains("s3cret"), "a real proxy would forward it");
    }

    #[test]
    fn same_site_allows_only_the_https_upgrade() {
        let same = |d: &str, h: &str| same_site(&d.parse().unwrap(), &h.parse().unwrap());
        assert!(same("https://a.test/x", "https://A.test/"));
        assert!(same("https://a.test/", "http://a.test/"));
        assert!(!same("http://a.test/", "https://a.test/"), "downgrade");
        assert!(!same("https://a.test:8443/", "https://a.test/"));
        assert!(!same("https://a.test.evil.test/", "https://a.test/"));
        assert!(!same("https://api.a.test/", "https://a.test/"));
    }

    #[tokio::test]
    async fn state_changing_requests_are_not_sent_twice() {
        // The server reads each request and hangs up without answering.
        let (origin, seen) = recorder(String::new()).await;
        let cfg = ScanConfig::default();
        let stack = HttpStack::new(&cfg).unwrap();
        let policy = SendPolicy::from_config(&cfg);
        let url: url::Url = format!("{origin}/order").parse().unwrap();
        let post = Request::from_raw(
            url.clone(),
            Bytes::from("POST /order HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\na=1"),
        );
        assert!(stack.send(post, &policy).await.is_err());
        assert_eq!(seen.lock().unwrap().len(), 1, "POST sent once");
        assert!(stack.send(Request::get(url), &policy).await.is_err());
        assert_eq!(seen.lock().unwrap().len(), 4, "GET retried twice");
    }

    /// Login server issuing `sid=N`. With `exclusive`, only the newest session
    /// is valid. `/account` greets valid sessions.
    async fn login_server(exclusive: bool) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let newest = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let sid = head
                    .split("sid=")
                    .nth(1)
                    .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
                    .unwrap_or(0usize);
                let (extra, body) = if head.starts_with("POST /login") {
                    let id = newest.fetch_add(1, Ordering::SeqCst) + 1;
                    (format!("Set-Cookie: sid={id}\r\n"), "Welcome".to_string())
                } else {
                    let last = newest.load(Ordering::SeqCst);
                    let valid = sid > 0 && if exclusive { sid == last } else { sid <= last };
                    let text = if valid {
                        format!("Welcome {sid}, your balance is low")
                    } else {
                        "Sign in".into()
                    };
                    (String::new(), text)
                };
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        origin
    }

    #[tokio::test]
    async fn parallel_sessions_are_separate_and_respect_single_session_apps() {
        for (exclusive, expected) in [(false, MAX_SESSIONS), (true, 1)] {
            let origin = login_server(exclusive).await;
            let mut cfg = ScanConfig::default();
            cfg.session.enabled = true;
            cfg.session.login_url = Some(format!("{origin}/login"));
            cfg.session.username = Some("u".into());
            cfg.session.password = Some("p".into());
            cfg.session.success_indicator = Some("Welcome".into());
            cfg.session.check_url = Some(format!("{origin}/account"));
            let stack = HttpStack::new(&cfg).unwrap();
            assert!(stack.login().await.unwrap().authenticated);
            let target: url::Url = origin.parse().unwrap();
            assert_eq!(stack.open_sessions(&target, &[]).await, expected);

            let policy = SendPolicy::from_config(&cfg);
            let account = Request::get(format!("{origin}/account").parse().unwrap());
            let mut seen = std::collections::HashSet::new();
            for slot in 0..expected {
                let resp = in_session(slot, stack.send(account.clone(), &policy))
                    .await
                    .unwrap();
                let body = String::from_utf8_lossy(resp.body()).into_owned();
                assert!(body.starts_with("Welcome "), "slot {slot}: {body}");
                seen.insert(body);
            }
            assert_eq!(seen.len(), expected, "every slot has its own session");

            // Without proof that sessions coexist, the scan stays on one.
            cfg.session.check_url = None;
            let stack = HttpStack::new(&cfg).unwrap();
            stack.login().await.unwrap();
            assert_eq!(stack.open_sessions(&target, &[]).await, 1);
            // A page that only shows its content with a login is proof.
            let account = target.join("/account").unwrap();
            let pages = [target.clone(), account];
            assert_eq!(stack.open_sessions(&target, &pages).await, expected);
        }
    }

    #[tokio::test]
    async fn a_hung_request_does_not_hold_up_the_scan() {
        // Like PHP: one request per session at a time, and `/hang` never ends.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let locked = Arc::new(Mutex::new(std::collections::HashSet::<String>::new()));
        let next = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (locked, next) = (locked.clone(), next.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let session = text.split("sid=").nth(1).map(|v| {
                        v.chars()
                            .take_while(char::is_ascii_alphanumeric)
                            .collect::<String>()
                    });
                    let id = session
                        .unwrap_or_else(|| format!("s{}", next.fetch_add(1, Ordering::SeqCst)));
                    let hang =
                        text.starts_with("GET /hang") || locked.lock().unwrap().contains(&id);
                    if hang {
                        locked.lock().unwrap().insert(id.clone());
                        std::future::pending::<()>().await;
                    }
                    let _ = socket
                        .write_all(format!("HTTP/1.1 200 OK\r\nSet-Cookie: sid={id}\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok").as_bytes())
                        .await;
                });
            }
        });
        let stack = HttpStack::new(&ScanConfig::default()).unwrap();
        let mut policy = SendPolicy::from_config(&ScanConfig::default());
        policy.timeout = Duration::from_millis(200);
        let get = |path: &str| Request::get(format!("{origin}{path}").parse().unwrap());
        assert!(stack.send(get("/"), &policy).await.is_ok());
        assert!(matches!(
            stack.send(get("/hang"), &policy).await,
            Err(SendError::Timeout(_))
        ));
        assert!(stack.send(get("/"), &policy).await.is_ok(), "new session");
    }
}
