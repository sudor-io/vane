//! HTTP proxy routing: forward-form `http://` requests and `CONNECT`
//! tunnels for `https://`, h2c, and raw framing probes.
//!
//! Routing decisions use `hyper-util`'s `Matcher` for NO_PROXY semantics.
//! The connector wraps the upstream proxy connection: plain HTTP returns a
//! stream marked `proxied` (hyper writes absolute-form request targets), while
//! HTTPS/h2c perform an HTTP/1.1 CONNECT handshake first and leave the stream
//! unmarked so TLS/HTTP2 runs against the destination as usual.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::header::HeaderValue;
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tower_service::Service;
use vane_core::config::ProxyConfig;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECT_HEADER: usize = 16 * 1024;

/// Validated proxy settings shared by the HTTP clients and raw probes.
#[derive(Debug)]
pub(crate) struct ProxyRuntime {
    matcher: Matcher,
    pub(crate) proxy_uri: Uri,
    pub(crate) auth: Option<HeaderValue>,
}

impl ProxyRuntime {
    /// Validate and normalize `ProxyConfig`. Errors never echo userinfo.
    pub(crate) fn from_config(cfg: &ProxyConfig) -> Result<Option<Self>, String> {
        let Some(raw) = cfg.url.as_deref().map(str::trim) else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err("proxy.url is empty".into());
        }
        let normalized = if raw.contains("://") {
            raw.to_string()
        } else {
            format!("http://{raw}")
        };
        let parsed = url::Url::parse(&normalized).map_err(|e| format!("invalid proxy URL: {e}"))?;
        if parsed.scheme() != "http" {
            return Err(format!(
                "unsupported proxy scheme '{}': only http:// proxies are supported",
                parsed.scheme()
            ));
        }
        if parsed.host_str().is_none() {
            return Err("proxy URL is missing a host".into());
        }
        if parsed.port() == Some(0) {
            return Err("proxy URL port must be non-zero".into());
        }
        if !matches!(parsed.path(), "" | "/")
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(
                "proxy URL must be an http://host[:port] endpoint without path, query, or fragment"
                    .into(),
            );
        }

        // `Matcher` strips userinfo and encodes Basic auth; use it to derive
        // the connect URI and `Proxy-Authorization` header without hand-rolling
        // base64 or percent decoding.
        let all_only = Matcher::builder().all(normalized.clone()).build();
        let probe = all_only
            .intercept(&proxy_probe_uri())
            .ok_or_else(|| "invalid proxy URL".to_string())?;
        let proxy_uri = probe.uri().clone();
        if proxy_uri.host().is_none() {
            return Err("proxy URL is missing a host".into());
        }
        let auth = probe.basic_auth().cloned();
        let matcher = Matcher::builder()
            .all(normalized)
            .no(cfg.no_proxy.join(","))
            .build();
        Ok(Some(Self {
            matcher,
            proxy_uri,
            auth,
        }))
    }

    pub(crate) fn should_proxy(&self, uri: &Uri) -> bool {
        self.matcher.intercept(uri).is_some()
    }
}

fn proxy_probe_uri() -> Uri {
    "http://proxy-probe.invalid/"
        .parse()
        .expect("static probe URI is valid")
}

/// Destination TCP stream returned by a proxy connector. For forwarded HTTP it
/// carries `proxied` metadata so hyper emits absolute-form request targets; for
/// CONNECT tunnels the metadata stays unproxied.
pub(crate) struct ProxyStream {
    io: TokioIo<TunnelStream>,
    proxied: bool,
}

impl ProxyStream {
    fn new(stream: TunnelStream, proxied: bool) -> Self {
        Self {
            io: TokioIo::new(stream),
            proxied,
        }
    }
}

impl Connection for ProxyStream {
    fn connected(&self) -> Connected {
        Connected::new().proxy(self.proxied)
    }
}

impl Read for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        Read::poll_read(Pin::new(&mut this.io), cx, buf)
    }
}

impl Write for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();
        Write::poll_write(Pin::new(&mut this.io), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        Write::poll_flush(Pin::new(&mut this.io), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        Write::poll_shutdown(Pin::new(&mut this.io), cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.inner().is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();
        Write::poll_write_vectored(Pin::new(&mut this.io), cx, bufs)
    }
}

/// Connector that always connects to the configured HTTP proxy, forwarding
/// plain HTTP or opening a CONNECT tunnel when `tunnel_http` is set (used for
/// h2c, which must speak HTTP/2 directly to the destination).
#[derive(Clone)]
pub(crate) struct ProxyConnector {
    inner: HttpConnector,
    proxy_uri: Uri,
    auth: Option<HeaderValue>,
    tunnel_http: bool,
}

impl ProxyConnector {
    pub(crate) fn new(proxy_uri: Uri, auth: Option<HeaderValue>, tunnel_http: bool) -> Self {
        let mut inner = HttpConnector::new();
        inner.set_connect_timeout(Some(CONNECT_TIMEOUT));
        inner.set_nodelay(true);
        inner.enforce_http(false);
        Self {
            inner,
            proxy_uri,
            auth,
            tunnel_http,
        }
    }
}

impl Service<Uri> for ProxyConnector {
    type Response = ProxyStream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<ProxyStream, io::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        self.inner
            .poll_ready(cx)
            .map_err(|e| io::Error::other(format!("proxy error: {e}")))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let mut inner = self.inner.clone();
        let proxy_uri = self.proxy_uri.clone();
        let auth = self.auth.clone();
        let tunnel_http = self.tunnel_http;
        Box::pin(async move {
            let scheme = dst.scheme_str().unwrap_or("");
            let is_http = scheme == "http";
            let is_https = scheme == "https";
            if !is_http && !is_https {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("proxy error: unsupported destination scheme '{scheme}'"),
                ));
            }
            let io = inner.call(proxy_uri).await.map_err(|e| {
                io::Error::other(format!("proxy error: connecting to proxy failed: {e}"))
            })?;
            let mut tcp = io.into_inner();
            let tunnel = is_https || (is_http && tunnel_http);
            if !tunnel {
                return Ok(ProxyStream::new(TunnelStream::new(tcp, Vec::new()), true));
            }
            let host = dst.host().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy error: destination has no host",
                )
            })?;
            let port = dst.port_u16().unwrap_or(if is_https { 443 } else { 80 });
            let prefetched = tokio::time::timeout(
                CONNECT_TIMEOUT,
                connect_tunnel(&mut tcp, host, port, auth.as_ref()),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "proxy error: CONNECT tunnel timed out",
                )
            })??;
            Ok(ProxyStream::new(TunnelStream::new(tcp, prefetched), false))
        })
    }
}

/// TCP stream with optional bytes already read past a CONNECT response header.
pub(crate) struct TunnelStream {
    inner: TcpStream,
    prefetched: Vec<u8>,
    pos: usize,
}

impl TunnelStream {
    pub(crate) fn new(inner: TcpStream, prefetched: Vec<u8>) -> Self {
        Self {
            inner,
            prefetched,
            pos: 0,
        }
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        if this.pos < this.prefetched.len() {
            let n = {
                let remaining = &this.prefetched[this.pos..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                n
            };
            this.pos += n;
            if this.pos >= this.prefetched.len() {
                this.prefetched.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Open a CONNECT tunnel to `target_host:target_port` through the proxy for
/// raw framing probes (which must preserve the exact payload bytes).
pub(crate) async fn connect_tunnel_stream(
    proxy_uri: &Uri,
    auth: Option<&HeaderValue>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> io::Result<TunnelStream> {
    let host = proxy_uri
        .host()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy URL has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = proxy_uri.port_u16().unwrap_or(80);
    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("proxy error: connecting to proxy {host}:{port} timed out"),
            )
        })?
        .map_err(|e| io::Error::new(e.kind(), format!("proxy error: {e}")))?;
    let prefetched = tokio::time::timeout(
        timeout,
        connect_tunnel(&mut tcp, target_host, target_port, auth),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "proxy error: CONNECT tunnel timed out",
        )
    })??;
    Ok(TunnelStream::new(tcp, prefetched))
}

async fn connect_tunnel(
    tcp: &mut TcpStream,
    host: &str,
    port: u16,
    auth: Option<&HeaderValue>,
) -> io::Result<Vec<u8>> {
    let authority = format_authority(host, port);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    if let Some(auth) = auth {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(auth.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    tcp.write_all(&request).await.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("proxy error: writing CONNECT failed: {e}"),
        )
    })?;
    tcp.flush().await.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("proxy error: flushing CONNECT failed: {e}"),
        )
    })?;

    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 2048];
    loop {
        let n = tcp.read(&mut chunk).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("proxy error: reading CONNECT response failed: {e}"),
            )
        })?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy error: proxy closed connection during CONNECT",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let first_line = buf[..pos]
                .split(|&b| b == b'\r' || b == b'\n')
                .next()
                .unwrap_or(&[]);
            let line = String::from_utf8_lossy(first_line);
            let mut parts = line.split_whitespace();
            let version = parts.next().unwrap_or("");
            let code = parts.next().and_then(|c| c.parse::<u16>().ok());
            if !version.starts_with("HTTP/1.") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy error: malformed CONNECT response",
                ));
            }
            return match code {
                Some(200) => Ok(buf[head_end..].to_vec()),
                Some(407) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "proxy error: proxy authentication required (407)",
                )),
                Some(c) => Err(io::Error::other(format!(
                    "proxy error: CONNECT failed with HTTP {c}"
                ))),
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy error: malformed CONNECT response status",
                )),
            };
        }
        if buf.len() > MAX_CONNECT_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy error: CONNECT response headers too large",
            ));
        }
    }
}

fn format_authority(host: &str, port: u16) -> String {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
