//! Active-check contract and scoped audit I/O.
//!
//! `Check` (passive) observes an exchange; `ActiveCheck` drives requests
//! through [`AuditHttp`] — the same politeness/session/redirect envelope the
//! crawler uses, so no check can bypass the scan's throttling.

use crate::http::{HttpExchange, Request, Response};
use crate::insertion::InsertionPoint;
use crate::issue::Finding;
use crate::oast::Oast;
use crate::task::CheckScope;
use crate::Phase;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use url::Url;

/// Outcome of a raw HTTP/1.1 probe sent over a fresh TCP connection.
///
/// Smuggling/desync checks need direct control over framing bytes and response
/// parsing; the scoped stack still owns the socket, politeness slots, and
/// timeout. `statuses` contains complete responses parsed in arrival order,
/// `timed_out` is true only when the read deadline expired before any complete
/// response arrived, and `raw` preserves the exact response bytes for evidence.
#[derive(Debug, Clone)]
pub struct RawProbeOutcome {
    pub statuses: Vec<u16>,
    pub raw: Vec<u8>,
    pub first_byte_elapsed: Option<Duration>,
    pub elapsed: Duration,
    pub timed_out: bool,
}

/// An HTTP/2 `POST` whose headers and body may contradict each other.
#[derive(Debug, Clone, Default)]
pub struct H2Probe {
    /// Sent as they are, after the pseudo-headers.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// What became of an [`H2Probe`].
#[derive(Debug, Clone, Default)]
pub struct H2ProbeOutcome {
    /// The server speaks HTTP/2; nothing was sent otherwise.
    pub supported: bool,
    pub answered: bool,
    /// Known only for the most common codes.
    pub status: Option<u16>,
    /// The request or the connection was ended by the server.
    pub refused: bool,
    pub timed_out: bool,
    pub elapsed: Duration,
}

/// Scoped send interface handed to active checks. Implementations enforce
/// the task's throttle, per-host concurrency, timeout, and traffic logging.
pub trait AuditHttp: Send + Sync {
    fn send<'a>(
        &'a self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>>;

    /// The configured headers that say who is scanning. Requests written byte
    /// by byte ([`send_raw`](Self::send_raw), [`send_h2`](Self::send_h2)) are
    /// sent as they are, so their builders must add these themselves. Headers
    /// that may sign the scanner in are left out.
    fn identification(&self, url: &Url) -> Vec<(String, String)> {
        let _ = url;
        Vec::new()
    }

    /// Send raw request bytes over a fresh TCP connection to `url` and read
    /// HTTP responses until one completes (plus a short idle grace for any
    /// pipelined/smuggled follow-up response) or `timeout` expires. The
    /// default rejects raw probing so in-memory doubles need no boilerplate.
    fn send_raw<'a>(
        &'a self,
        url: Url,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<RawProbeOutcome>> + Send + 'a>> {
        let _ = (url, payload, timeout);
        Box::pin(async { anyhow::bail!("raw HTTP probes are not supported by this HTTP client") })
    }

    /// Send one HTTP/2 request over its own connection, frame by frame.
    fn send_h2<'a>(
        &'a self,
        url: Url,
        probe: H2Probe,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<H2ProbeOutcome>> + Send + 'a>> {
        let _ = (url, probe, timeout);
        Box::pin(async { Ok(H2ProbeOutcome::default()) })
    }

    /// A handle for response-time measurements: while it is held, the audit
    /// runner sends nothing else, so concurrent load cannot distort timings.
    /// The default (single-request clients, test doubles) just forwards.
    fn quiet<'a>(&'a self) -> Pin<Box<dyn Future<Output = Box<dyn AuditHttp + 'a>> + Send + 'a>> {
        Box::pin(async move { Box::new(Forward(self)) as Box<dyn AuditHttp + 'a> })
    }
}

struct Forward<'a, T: ?Sized>(&'a T);

impl<T: AuditHttp + ?Sized> AuditHttp for Forward<'_, T> {
    fn send<'a>(
        &'a self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>> {
        self.0.send(request)
    }

    fn identification(&self, url: &Url) -> Vec<(String, String)> {
        self.0.identification(url)
    }

    fn send_raw<'a>(
        &'a self,
        url: Url,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<RawProbeOutcome>> + Send + 'a>> {
        self.0.send_raw(url, payload, timeout)
    }

    fn send_h2<'a>(
        &'a self,
        url: Url,
        probe: H2Probe,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<H2ProbeOutcome>> + Send + 'a>> {
        self.0.send_h2(url, probe, timeout)
    }

    // Re-wrap the inner client: the default would nest `Forward` forever.
    fn quiet<'a>(&'a self) -> Pin<Box<dyn Future<Output = Box<dyn AuditHttp + 'a>> + Send + 'a>> {
        Box::pin(async move { Box::new(Forward(self.0)) as Box<dyn AuditHttp + 'a> })
    }
}

/// What an active check sees: the base exchange, the insertion points, the
/// catalog, a scoped HTTP handle, and the OAST handle (when enabled).
///
/// `insertion_point` is set for `CheckScope::InsertionPoint` checks.
/// `insertion_points` is the full derived set; Request-scope checks (blind
/// probes that must fan out and then wait once for callbacks) use it.
pub struct ActiveCheckContext<'a> {
    pub exchange: &'a HttpExchange,
    pub insertion_point: Option<&'a InsertionPoint>,
    pub insertion_points: &'a [InsertionPoint],
    pub catalog: &'a dyn crate::check::Catalog,
    pub http: &'a dyn AuditHttp,
    pub oast: Option<&'a dyn Oast>,
    /// Second-order probes register here; the runner revisits after the
    /// active stage. `None` when stored detection is not selected.
    pub stored: Option<&'a crate::stored::StoredRegistry>,
}

impl<'a> ActiveCheckContext<'a> {
    /// Prefilled finding anchored at the audited parameter.
    pub fn finding(
        &self,
        issue_def_id: u32,
        detail: String,
        confidence: crate::issue::Confidence,
    ) -> Finding {
        let def = self.catalog.lookup(issue_def_id);
        Finding {
            issue_def_id,
            name: def
                .as_ref()
                .map(|d| d.name.clone())
                .unwrap_or_else(|| format!("unknown #{issue_def_id}")),
            severity: def
                .as_ref()
                .map(|d| d.typical_severity)
                .unwrap_or(crate::issue::Severity::Info),
            confidence,
            detail,
            remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
            url: self.exchange.request.url.clone(),
            parameter: self.insertion_point.map(|ip| ip.name.clone()),
            evidence: vec![self.exchange.clone()],
            oast: vec![],
            cwe: def
                .map(|d| d.cwe.iter().cloned().collect())
                .unwrap_or_default(),
        }
    }
}

/// The active check contract: per-insertion-point (or per-request) probes.
pub trait ActiveCheck: Send + Sync {
    fn id(&self) -> &str;
    fn phase(&self) -> Phase;
    fn scope(&self) -> CheckScope;
    fn issue_def_id(&self) -> u32;
    /// True when the check needs the out-of-band listener. The runner starts
    /// OAST only if a selected check declares it.
    fn uses_oast(&self) -> bool {
        false
    }
    /// Run over one (exchange, insertion point) unit. For
    /// `CheckScope::Request` checks the insertion point is None.
    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Vec<Finding>> + Send + 'a>>;
}
