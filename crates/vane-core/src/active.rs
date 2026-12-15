//! Active-check contract and scoped audit I/O.
//!
//! `Check` (passive) observes an exchange; `ActiveCheck` drives requests
//! through [`AuditHttp`] — the same politeness/session/redirect envelope the
//! crawler uses, so no check can bypass the scan's throttling. Phase 2 adds
//! this beside the passive contract without touching it.

use crate::http::{HttpExchange, Request, Response};
use crate::insertion::InsertionPoint;
use crate::issue::Finding;
use crate::oast::Oast;
use crate::task::CheckScope;
use crate::Phase;
use std::future::Future;
use std::pin::Pin;

/// Scoped send interface handed to active checks. Implementations enforce
/// the task's throttle, per-host concurrency, timeout, and traffic logging.
pub trait AuditHttp: Send + Sync {
    fn send<'a>(
        &'a self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>>;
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
    fn id(&self) -> &'static str;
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
