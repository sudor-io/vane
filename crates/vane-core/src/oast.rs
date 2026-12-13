//! Out-of-band application security testing (OAST) contracts.
//!
//! Blind vulnerabilities (SSRF, blind XXE, blind command injection, JNDI
//! lookups) produce no visible response difference. The only reliable proof is
//! a callback: the target makes a DNS or HTTP request to a host we control.
//!
//! The domain crate stays I/O-free: it defines the payload/binding types and
//! the [`Oast`] handle that checks receive. The listener, poller, and
//! correlator live in `vane-oast`.

use crate::issue::OastInteraction;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// Interactions grouped by payload id.
pub type OastHits = Vec<(String, Vec<OastInteraction>)>;

/// Boxed future returned by [`Oast::wait_any`].
pub type OastWaitFuture<'a> = Pin<Box<dyn Future<Output = OastHits> + Send + 'a>>;

/// Metadata bound to one minted payload. Kept until a late interaction can be
/// turned into a finding after the check that minted it has finished.
#[derive(Debug, Clone)]
pub struct OastSpec {
    pub issue_def_id: u32,
    /// URL of the audited request (finding anchor).
    pub url: String,
    /// Insertion point / parameter the payload was injected into.
    pub parameter: Option<String>,
    /// Human description of the probe, used in finding detail text.
    pub detail: String,
}

/// A callback address pair: one DNS name and one HTTP URL, both unique to this
/// payload so interactions are unambiguously attributable.
#[derive(Debug, Clone)]
pub struct OastPayload {
    pub id: String,
    /// `<id>.<zone>` — for DNS/scheme-based sinks (JNDI, blind cmdi hosts).
    pub domain: String,
    /// Full HTTP URL to inject into URL sinks (SSRF, XXE SYSTEM ids).
    pub url: String,
    /// `host:port` authority of the HTTP listener, for shell payloads.
    pub authority: String,
}

/// Scoped out-of-band testing handle handed to active checks.
///
/// Mirrors the `AuditHttp` design: checks cannot start/stop listeners or
/// choose their own correlation policy, they only mint payloads and wait.
pub trait Oast: Send + Sync {
    /// Mint a unique callback payload bound to `spec`.
    fn mint(&self, spec: OastSpec) -> OastPayload;

    /// How long a check should wait for an in-flight callback before giving
    /// up and leaving the rest to [`Oast::late_interactions`].
    fn timeout(&self) -> Duration;

    /// Poll until at least one of `ids` has an interaction or `timeout`
    /// elapses. Returns `(payload_id, interactions)` for ids that fired and
    /// marks them reported.
    fn wait_any<'a>(&'a self, ids: &'a [String], timeout: Duration) -> OastWaitFuture<'a>;

    /// Interactions that arrived after their check finished waiting. The
    /// runner turns these into findings at the end of the scan.
    fn late_interactions(&self) -> Vec<(OastSpec, Vec<OastInteraction>)>;
}
