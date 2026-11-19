//! Check contract and audit context.
//!
//! Phase 1 checks are synchronous pure analysis over an observed exchange.
//! The contract is deliberately shaped so the Phase 2 active extension
//! (async, insertion-point scope, scoped HTTP access) is an additive change,
//! not a rewrite.

use crate::http::HttpExchange;
use crate::issue::{Confidence, Finding, Severity};
use crate::task::CheckScope;
use crate::Phase;

/// Issue-definition metadata (catalog entry, data-driven).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IssueDef {
    pub id: u32,
    pub slug: String,
    pub name: String,
    pub typical_severity: Severity,
    pub cwe: Vec<String>,
    pub phase: String,
    pub summary: String,
    pub references: Vec<String>,
}

/// What a check sees. Passive checks get the observed exchange; later
/// phases add insertion points, an OAST handle, and a scoped HTTP stack.
pub struct CheckContext<'a> {
    pub exchange: &'a HttpExchange,
    pub catalog: &'a dyn Catalog,
}

impl<'a> CheckContext<'a> {
    /// Build a finding prefilled from the catalog entry `issue_def_id`.
    pub fn finding(&self, issue_def_id: u32, detail: String, confidence: Confidence) -> Finding {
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
                .unwrap_or(Severity::Info),
            confidence,
            detail,
            remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
            url: self.exchange.request.url.clone(),
            parameter: None,
            evidence: vec![self.exchange.clone()],
            oast: vec![],
            cwe: def
                .map(|d| d.cwe.iter().cloned().collect())
                .unwrap_or_default(),
        }
    }
}

/// Catalog of issue definitions (id → metadata).
pub trait Catalog: Send + Sync {
    fn lookup(&self, id: u32) -> Option<IssueDef>;
    fn all(&self) -> Vec<IssueDef>;
}

/// The check contract. `run` performs no I/O in Phase 1; it observes an
/// exchange and returns evidence-backed findings.
pub trait Check: Send + Sync {
    /// Stable check identifier, e.g. "cookies.httponly".
    fn id(&self) -> &'static str;
    fn phase(&self) -> Phase;
    fn scope(&self) -> CheckScope;
    fn issue_def_id(&self) -> u32;
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding>;
}
