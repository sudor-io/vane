//! vane-audit — the scan runner.
//!
//! Phase 1 pipeline: crawl → passive checks per exchange → consolidation →
//! findings. Phase gating decides which checks run; every skip is recorded
//! (coverage accounting), and the whole run honors a cancellation token.

use std::collections::HashMap;
use tokio_util::sync::CancellationToken;
use vane_checks::TomlCatalog;
use vane_core::check::{Check, CheckContext};
use vane_core::issue::{ConsolidationAction, Finding, FindingFingerprint};
use vane_core::{Phase, ScanConfig};
use vane_crawl::{crawl, CrawlLimits, SiteMap};
use vane_http::{HttpStack, SendPolicy};

/// One phase's outcome over the scan (coverage accounting).
#[derive(Debug, Clone)]
pub struct PhaseCoverage {
    pub phase: Phase,
    pub checks_run: usize,
    pub findings_raised: usize,
    /// (check id, reason) for checks that did not run.
    pub skipped: Vec<(String, String)>,
}

/// Final scan result.
pub struct ScanOutput {
    pub target: String,
    pub sitemap: SiteMap,
    pub findings: Vec<Finding>,
    pub crawl_errors: Vec<(String, String)>,
    pub coverage: Vec<PhaseCoverage>,
}

/// Run a passive (Phase 1) scan.
pub async fn run_passive_scan(
    target: url::Url,
    config: ScanConfig,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
) -> anyhow::Result<ScanOutput> {
    let catalog = TomlCatalog::embedded();
    #[allow(clippy::let_and_return)]
    let stack = HttpStack::new(&config);
    let policy = SendPolicy::from_config(&config);
    let limits = CrawlLimits::from_config(&config);

    on_progress(format!("crawling {}", target));
    let result = crawl(target.clone(), &stack, &policy, &limits, |page| {
        on_progress(format!(
            "fetched {} (depth {})",
            page.exchange.request.url, page.depth
        ));
    })
    .await;
    on_progress(format!(
        "crawl complete: {} pages, {} errors",
        result.sitemap.pages.len(),
        result.errors.len()
    ));

    // Select checks by phase gating.
    let checks = vane_checks::checks::all_checks();
    let phases = Phase::enabled_phases(&config);
    let selected: Vec<&dyn Check> = checks
        .iter()
        .filter(|c| phases.contains(&c.phase()))
        .map(|c| c.as_ref())
        .collect();
    let skipped: Vec<(String, String)> = checks
        .iter()
        .filter(|c| !phases.contains(&c.phase()))
        .map(|c| {
            (
                c.id().to_string(),
                format!("phase {} not enabled", c.phase().code()),
            )
        })
        .collect();

    // Run passive checks over every crawled exchange.
    let mut findings: Vec<Finding> = Vec::new();
    let mut per_phase: HashMap<Phase, (usize, usize)> = HashMap::new();
    for page in &result.sitemap.pages {
        if cancel.is_cancelled() {
            on_progress("cancelled".into());
            break;
        }
        let ctx = CheckContext {
            exchange: &page.exchange,
            catalog: &catalog,
        };
        for check in &selected {
            if cancel.is_cancelled() {
                break;
            }
            let raised = check.run(&ctx);
            let entry = per_phase.entry(check.phase()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += raised.len();
            findings.extend(raised);
        }
    }

    let coverage: Vec<PhaseCoverage> = phases
        .iter()
        .map(|p| {
            let (run, raised) = per_phase.get(p).copied().unwrap_or((0, 0));
            PhaseCoverage {
                phase: *p,
                checks_run: run,
                findings_raised: raised,
                skipped: skipped.clone(),
            }
        })
        .collect();

    let findings = consolidate(findings);
    on_progress(format!("{} findings after consolidation", findings.len()));

    Ok(ScanOutput {
        target: target.to_string(),
        sitemap: result.sitemap,
        crawl_errors: result.errors,
        findings,
        coverage,
    })
}

/// Dedup by fingerprint; same-key findings merge into the richest instance.
pub fn consolidate(mut findings: Vec<Finding>) -> Vec<Finding> {
    let mut by_fp: HashMap<FindingFingerprint, usize> = HashMap::new();
    let mut out: Vec<Finding> = Vec::new();
    for f in findings.drain(..) {
        let fp = f.fingerprint();
        match by_fp.get(&fp) {
            Some(&idx) => match vane_core::issue::default_consolidation(&f, &out[idx]) {
                ConsolidationAction::KeepNew => out[idx] = f,
                ConsolidationAction::MergeDetails => {
                    let existing = &mut out[idx];
                    if f.confidence > existing.confidence {
                        existing.confidence = f.confidence;
                    }
                    existing.evidence.extend(f.evidence);
                    existing.oast.extend(f.oast);
                }
                ConsolidationAction::KeepExisting | ConsolidationAction::KeepBoth => {}
            },
            None => {
                by_fp.insert(fp, out.len());
                out.push(f);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
    use vane_core::issue::Confidence;

    fn finding_with(url: &str, conf: Confidence) -> Finding {
        let u: url::Url = url.parse().unwrap();
        Finding {
            issue_def_id: 1,
            name: "X".into(),
            severity: vane_core::issue::Severity::Low,
            confidence: conf,
            detail: "d".into(),
            remediation: "r".into(),
            url: u.clone(),
            parameter: None,
            evidence: vec![HttpExchange::observed(
                Request::get(u),
                Response::from_raw(
                    Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\n"),
                    ResponseMeta::unmeasured(),
                ),
            )],
            oast: vec![],
            cwe: Default::default(),
        }
    }

    #[test]
    fn consolidate_merges_same_fingerprint() {
        let a = finding_with("http://t.test/a", Confidence::Tentative);
        let b = finding_with("http://t.test/a", Confidence::Certain);
        let out = consolidate(vec![a, b]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].confidence, Confidence::Certain);
        assert_eq!(out[0].evidence.len(), 2);
    }

    #[test]
    fn consolidate_keeps_distinct_fingerprints() {
        let a = finding_with("http://t.test/a", Confidence::Firm);
        let b = finding_with("http://t.test/b", Confidence::Firm);
        assert_eq!(consolidate(vec![a, b]).len(), 2);
    }
}
