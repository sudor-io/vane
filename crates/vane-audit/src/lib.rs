//! vane-audit — the scan runner.
//!
//! Phase 1 pipeline: crawl → passive checks per exchange → consolidation →
//! findings. Phase gating decides which checks run; every skip is recorded
//! (coverage accounting), and the whole run honors a cancellation token.

use std::collections::HashMap;
use tokio_util::sync::CancellationToken;
use vane_checks::TomlCatalog;
use vane_core::check::{Catalog, Check, CheckContext};
use vane_core::issue::{ConsolidationAction, Finding, FindingFingerprint, OastInteraction};
use vane_core::oast::{Oast, OastSpec};
use vane_core::stored::StoredRegistry;
use vane_core::{Phase, ScanConfig};
use vane_crawl::{crawl, CrawlLimits, SiteMap};
use vane_http::{HttpStack, SendPolicy};
use vane_oast::OastServer;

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
    /// Login outcome when `[session] enabled` (None otherwise).
    pub session: Option<vane_http::SessionInfo>,
}

/// Run a scan, starting a self-hosted OAST listener when the config asks for
/// one and a selected check needs it.
pub async fn run_passive_scan(
    target: url::Url,
    config: ScanConfig,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
) -> anyhow::Result<ScanOutput> {
    run_scan_with_oast(target, config, cancel, on_progress, None).await
}

/// Same scan, with an optional caller-provided OAST listener. Tests and
/// embedders use this to share one listener with their fixture target.
pub async fn run_scan_with_oast(
    target: url::Url,
    config: ScanConfig,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
    provided_oast: Option<OastServer>,
) -> anyhow::Result<ScanOutput> {
    let catalog = TomlCatalog::embedded();
    let stack = HttpStack::new(&config);
    let policy = SendPolicy::from_config(&config);
    let limits = CrawlLimits::from_config(&config);

    // Authenticated session: log in once before discovery so the crawler,
    // passive checks, and active probes all see the authenticated surface.
    let mut session_info = None;
    if config.session.enabled {
        match stack.login().await {
            Ok(info) => {
                on_progress(format!("session: {}", info.message));
                if !info.authenticated {
                    on_progress(
                        "session: continuing unauthenticated; protected areas will be missed"
                            .to_string(),
                    );
                }
                session_info = Some(info);
            }
            Err(e) => {
                on_progress(format!("session: login failed: {e}"));
            }
        }
    }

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

    // Passive checks over every crawled exchange.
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

    // Active checks: insertion-point fan-out with per-item failure budgets.
    let active_checks = vane_checks::active_checks::all_active_checks();
    let active_selected: Vec<&dyn vane_core::active::ActiveCheck> = active_checks
        .iter()
        .filter(|c| phases.contains(&c.phase()))
        .map(|c| c.as_ref())
        .collect();
    if !active_selected.is_empty() {
        on_progress(format!(
            "active audit: {} checks over insertion points",
            active_selected.len()
        ));
        // Second-order probes register here; the revisit pass below consumes
        // them. Only populate when the S2 (second-order) phase is selected.
        let stored = StoredRegistry::new();
        let stored_ref = if phases.contains(&Phase::S2) {
            Some(&stored)
        } else {
            None
        };
        // OAST: use the caller's listener, else start our own when config
        // enables it and at least one selected check needs callbacks.
        let oast_server: Option<OastServer> = match provided_oast {
            Some(server) => {
                on_progress(format!(
                    "OAST listener (provided): dns={} http={}",
                    server.dns_addr(),
                    server.http_addr()
                ));
                Some(server)
            }
            None if config.oast.enabled && active_selected.iter().any(|c| c.uses_oast()) => {
                match OastServer::start(&config.oast).await {
                    Ok(server) => {
                        on_progress(format!(
                            "OAST listener: dns={} http={}",
                            server.dns_addr(),
                            server.http_addr()
                        ));
                        Some(server)
                    }
                    Err(e) => {
                        on_progress(format!("OAST unavailable, blind checks skipped: {e}"));
                        None
                    }
                }
            }
            None => None,
        };
        let oast_handle: Option<&dyn vane_core::oast::Oast> = oast_server
            .as_ref()
            .map(|s| s as &dyn vane_core::oast::Oast);

        // Active probes audit the response they get: redirects are observed,
        // not followed (the crawler already followed them for discovery).
        let mut probe_policy = policy.clone();
        probe_policy.redirect = vane_core::RedirectPolicy::AuditOnlyFirst;
        let audit_http = vane_http::StackAuditHttp::new(&stack, probe_policy);
        let ip_cfg = config.insertion_points.clone();
        let fb_cfg = &config.failure_budget;
        for page in &result.sitemap.pages {
            if cancel.is_cancelled() {
                on_progress("cancelled".into());
                break;
            }
            if page.exchange.response.is_none() {
                continue;
            }
            let ips = vane_core::derive_insertion_points(&page.exchange.request, &ip_cfg);
            let budget = std::cell::RefCell::new(vane_core::task::FailureBudget::new(
                fb_cfg.skip_insertion_point_after,
                fb_cfg.fail_item_after,
            ));
            for check in &active_selected {
                if cancel.is_cancelled() {
                    break;
                }
                match check.scope() {
                    vane_core::task::CheckScope::Request => {
                        let ctx = vane_core::active::ActiveCheckContext {
                            exchange: &page.exchange,
                            insertion_point: None,
                            insertion_points: &ips,
                            catalog: &catalog,
                            http: &audit_http,
                            oast: oast_handle,
                            stored: stored_ref,
                        };
                        let raised = check.run(&ctx).await;
                        let entry = per_phase.entry(check.phase()).or_insert((0, 0));
                        entry.0 += 1;
                        entry.1 += raised.len();
                        findings.extend(raised);
                    }
                    vane_core::task::CheckScope::InsertionPoint => {
                        for ip in &ips {
                            if cancel.is_cancelled() {
                                break;
                            }
                            if budget.borrow().item_failed() {
                                break;
                            }
                            if budget.borrow().insertion_point_should_skip() {
                                budget.borrow_mut().record_insertion_point_abandoned();
                                continue;
                            }
                            let ctx = vane_core::active::ActiveCheckContext {
                                exchange: &page.exchange,
                                insertion_point: Some(ip),
                                insertion_points: &ips,
                                catalog: &catalog,
                                http: &audit_http,
                                oast: oast_handle,
                                stored: stored_ref,
                            };
                            let raised = check.run(&ctx).await;
                            budget.borrow_mut().record_success();
                            let entry = per_phase.entry(check.phase()).or_insert((0, 0));
                            entry.0 += 1;
                            entry.1 += raised.len();
                            findings.extend(raised);
                        }
                    }
                    vane_core::task::CheckScope::Host => {
                        // Host-scope checks (config/TLS probes) are roadmap;
                        // OAST is per-request today.
                    }
                }
            }
        }

        // Second-order pass: re-fetch every discovered page and look for any
        // marker registered during injection, now rendered in an executable
        // position. This is where stored XSS is actually confirmed.
        if let Some(reg) = stored_ref {
            if !reg.is_empty() {
                let hits = revisit_stored(
                    reg,
                    &result.sitemap.pages,
                    &audit_http,
                    &catalog,
                    &cancel,
                    &on_progress,
                )
                .await;
                if !hits.is_empty() {
                    on_progress(format!("{} stored-payload finding(s)", hits.len()));
                }
                let entry = per_phase.entry(Phase::S2).or_insert((0, 0));
                entry.1 += hits.len();
                findings.extend(hits);
            }
        }

        // Late correlation: callbacks that arrived after the checks stopped
        // waiting still prove the vulnerability.
        if let Some(server) = &oast_server {
            let late = server.late_interactions();
            if !late.is_empty() {
                on_progress(format!(
                    "{} late out-of-band interaction(s) correlated",
                    late.len()
                ));
                findings.extend(late.into_iter().filter_map(|(spec, interactions)| {
                    oast_late_finding(&catalog, spec, interactions)
                }));
            }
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
        session: session_info,
    })
}

/// Turn a late OAST interaction into a finding anchored at the request and
/// parameter the payload was minted for. Evidence is the interaction itself;
/// the check that sent the probe already returned, so there is no exchange.
fn oast_late_finding(
    catalog: &dyn Catalog,
    spec: OastSpec,
    interactions: Vec<OastInteraction>,
) -> Option<Finding> {
    let url = url::Url::parse(&spec.url).ok()?;
    let def = catalog.lookup(spec.issue_def_id);
    let callbacks: Vec<String> = interactions
        .iter()
        .map(|i| format!("{} {}", i.protocol, i.detail))
        .collect();
    Some(Finding {
        issue_def_id: spec.issue_def_id,
        name: def
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| format!("unknown #{}", spec.issue_def_id)),
        severity: def
            .as_ref()
            .map(|d| d.typical_severity)
            .unwrap_or(vane_core::issue::Severity::Info),
        confidence: vane_core::issue::Confidence::Certain,
        detail: format!(
            "A late out-of-band callback confirmed this issue after the check's wait window. {} Callback(s): {}",
            spec.detail,
            callbacks.join("; ")
        ),
        remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
        url,
        parameter: spec.parameter,
        evidence: vec![],
        oast: interactions,
        cwe: def
            .map(|d| d.cwe.iter().cloned().collect())
            .unwrap_or_default(),
    })
}

/// Second-order pass: re-fetch each discovered page once and look for every
/// registered stored marker in an executable position. A hit is reported
/// against the *injection* URL/parameter (where the fix belongs), with the
/// injection exchange and the detonation exchange as evidence.
async fn revisit_stored(
    registry: &StoredRegistry,
    pages: &[vane_crawl::CrawledPage],
    http: &dyn vane_core::active::AuditHttp,
    catalog: &dyn Catalog,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
) -> Vec<Finding> {
    let probes = registry.probes();
    if probes.is_empty() || pages.is_empty() {
        return vec![];
    }
    on_progress(format!(
        "stored-payload revisit: {} probe(s) against {} page(s)",
        probes.len(),
        pages.len()
    ));

    let mut findings = Vec::new();
    for page in pages {
        if cancel.is_cancelled() {
            break;
        }
        let request = page.exchange.request.clone();
        let Ok(response) = http.send(request.clone()).await else {
            continue;
        };
        let page_url = request.url.as_str().to_string();
        for probe in &probes {
            if !vane_checks::reflection::detonates(response.body(), probe.marker.as_bytes()) {
                continue;
            }
            // Reflected on the same URL it was injected into: that is the
            // reflected-XSS check's finding, not a stored one.
            if probe.reflected_at_injection && page_url == probe.injection_url {
                continue;
            }
            let Ok(injection_url) = url::Url::parse(&probe.injection_url) else {
                continue;
            };
            let def = catalog.lookup(probe.issue_def_id);
            findings.push(Finding {
                issue_def_id: probe.issue_def_id,
                name: def
                    .as_ref()
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| format!("unknown #{}", probe.issue_def_id)),
                severity: def
                    .as_ref()
                    .map(|d| d.typical_severity)
                    .unwrap_or(vane_core::issue::Severity::Info),
                confidence: vane_core::issue::Confidence::Certain,
                detail: format!(
                    "{} Marker '{}' detonated on {}.",
                    probe.detail, probe.marker, page_url
                ),
                remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
                url: injection_url,
                parameter: Some(probe.parameter.clone()),
                evidence: vec![
                    probe.injection.clone(),
                    vane_core::http::HttpExchange::observed(request.clone(), response.clone()),
                ],
                oast: vec![],
                cwe: def
                    .map(|d| d.cwe.iter().cloned().collect())
                    .unwrap_or_default(),
            });
        }
    }
    findings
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
