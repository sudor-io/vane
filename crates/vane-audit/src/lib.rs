//! vane-audit — the scan runner.
//!
//! Phase 1 pipeline: crawl → passive checks per exchange → consolidation →
//! findings. Phase gating decides which checks run; every skip is recorded
//! (coverage accounting), and the whole run honors a cancellation token.
//! With a [`vane_store::Store`], crawl pages, phase checkpoints, and
//! intermediate findings are persisted so an interrupted run can be resumed.

use std::collections::HashMap;
use tokio_util::sync::CancellationToken;
use vane_checks::TomlCatalog;
use vane_core::active::ActiveCheck;
use vane_core::check::{Catalog, Check, CheckContext};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::issue::{ConsolidationAction, Finding, FindingFingerprint, OastInteraction};
use vane_core::oast::{Oast, OastSpec};
use vane_core::stored::StoredRegistry;
use vane_core::{Phase, ScanConfig};
use vane_crawl::{crawl, crawl_with_seeds, CrawlLimits, CrawlResult, CrawledPage, SiteMap};
use vane_http::{HttpStack, SendPolicy};
use vane_oast::OastServer;
use vane_store::{RecordedScan, Store, StoredPage};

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

/// Result of a store-backed scan: the scan output plus the recorded run,
/// its delta, and whether an unfinished run was resumed.
pub struct ResumableScanOutput {
    pub scan: ScanOutput,
    pub recorded: RecordedScan,
    pub resumed: bool,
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
    let inner = run_scan_inner(
        target,
        config,
        cancel,
        on_progress,
        provided_oast,
        None,
        Vec::new(),
    )
    .await?;
    Ok(inner.scan)
}

/// Run a scan with additional active checks (for example compiled DSL
/// checks) appended to the built-in active corpus. Phase gating applies to
/// extras as well: an extra check only runs when its declared phase is
/// enabled by the config.
pub async fn run_scan_with_checks(
    target: url::Url,
    config: ScanConfig,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
    extra_active: Vec<Box<dyn ActiveCheck>>,
) -> anyhow::Result<ScanOutput> {
    let inner = run_scan_inner(
        target,
        config,
        cancel,
        on_progress,
        None,
        None,
        extra_active,
    )
    .await?;
    Ok(inner.scan)
}

/// Run a scan with SQLite persistence. When `resume` is true and the target's
/// newest run is unfinished, the run continues from its phase checkpoints:
/// completed crawl pages are rehydrated (no re-crawl) and completed passive
/// findings are reloaded (no re-passive). A cancelled store-backed scan leaves
/// the run unfinished and returns an error naming the resumable run id.
pub async fn run_resumable_scan(
    target: url::Url,
    config: ScanConfig,
    store: &Store,
    resume: bool,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
) -> anyhow::Result<ResumableScanOutput> {
    run_resumable_scan_with_checks(
        target,
        config,
        store,
        resume,
        cancel,
        on_progress,
        Vec::new(),
    )
    .await
}

/// Store-backed scan with additional active checks (see
/// [`run_scan_with_checks`]); combine with `--checks` for DSL checks.
pub async fn run_resumable_scan_with_checks(
    target: url::Url,
    config: ScanConfig,
    store: &Store,
    resume: bool,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
    extra_active: Vec<Box<dyn ActiveCheck>>,
) -> anyhow::Result<ResumableScanOutput> {
    let inner = run_scan_inner(
        target,
        config,
        cancel,
        on_progress,
        None,
        Some((store, resume)),
        extra_active,
    )
    .await?;
    let recorded = inner
        .recorded
        .ok_or_else(|| anyhow::anyhow!("store-backed scan did not record a run"))?;
    Ok(ResumableScanOutput {
        scan: inner.scan,
        recorded,
        resumed: inner.resumed,
    })
}

struct InnerOutput {
    scan: ScanOutput,
    recorded: Option<RecordedScan>,
    resumed: bool,
}

async fn run_scan_inner(
    target: url::Url,
    config: ScanConfig,
    cancel: CancellationToken,
    on_progress: impl Fn(String),
    provided_oast: Option<OastServer>,
    persistence: Option<(&Store, bool)>,
    extra_active: Vec<Box<dyn ActiveCheck>>,
) -> anyhow::Result<InnerOutput> {
    let catalog = TomlCatalog::embedded();
    let stack = HttpStack::new(&config)?;
    let policy = SendPolicy::from_config(&config);
    let limits = CrawlLimits::from_config(&config);
    // API import: turn OpenAPI/Swagger operations into seed requests before
    // any network or store work. Errors name the file and spec problem.
    let api_seeds = match config.api.openapi.as_deref() {
        Some(path) => {
            let seeds = vane_api::import_openapi_file(std::path::Path::new(path), &target)
                .map_err(|e| anyhow::anyhow!("loading API spec '{path}': {e:#}"))?;
            on_progress(format!(
                "api: imported {} operation(s) from {path}",
                seeds.len()
            ));
            seeds
        }
        None => Vec::new(),
    };

    // Store-backed scans allocate (or resume) a run before any network work.
    let mut resumed = false;
    let run_id: Option<i64> = match persistence {
        Some((store, resume)) => {
            let existing = if resume {
                store.unfinished_run(target.as_str())?
            } else {
                None
            };
            match existing {
                Some(meta) => {
                    resumed = true;
                    on_progress(format!(
                        "resume: continuing unfinished run #{} for {}",
                        meta.id, meta.target
                    ));
                    Some(meta.id)
                }
                None => {
                    if resume {
                        on_progress(
                            "resume: no unfinished run for this target; starting fresh".to_string(),
                        );
                    }
                    let id = store.start_run(target.as_str())?;
                    on_progress(format!("store: started run #{id}"));
                    Some(id)
                }
            }
        }
        None => None,
    };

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

    // Crawl — or rehydrate archived pages when the crawl phase checkpoint is
    // already present on a resumed run.
    let result: CrawlResult = match persistence {
        Some((store, _)) => {
            let id = run_id.expect("run id in store mode");
            let stored_pages = if store.phase_done(id, "crawl")? {
                store.crawl_pages(id)?
            } else {
                Vec::new()
            };
            if !stored_pages.is_empty() {
                let pages = stored_pages
                    .into_iter()
                    .map(rehydrate_page)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                on_progress(format!(
                    "resume: rehydrated {} page(s) from run #{id}; crawl skipped",
                    pages.len()
                ));
                CrawlResult {
                    sitemap: SiteMap::from_pages(pages),
                    errors: Vec::new(),
                }
            } else {
                let result = crawl_target(
                    &target,
                    api_seeds.clone(),
                    &stack,
                    &policy,
                    &limits,
                    &on_progress,
                )
                .await;
                let pages: Vec<StoredPage> =
                    result.sitemap.pages.iter().map(archive_page).collect();
                store.save_crawl_pages(id, &pages)?;
                store.mark_phase_done(id, "crawl")?;
                result
            }
        }
        None => crawl_target(&target, api_seeds, &stack, &policy, &limits, &on_progress).await,
    };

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

    // Passive checks over every crawled exchange — or reload the snapshot when
    // a resumed run already completed this phase.
    let passive_already_done = match (persistence, run_id) {
        (Some((store, _)), Some(id)) => store.phase_done(id, "passive")?,
        _ => false,
    };
    let mut findings: Vec<Finding> = Vec::new();
    let mut per_phase: HashMap<Phase, (usize, usize)> = HashMap::new();
    if passive_already_done {
        let (store, _) = persistence.expect("persistence present");
        let id = run_id.expect("run id in store mode");
        findings = store.load_findings(id)?;
        on_progress(format!(
            "resume: loaded {} finding(s) from completed passive stage; passive skipped",
            findings.len()
        ));
    } else {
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
        if let (Some((store, _)), Some(id)) = (persistence, run_id) {
            if !cancel.is_cancelled() {
                findings = consolidate(findings);
                store.save_findings(id, &findings)?;
                store.mark_phase_done(id, "passive")?;
            }
        }
    }

    // Active checks: insertion-point fan-out with per-item failure budgets.
    let mut active_checks = vane_checks::active_checks::all_active_checks();
    active_checks.extend(extra_active);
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
        let no_ips: [vane_core::InsertionPoint; 0] = [];
        let host_checks: Vec<&dyn vane_core::active::ActiveCheck> = active_selected
            .iter()
            .copied()
            .filter(|c| c.scope() == vane_core::task::CheckScope::Host)
            .collect();
        let mut hosts_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for page in &result.sitemap.pages {
            if cancel.is_cancelled() {
                on_progress("cancelled".into());
                break;
            }
            if page.exchange.response.is_none() {
                continue;
            }
            let host_key = format!(
                "{}://{}:{}",
                page.exchange.request.url.scheme(),
                page.exchange.request.url.host_str().unwrap_or(""),
                page.exchange
                    .request
                    .url
                    .port_or_known_default()
                    .unwrap_or(0)
            );
            if hosts_seen.insert(host_key) {
                for check in &host_checks {
                    if cancel.is_cancelled() {
                        break;
                    }
                    let ctx = vane_core::active::ActiveCheckContext {
                        exchange: &page.exchange,
                        insertion_point: None,
                        insertion_points: &no_ips,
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
                        // Handled once per host above (first observed page for
                        // each scheme/host/port authority).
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

    if cancel.is_cancelled() {
        if let (Some((store, _)), Some(id)) = (persistence, run_id) {
            let state = match store.run(id)? {
                Some(meta) => format!("run #{id} left unfinished for {}", meta.target),
                None => format!("run #{id} left unfinished"),
            };
            return Err(anyhow::anyhow!(
                "scan cancelled: {state}; re-run with --resume to continue"
            ));
        }
    }
    if let (Some((store, _)), Some(id)) = (persistence, run_id) {
        store.mark_phase_done(id, "active")?;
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

    let page_count = result.sitemap.pages.len();
    let recorded = match persistence {
        Some((store, _)) => {
            let id = run_id.expect("run id in store mode");
            Some(store.complete_run(id, page_count, &findings)?)
        }
        None => None,
    };

    let scan = ScanOutput {
        target: target.to_string(),
        sitemap: result.sitemap,
        crawl_errors: result.errors,
        findings,
        coverage,
        session: session_info,
    };
    Ok(InnerOutput {
        scan,
        recorded,
        resumed,
    })
}

async fn crawl_target(
    target: &url::Url,
    api_seeds: Vec<Request>,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    on_progress: &impl Fn(String),
) -> CrawlResult {
    on_progress(format!("crawling {target}"));
    let result = if api_seeds.is_empty() {
        crawl(target.clone(), stack, policy, limits, |page| {
            on_progress(format!(
                "fetched {} (depth {})",
                page.exchange.request.url, page.depth
            ));
        })
        .await
    } else {
        crawl_with_seeds(target.clone(), api_seeds, stack, policy, limits, |page| {
            on_progress(format!(
                "fetched {} (depth {})",
                page.exchange.request.url, page.depth
            ));
        })
        .await
    };
    on_progress(format!(
        "crawl complete: {} pages, {} errors",
        result.sitemap.pages.len(),
        result.errors.len()
    ));
    result
}

fn archive_page(page: &CrawledPage) -> StoredPage {
    StoredPage {
        url: page.exchange.request.url.as_str().to_string(),
        depth: page.depth,
        request: page.exchange.request.raw().to_vec(),
        response: page.exchange.response.as_ref().map(|r| r.raw().to_vec()),
    }
}

fn rehydrate_page(page: StoredPage) -> anyhow::Result<CrawledPage> {
    let url = url::Url::parse(&page.url)
        .map_err(|e| anyhow::anyhow!("parsing archived page URL {}: {e}", page.url))?;
    let request = Request::from_raw(url, bytes::Bytes::from(page.request));
    let exchange = match page.response {
        Some(raw) => HttpExchange::observed(
            request,
            Response::from_raw(bytes::Bytes::from(raw), ResponseMeta::unmeasured()),
        ),
        None => HttpExchange::unsent(request),
    };
    Ok(CrawledPage {
        exchange,
        depth: page.depth,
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
