//! vane-audit — the scan runner.
//!
//! Scan pipeline: crawl → passive checks per exchange → consolidation →
//! findings. Phase gating decides which checks run; every skip is recorded
//! (coverage accounting), and the whole run honors a cancellation token.
//! With a [`vane_store::Store`], crawl pages, phase checkpoints, and
//! intermediate findings are persisted so an interrupted run can be resumed.

mod access;
mod access_changes;
mod browse;
mod form_tokens;
mod imports;
mod overlap;
mod params;
mod post_only;
mod scheduler;
mod websocket;

use std::collections::HashMap;
use std::sync::Mutex;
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
    /// Why the scan did not run to completion (cancelled, or the active
    /// audit stopped because the target became unresponsive). Findings are
    /// still the partial results gathered before that point.
    pub incomplete: Option<String>,
}

/// Result of a store-backed scan: the scan output plus the recorded run,
/// its delta, and whether an unfinished run was resumed.
pub struct ResumableScanOutput {
    pub scan: ScanOutput,
    /// `None` when the scan was stopped: the run stays open for a resume.
    pub recorded: Option<RecordedScan>,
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
/// the run unfinished and returns what was found so far, marked incomplete.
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
    Ok(ResumableScanOutput {
        scan: inner.scan,
        recorded: inner.recorded,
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
    stack.trust_target(&target);
    let policy = SendPolicy::from_config(&config);
    let limits = CrawlLimits::from_config(&config);
    // Files with API descriptions or recorded requests, before any network or
    // store work.
    let api_seeds = imports::requests(&config, &target, &limits.scope, &on_progress)?;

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
    let mut opened: Vec<url::Url> = Vec::new();
    let mut result: CrawlResult = match persistence {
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
                    unvisited: 0,
                }
            } else {
                let mut result = crawl_target(
                    &target,
                    api_seeds.clone(),
                    &stack,
                    &policy,
                    &limits,
                    &on_progress,
                )
                .await;
                if config.browser.enabled {
                    result = browse::extend(
                        &target,
                        &config,
                        result,
                        &mut opened,
                        &stack,
                        &policy,
                        &limits,
                        &cancel,
                        &on_progress,
                    )
                    .await;
                }
                let pages: Vec<StoredPage> =
                    result.sitemap.pages.iter().map(archive_page).collect();
                store.save_crawl_pages(id, &pages)?;
                store.mark_phase_done(id, "crawl")?;
                result
            }
        }
        None => {
            let result =
                crawl_target(&target, api_seeds, &stack, &policy, &limits, &on_progress).await;
            if config.browser.enabled {
                browse::extend(
                    &target,
                    &config,
                    result,
                    &mut opened,
                    &stack,
                    &policy,
                    &limits,
                    &cancel,
                    &on_progress,
                )
                .await
            } else {
                result
            }
        }
    };

    // A target that never answered was not scanned. Reporting "no findings"
    // would let a CI gate pass on a target that was down.
    if !result
        .sitemap
        .pages
        .iter()
        .any(|p| p.exchange.response.is_some())
    {
        let reason = result
            .errors
            .first()
            .map_or("no response", |(_, e)| e.as_str());
        return Err(anyhow::anyhow!("could not reach {target}: {reason}"));
    }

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
        findings = group_pages(merge_cookies(merge_repeated_points(consolidate(findings))));
        if let (Some((store, _)), Some(id)) = (persistence, run_id) {
            if !cancel.is_cancelled() {
                store.save_findings(id, &findings)?;
                store.mark_phase_done(id, "passive")?;
            }
        }
    }

    let mut incomplete: Option<String> = None;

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
        let stored = StoredRegistry::with_pages(
            result
                .sitemap
                .pages
                .iter()
                .filter(|p| p.exchange.request.parsed().method == "GET")
                .filter(|p| !scheduler::is_static_asset(p))
                .map(|p| p.exchange.request.url.clone())
                .collect(),
        );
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
        let stack_http = vane_http::StackAuditHttp::new(&stack, probe_policy);
        let audit_http = form_tokens::FormTokens::new(
            &stack_http,
            &stack,
            policy.clone(),
            &result.sitemap.pages,
        );
        if audit_http.len() > 0 {
            on_progress(format!(
                "active audit: {} form(s) carry tokens; sending current ones",
                audit_http.len()
            ));
        }
        let ip_cfg = config.insertion_points.clone();
        let fb_cfg = config.failure_budget;
        let concurrency = config.execution.parallelism.max(1);
        // One hiccup fails everything in flight at once; that alone must not
        // look like a dead target.
        let breaker = scheduler::Breaker::new(match fb_cfg.abort_after_consecutive_failures {
            0 => 0,
            n => n.max(concurrency as u32 * 3),
        });
        let first = scheduler::FirstResponses::default();

        // Before the parallel audit: a browser and many probes at the same
        // time would slow each other down.
        let stage_done = |stage: &str| -> anyhow::Result<bool> {
            match (persistence, run_id) {
                (Some((store, _)), Some(id)) => store.phase_done(id, stage),
                _ => Ok(false),
            }
        };
        // Findings of a finished stage are kept if the scan is interrupted.
        let finish_stage = |stage: &str, found: &[Finding]| -> anyhow::Result<()> {
            if let (Some((store, _)), Some(id), false) =
                (persistence, run_id, cancel.is_cancelled())
            {
                store.save_findings(id, found)?;
                store.mark_phase_done(id, stage)?;
            }
            Ok(())
        };
        if config.browser.enabled
            && phases.contains(&Phase::A2)
            && !cancel.is_cancelled()
            && !stage_done("dom")?
        {
            let found = browse::dom_findings(
                &target,
                &config,
                &result.sitemap,
                &opened,
                &stack,
                &policy,
                &limits,
                &catalog,
                &cancel,
                &on_progress,
            )
            .await;
            finish_stage("dom", &found)?;
            per_phase.entry(Phase::A2).or_insert((0, 0)).1 += found.len();
            findings.extend(found);
        }

        if phases.contains(&Phase::A2) && !cancel.is_cancelled() && !stage_done("websocket")? {
            let found = websocket::findings(
                &target,
                &result.sitemap.pages,
                &stack,
                &limits.scope,
                &catalog,
                &cancel,
                &on_progress,
            )
            .await;
            finish_stage("websocket", &found)?;
            per_phase.entry(Phase::A2).or_insert((0, 0)).1 += found.len();
            findings.extend(found);
        }

        if config.access_control.is_configured()
            && phases.contains(&Phase::A2)
            && !cancel.is_cancelled()
            && !stage_done("access")?
        {
            let tested = access::findings(
                &target,
                &config,
                &result.sitemap,
                &stack,
                &policy,
                &limits,
                &catalog,
                &cancel,
                &on_progress,
            )
            .await;
            match tested {
                Ok(found) => {
                    finish_stage("access", &found)?;
                    per_phase.entry(Phase::A2).or_insert((0, 0)).1 += found.len();
                    findings.extend(found);
                }
                Err(e) => on_progress(format!("access control: not tested: {e:#}")),
            }
        }

        if config.scope.guess_parameters && !cancel.is_cancelled() {
            let found = params::discover(&result.sitemap.pages, &audit_http, concurrency).await;
            if !found.is_empty() {
                on_progress(format!(
                    "active audit: found unlinked parameters on {} page(s)",
                    found.len()
                ));
                result.sitemap.pages.extend(found);
            }
        }
        if config.scope.submit_forms && !cancel.is_cancelled() {
            let found = post_only::discover(
                &result.sitemap.pages,
                &limits.scope,
                &audit_http,
                concurrency,
            )
            .await;
            if !found.is_empty() {
                on_progress(format!(
                    "active audit: {} endpoint(s) that only take POST accept XML",
                    found.len()
                ));
                result.sitemap.pages.extend(found);
            }
        }

        // Audit items: one per distinct (method, endpoint, parameter set).
        // Static assets without parameters and repeated parameter shapes on
        // the same endpoint (`/item?id=1`, `/item?id=2`, …) are audited once.
        let mut items = scheduler::build_items(&result.sitemap.pages, &ip_cfg, fb_cfg);
        if !cancel.is_cancelled() {
            let fixed =
                scheduler::drop_fixed_path_points(&mut items, &audit_http, concurrency).await;
            if fixed > 0 {
                on_progress(format!(
                    "active audit: {fixed} URL path segment(s) are fixed routes, not inputs"
                ));
            }
        }
        if !cancel.is_cancelled() {
            let cookies = scheduler::add_cookie_points(
                &mut items,
                &ip_cfg,
                |url| stack.cookies_for(url),
                &audit_http,
                concurrency,
            )
            .await;
            if !cookies.is_empty() {
                on_progress(format!(
                    "active audit: also testing cookie(s) {}",
                    cookies.join(", ")
                ));
            }
        }
        let skipped_items = result
            .sitemap
            .pages
            .iter()
            .filter(|p| p.exchange.response.is_some())
            .count()
            .saturating_sub(items.len());
        let mut units = scheduler::build_units(&items, &active_selected);
        // Host-scope checks (including templates) run once per host.
        let (mut alone, mut hosts): (Vec<_>, Vec<_>) =
            scheduler::first_page_per_host(&result.sitemap.pages)
                .into_iter()
                .flat_map(|page| {
                    active_selected
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.scope() == vane_core::task::CheckScope::Host)
                        .map(move |(check, _)| scheduler::Work::Host { page, check })
                })
                .partition(|w| match w {
                    scheduler::Work::Host { check, .. } => {
                        scheduler::runs_alone(active_selected[*check])
                    }
                    scheduler::Work::Item(_) => false,
                });
        let left_out = scheduler::drop_irrelevant(
            &mut hosts,
            &result.sitemap.pages,
            &active_selected,
            &audit_http,
        )
        .await;
        if left_out > 0 {
            on_progress(format!(
                "active audit: {left_out} template(s) left out: made for products this site does not show, or guessing thousands of names (--all-templates runs them)"
            ));
        }
        // What an interrupted run has already finished.
        let requests: Vec<String> = items
            .iter()
            .map(|item| scheduler::request_id(&item.page.exchange.request))
            .collect();
        let work_key = |work: scheduler::Work| {
            scheduler::work_key(
                work,
                &result.sitemap.pages,
                &items,
                &requests,
                &active_selected,
            )
        };
        let finished_before = match (persistence, run_id) {
            (Some((store, _)), Some(id)) if resumed => store.progress(id)?,
            _ => Default::default(),
        };
        if !finished_before.is_empty() {
            let open = |work: scheduler::Work| {
                work_key(work).is_none_or(|key| !finished_before.contains(&key))
            };
            alone.retain(|work| open(*work));
            hosts.retain(|work| open(*work));
            units.retain(|unit| open(scheduler::Work::Item(*unit)));
            on_progress(format!(
                "resume: {} unit(s) of the active audit are already done",
                finished_before.len()
            ));
        }
        on_progress(format!(
            "active audit: {} item(s) ({} duplicate/static skipped), {} unit(s), concurrency {}",
            items.len(),
            skipped_items,
            alone.len() + hosts.len() + units.len(),
            concurrency
        ));

        // Any page may show whether the login is still alive.
        let readable: Vec<url::Url> = result
            .sitemap
            .pages
            .iter()
            .filter(|p| p.exchange.request.parsed().method == "GET")
            .filter(|p| !scheduler::is_static_asset(p))
            .map(|p| p.exchange.request.url.clone())
            .collect();
        let sessions = stack.open_sessions(&target, &readable).await;
        if sessions > 1 {
            on_progress(format!(
                "session: auditing with {sessions} parallel sessions"
            ));
        } else if config.session.enabled && config.session.check_url.is_none() {
            on_progress(
                "session: auditing with one session, because no page shows whether the login is alive; set session.check_url to allow parallel sessions, which is much faster on servers that handle one request per session"
                    .into(),
            );
        }
        let lane = scheduler::Lane::new(sessions);
        let tracker = scheduler::Tracker::new(lane.work_sessions());
        let proven = scheduler::ProvenHeaders::default();
        let overlap = overlap::Overlap::default();
        // Tests that lost requests on the way and found nothing, or were given
        // up because others got no answer; `true` for those without any.
        let unsure: Mutex<Vec<(scheduler::Work, bool)>> = Mutex::default();
        let started = std::time::Instant::now();
        let total = alone.len() + hosts.len() + units.len();

        let pages = &result.sitemap.pages;
        let run_work = |work: scheduler::Work| {
            let (items, active_selected) = (&items, &active_selected);
            let (catalog, audit_http) = (&catalog, &audit_http);
            let (breaker, lane, first) = (&breaker, &lane, &first);
            let (tracker, proven, unsure) = (&tracker, &proven, &unsure);
            let (cancel, overlap) = (&cancel, &overlap);
            async move {
                if cancel.is_cancelled() || breaker.tripped() {
                    return None;
                }
                let http = scheduler::CountingHttp::new(audit_http, breaker, lane);
                let (exchange, check, ip, ips, http) = match work {
                    scheduler::Work::Host { page, check } => (
                        &pages[page].exchange,
                        active_selected[check],
                        None,
                        &[][..],
                        http.sharing_first(first),
                    ),
                    scheduler::Work::Item(u) => {
                        let item = &items[u.item];
                        if !item.should_run(u.ip) {
                            unsure.lock().unwrap().push((work, true));
                            return None;
                        }
                        if proven.contains(u.check, u.ip.map(|k| &item.ips[k])) {
                            return None;
                        }
                        let check = active_selected[u.check];
                        // Tests for race conditions need the overlap.
                        let http = match check.phase() {
                            Phase::A5 => http,
                            _ => http.minding(overlap.at(&item.page.exchange.request.url)),
                        };
                        (
                            &item.page.exchange,
                            check,
                            u.ip.map(|k| &item.ips[k]),
                            &item.ips[..],
                            http,
                        )
                    }
                };
                let ctx = vane_core::active::ActiveCheckContext {
                    exchange,
                    insertion_point: ip,
                    insertion_points: ips,
                    catalog,
                    http: &http,
                    oast: oast_handle,
                    stored: stored_ref,
                };
                let running = tracker.start(work);
                let raised = vane_http::in_session(running.session, check.run(&ctx)).await;
                drop(running);
                if http.failed() > 0 && raised.is_empty() {
                    let silent = http.failed() == http.sent();
                    unsure.lock().unwrap().push((work, silent));
                }
                if let scheduler::Work::Item(u) = work {
                    items[u.item].record(u.ip, http.sent(), http.failed());
                    if !raised.is_empty() {
                        proven.record(u.check, ip);
                    }
                }
                // With requests lost on the way, a resumed scan tries again.
                Some((work, check.phase(), raised, http.failed() == 0))
            }
        };

        use futures::StreamExt;
        let mut results: Vec<(scheduler::Work, Phase, Vec<Finding>)> = Vec::new();
        let mut done = 0;
        let mut unsaved = Unsaved::default();
        // Interrupted work is not in here, and is done again on resume.
        let save = |unsaved: &mut Unsaved| -> anyhow::Result<()> {
            if let (Some((store, _)), Some(id)) = (persistence, run_id) {
                if !unsaved.units.is_empty() || !unsaved.findings.is_empty() {
                    store.save_progress(id, &unsaved.units, &unsaved.findings)?;
                }
            }
            *unsaved = Unsaved::default();
            Ok(())
        };
        for work in alone {
            if let Some((work, phase, raised, sound)) = run_work(work).await {
                unsaved.add(work_key(work).filter(|_| sound), &raised);
                results.push((work, phase, raised));
                save(&mut unsaved)?;
            }
            done += 1;
        }
        let mut finished = futures::stream::iter(
            hosts
                .into_iter()
                .chain(units.into_iter().map(scheduler::Work::Item)),
        )
        .map(run_work)
        // More checks than request slots: a check waiting for a callback
        // sends nothing, and must not keep the network idle.
        .buffer_unordered(concurrency * 4);
        let mut tick = tokio::time::interval(PROGRESS_INTERVAL);
        tick.tick().await; // the first tick is immediate
        let mut before = stack.load(&target);
        loop {
            tokio::select! {
                // Requests in flight are dropped; finished work is reported.
                _ = cancel.cancelled() => break,
                next = finished.next() => match next {
                    Some(result) => {
                        done += 1;
                        if let Some((work, phase, raised, sound)) = result {
                            unsaved.add(work_key(work).filter(|_| sound), &raised);
                            results.push((work, phase, raised));
                        }
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    save(&mut unsaved)?;
                    let slowest = tracker
                        .slowest()
                        .filter(|(_, elapsed)| *elapsed >= PROGRESS_INTERVAL)
                        .map(|(work, elapsed)| {
                            let (check, url) = match work {
                                scheduler::Work::Host { page, check } => {
                                    (check, &pages[page].exchange.request.url)
                                }
                                scheduler::Work::Item(u) => {
                                    (u.check, &items[u.item].page.exchange.request.url)
                                }
                            };
                            format!(
                                "; slowest: {} on {} ({} s)",
                                active_selected[check].id(),
                                url.path(),
                                elapsed.as_secs()
                            )
                        })
                        .unwrap_or_default();
                    let traffic = stack.load(&target);
                    let per_second = (traffic.answered - before.answered) as u64
                        / PROGRESS_INTERVAL.as_secs().max(1);
                    let refused = traffic.throttled - before.throttled;
                    let failed = traffic.failed - before.failed;
                    before = traffic;
                    let mut pace = format!("; {per_second} req/s");
                    if refused > 0 {
                        pace.push_str(&format!(
                            ", target refused {refused} as too many, now {} at a time",
                            traffic.parallel
                        ));
                    }
                    if failed > 0 {
                        pace.push_str(&format!(", {failed} timed out or failed"));
                    }
                    if breaker.waiting() {
                        pace.push_str(", waiting for the target to accept connections again");
                    }
                    on_progress(format!(
                        "active audit: {done}/{total} ({}%){pace}{slowest}",
                        done * 100 / total.max(1)
                    ));
                }
            }
        }
        drop(finished);
        // Once more what a server that was busy or restarting did not answer.
        // Pages that never answer must not hold up the scan, so not for long.
        let mut again = std::mem::take(&mut *unsure.lock().unwrap());
        if !again.is_empty() && !cancel.is_cancelled() && !breaker.tripped() {
            on_progress(format!(
                "active audit: repeating {} test(s) that did not get all their answers",
                again.len()
            ));
            again.sort_by_key(|(work, _)| work.order());
            for item in &items {
                item.forgive();
            }
            let enough = started.elapsed().div_f64(10.0).max(REPEAT_AT_LEAST);
            let deadline = tokio::time::sleep(enough);
            tokio::pin!(deadline);
            let mut repeated = futures::stream::iter(again.iter())
                .map(|(work, _)| async { (*work, run_work(*work).await) })
                .buffer_unordered(concurrency);
            let mut open: HashMap<scheduler::Work, bool> = again.iter().copied().collect();
            loop {
                let next = tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = &mut deadline => break,
                    next = repeated.next() => next,
                };
                let Some((work, result)) = next else {
                    break;
                };
                open.remove(&work);
                if let Some((work, phase, raised, sound)) = result {
                    unsaved.add(work_key(work).filter(|_| sound), &raised);
                    if !raised.is_empty() {
                        results.push((work, phase, raised));
                    }
                }
            }
            drop(repeated);
            unsure.lock().unwrap().extend(open);
        }
        save(&mut unsaved)?;
        if overlap.affected() > 0 {
            on_progress(format!(
                "active audit: {} page(s) or folder(s) fail when requests overlap; tested one request at a time",
                overlap.affected()
            ));
        }
        if breaker.tripped() {
            incomplete = Some(format!("active audit stopped: {}", breaker.reason()));
            on_progress(format!(
                "active audit stopped early: {} (target unresponsive, blocking, or rate limiting)",
                breaker.reason()
            ));
        } else {
            let unsure = unsure.lock().unwrap();
            let lost = unsure.iter().filter(|(_, silent)| *silent).count();
            if lost * 20 > total {
                let reason =
                    format!("the target did not answer {lost} of the {total} active tests");
                on_progress(format!("active audit: {reason}"));
                incomplete = Some(reason);
            }
        }
        // Deterministic order regardless of completion order.
        results.sort_by_key(|(work, _, _)| work.order());
        for (_, phase, raised) in results {
            let entry = per_phase.entry(phase).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += raised.len();
            findings.extend(raised);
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
                    concurrency,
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
        incomplete = Some("scan cancelled before completion; findings are partial".into());
        if let (Some((store, _)), Some(id)) = (persistence, run_id) {
            let state = match store.run(id)? {
                Some(meta) => format!("run #{id} left unfinished for {}", meta.target),
                None => format!("run #{id} left unfinished"),
            };
            incomplete = Some(format!(
                "scan cancelled: {state}; findings are partial; re-run with --resume to continue"
            ));
        }
    }
    if let (Some((store, _)), Some(id), false) = (persistence, run_id, cancel.is_cancelled()) {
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

    let findings = group_pages(merge_cookies(merge_repeated_points(consolidate(findings))));
    on_progress(format!("{} findings after consolidation", findings.len()));

    let page_count = result.sitemap.pages.len();
    let recorded = match persistence {
        Some((store, _)) if !cancel.is_cancelled() => {
            let id = run_id.expect("run id in store mode");
            Some(store.complete_run(id, page_count, &findings)?)
        }
        _ => None,
    };

    let scan = ScanOutput {
        target: target.to_string(),
        sitemap: result.sitemap,
        crawl_errors: result.errors,
        findings,
        coverage,
        session: session_info,
        incomplete,
    };
    Ok(InnerOutput {
        scan,
        recorded,
        resumed,
    })
}

/// Finished work not yet written to the store.
#[derive(Default)]
struct Unsaved {
    units: Vec<String>,
    findings: Vec<Finding>,
}

impl Unsaved {
    fn add(&mut self, key: Option<String>, findings: &[Finding]) {
        self.units.extend(key);
        self.findings.extend(findings.iter().cloned());
    }
}

fn limit_note(unvisited: usize, max_pages: usize) -> String {
    format!(
        "crawl stopped at its limit with {unvisited} known address(es) not visited; raise execution.crawl_max_pages (now {max_pages}) or crawl_time_limit to cover them"
    )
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
    if result.unvisited > 0 {
        on_progress(limit_note(result.unvisited, limits.max_pages));
    }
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
/// How often a running active audit reports its progress.
const PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// Time for repeating unanswered tests; more after a long audit.
const REPEAT_AT_LEAST: std::time::Duration = std::time::Duration::from_secs(60);

async fn revisit_stored(
    registry: &StoredRegistry,
    pages: &[vane_crawl::CrawledPage],
    http: &dyn vane_core::active::AuditHttp,
    catalog: &dyn Catalog,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
    concurrency: usize,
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

    use futures::StreamExt;
    let mut findings = Vec::new();
    let mut fetched = futures::stream::iter(pages)
        .map(|page| async move {
            if cancel.is_cancelled() {
                return None;
            }
            let request = page.exchange.request.clone();
            let response = http.send(request.clone()).await.ok()?;
            Some((request, response))
        })
        .buffered(concurrency);
    while let Some(fetched) = fetched.next().await {
        let Some((request, response)) = fetched else {
            continue;
        };
        // Markup in JSON or plain text is data to a browser, not a page.
        if !vane_checks::active_checks::renders_as_html(&response) {
            continue;
        }
        let page_url = request.url.as_str().to_string();
        // Most pages carry no marker at all; only parse those that do.
        let lower = String::from_utf8_lossy(response.body()).to_ascii_lowercase();
        for probe in &probes {
            if !lower.contains(&probe.marker.to_ascii_lowercase()) {
                continue;
            }
            if !vane_checks::reflection::detonates(response.body(), probe.marker.as_bytes()) {
                continue;
            }
            // The revisit request does not carry the marker, so its presence
            // proves storage, also on the page it was submitted to.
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

/// Keep one finding when the same input was tested in several ways: moved to
/// another place in the request (`id@param_cookie`), through the GraphQL
/// variable that fills it (`variables.id`), or as part of the whole body.
pub fn merge_repeated_points(findings: Vec<Finding>) -> Vec<Finding> {
    fn plain(parameter: &str) -> &str {
        let name = parameter
            .rsplit_once('@')
            .filter(|(_, place)| place.starts_with("param_") || *place == "header")
            .map_or(parameter, |(name, _)| name);
        let name = name.strip_prefix("(body).").unwrap_or(name);
        name.strip_prefix("variables.").unwrap_or(name)
    }
    let key = |f: &Finding, name: &str| (f.issue_def_id, f.url.to_string(), name.to_string());
    let mut best: HashMap<_, (usize, bool)> = HashMap::new();
    let mut other_inputs = std::collections::HashSet::new();
    for (index, f) in findings.iter().enumerate() {
        let Some(parameter) = f.parameter.as_deref() else {
            continue;
        };
        if parameter != "(body)" {
            other_inputs.insert((f.issue_def_id, f.url.to_string()));
        }
        let is_plain = plain(parameter) == parameter;
        let kept = best
            .entry(key(f, plain(parameter)))
            .or_insert((index, is_plain));
        if is_plain && !kept.1 {
            *kept = (index, true);
        }
    }
    let mut confidence: HashMap<usize, vane_core::issue::Confidence> = HashMap::new();
    let mut keep = Vec::with_capacity(findings.len());
    for (index, f) in findings.iter().enumerate() {
        let Some(parameter) = f.parameter.as_deref() else {
            keep.push(true);
            continue;
        };
        let kept = best[&key(f, plain(parameter))].0;
        let whole =
            parameter == "(body)" && other_inputs.contains(&(f.issue_def_id, f.url.to_string()));
        // Distinct reports about the very same input are left to `consolidate`.
        let same = findings[kept].parameter == f.parameter;
        keep.push(!whole && (kept == index || same));
        let c = confidence.entry(kept).or_insert(f.confidence);
        *c = (*c).max(f.confidence);
    }
    findings
        .into_iter()
        .enumerate()
        .filter(|(index, _)| keep[*index])
        .map(|(index, mut f)| {
            if let Some(c) = confidence.get(&index) {
                f.confidence = f.confidence.max(*c);
            }
            f
        })
        .collect()
}

/// Add the other pages with the same problem to the text of `f`.
fn list_pages(f: &mut Finding, others: &[String]) {
    const LISTED: usize = 10;
    if others.is_empty() {
        return;
    }
    let more = match others.len().saturating_sub(LISTED) {
        0 => String::new(),
        n => format!(", and {n} more"),
    };
    f.detail.push_str(&format!(
        " Also on {} other page(s): {}{more}.",
        others.len(),
        others[..others.len().min(LISTED)].join(", ")
    ));
}

/// Report a problem in a cookie once when it shows on many pages: every page
/// receives the cookie, so that is one shared piece of code. A few pages with
/// the same problem may each have their own.
pub fn merge_cookies(findings: Vec<Finding>) -> Vec<Finding> {
    const MANY: usize = 5;
    let key = |f: &Finding| {
        let name = f.parameter.as_deref()?;
        let request = &f.evidence.last()?.request;
        let in_address = request.url.query_pairs().any(|(n, _)| n == name);
        let in_cookie = request.cookies().iter().any(|(n, _)| *n == name);
        let body = String::from_utf8_lossy(request.body()).into_owned();
        let origin = f.url.origin().ascii_serialization();
        (in_cookie && !in_address && !body.contains(name)).then(|| {
            let severity = f.severity.as_str();
            (f.issue_def_id, severity, origin, name.to_string())
        })
    };
    let mut pages: HashMap<_, Vec<String>> = HashMap::new();
    for f in &findings {
        if let Some(key) = key(f) {
            let page = f.url[url::Position::BeforePath..].to_string();
            pages.entry(key).or_default().push(page);
        }
    }
    pages.retain(|_, pages| pages.len() > MANY);
    let mut reported = std::collections::HashSet::new();
    let mut kept = Vec::with_capacity(findings.len());
    for mut f in findings {
        let key = key(&f);
        if let Some((key, pages)) = key.and_then(|k| pages.get(&k).map(|p| (k, p))) {
            if !reported.insert(key) {
                continue;
            }
            list_pages(&mut f, &pages[1..]);
        }
        kept.push(f);
    }
    kept
}

/// Report one problem that shows on many pages once, listing the pages.
///
/// Two findings are the same problem when nothing but the page differs: the
/// same issue with the same text (a header missing everywhere), or the same
/// issue in the same parameter of the same path, unless another parameter has
/// a different value there (`?page=a&user=` and `?page=b&user=` may be handled
/// by different code).
pub fn group_pages(findings: Vec<Finding>) -> Vec<Finding> {
    type Others = std::collections::BTreeSet<(String, String)>;
    // The page and what identifies the problem there, plus the values of the
    // other parameters.
    let place = |f: &Finding| -> (String, Others) {
        let mut url = f.url.clone();
        url.set_fragment(None);
        let Some(parameter) = &f.parameter else {
            let origin = url.origin().ascii_serialization();
            return (format!("{origin}\n{}", f.detail), Others::new());
        };
        let others = url
            .query_pairs()
            .filter(|(name, _)| name != parameter.as_str())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        url.set_query(None);
        (format!("{url}\n{parameter}"), others)
    };
    // Issue, severity, and place, with the groups already open there.
    type Known = HashMap<(u32, &'static str, String), Vec<(usize, Others)>>;
    let mut known = Known::new();
    let mut groups: Vec<(Finding, Vec<String>)> = Vec::new();
    for f in findings {
        let (key, others) = place(&f);
        let same = known
            .entry((f.issue_def_id, f.severity.as_str(), key))
            .or_default();
        let at = same
            .iter()
            .find(|(_, o)| o.is_subset(&others) || others.is_subset(o))
            .map(|(at, _)| *at);
        if let Some(at) = at {
            let (kept, pages) = &mut groups[at];
            kept.confidence = kept.confidence.max(f.confidence);
            pages.push(f.url[url::Position::BeforePath..].to_string());
        } else {
            same.push((groups.len(), others));
            groups.push((f, Vec::new()));
        }
    }
    groups
        .into_iter()
        .map(|(mut f, others)| {
            list_pages(&mut f, &others);
            f
        })
        .collect()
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
    fn a_cookie_problem_on_many_pages_is_reported_once() {
        let on = |page: usize, name: &str, cookie: &str| {
            let mut f = finding_with(&format!("http://t.test/p{page}?q=1"), Confidence::Firm);
            f.parameter = Some(name.into());
            let raw =
                format!("GET /p{page}?q=1 HTTP/1.1\r\nHost: t.test\r\nCookie: {cookie}=x\r\n\r\n");
            f.evidence[0].request = Request::from_raw(f.url.clone(), Bytes::from(raw));
            f
        };
        let shared = |pages: usize| (0..pages).map(|p| on(p, "level", "level")).collect();
        let merged = merge_cookies(shared(8));
        assert_eq!(merged.len(), 1);
        assert!(merged[0]
            .detail
            .contains("Also on 7 other page(s): /p1?q=1"));
        assert_eq!(merge_cookies(shared(5)).len(), 5, "may be separate code");
        // The same name in the address is another input.
        let address = (0..8).map(|p| on(p, "q", "q")).collect();
        assert_eq!(merge_cookies(address).len(), 8);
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
    fn one_input_tested_in_several_ways_is_one_finding() {
        let at = |url: &str, parameter: &str, confidence| Finding {
            parameter: Some(parameter.into()),
            ..finding_with(url, confidence)
        };
        let u = "http://t.test/a";
        let out = merge_repeated_points(vec![
            at(u, "id@param_url", Confidence::Certain),
            at(u, "id", Confidence::Firm),
            at(u, "variables.id", Confidence::Firm),
            at(u, "(body)", Confidence::Firm),
            at(u, "name@param_cookie", Confidence::Firm),
            at("http://t.test/b", "(body)", Confidence::Firm),
            finding_with(u, Confidence::Firm),
        ]);
        let names: Vec<_> = out.iter().map(|f| f.parameter.as_deref()).collect();
        assert_eq!(
            names,
            [Some("id"), Some("name@param_cookie"), Some("(body)"), None]
        );
        assert_eq!(out[0].confidence, Confidence::Certain);
    }

    #[test]
    fn consolidate_keeps_distinct_fingerprints() {
        let a = finding_with("http://t.test/a", Confidence::Firm);
        let b = finding_with("http://t.test/b", Confidence::Firm);
        assert_eq!(consolidate(vec![a, b]).len(), 2);
    }

    #[test]
    fn one_problem_on_many_pages_is_one_finding() {
        let at = |url: &str, parameter: Option<&str>| {
            let mut f = finding_with(url, Confidence::Firm);
            f.parameter = parameter.map(String::from);
            f
        };
        let headers = (0..14).map(|n| at(&format!("http://t.test/p{n}"), None));
        let out = group_pages(headers.collect());
        assert_eq!(out.len(), 1);
        assert!(out[0].detail.contains("Also on 13 other page(s): /p1, "));
        assert!(out[0].detail.contains("and 3 more"), "{}", out[0].detail);

        let out = group_pages(vec![
            at("http://t.test/i.php?page=a", Some("page")),
            at("http://t.test/i.php?page=b", Some("page")),
            at("http://t.test/i.php?page=a&user=x", Some("user")),
            at("http://t.test/i.php?page=b&user=x", Some("user")),
        ]);
        assert_eq!(out.len(), 3, "`user` on two pages may be two bugs");
        let out2 = group_pages(vec![
            at("http://t.test/c?cat=a", Some("cat")),
            at("http://t.test/c?cat=a&term=x", Some("cat")),
        ]);
        assert_eq!(out2.len(), 1, "an extra parameter is the same page");
        // Grouping again changes nothing.
        assert_eq!(group_pages(out).len(), 3);
    }
}
