//! The optional browser stages of a scan: discovery after the crawl, DOM XSS
//! during the active audit.

use tokio_util::sync::CancellationToken;
use vane_browser::DomFinding;
use vane_core::check::Catalog;
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::{Request, ScanConfig};
use vane_crawl::{crawl_on, CrawlLimits, CrawlResult, SiteMap};
use vane_http::{HttpStack, SendPolicy};

const DOM_XSS_DEF: u32 = 9000428;

#[allow(clippy::too_many_arguments)]
/// Open the crawled pages in a browser, and crawl on from what that adds.
/// `opened` receives the pages, including those that only exist in scripts.
pub async fn extend(
    target: &url::Url,
    config: &ScanConfig,
    mut result: CrawlResult,
    opened: &mut Vec<url::Url>,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
) -> CrawlResult {
    on_progress("browser: opening pages".into());
    let explored = vane_browser::explore(
        &config.browser,
        target,
        &result.sitemap.pages,
        stack,
        policy,
        &limits.scope,
        limits.max_depth,
        cancel,
    )
    .await;
    let explored = match explored {
        Ok(explored) => explored,
        Err(e) => {
            on_progress(format!("browser: not used: {e:#}"));
            return result;
        }
    };
    if let Some(reason) = &explored.stopped {
        on_progress(format!("browser: stopped early: {reason}"));
    }
    on_progress(format!(
        "browser: opened {} page(s), saw {} new request(s) and {} new link(s) or form(s)",
        explored.visited.len(),
        explored.pages.len(),
        explored.follow.len()
    ));
    *opened = explored.visited;
    // The page limit is for what the crawler fetches. The browser has a limit
    // of its own, and most of what it loads are scripts and images: counted
    // here, they would leave no room for the forms it found.
    let max_pages = limits.max_pages;
    let limits = CrawlLimits {
        max_pages: max_pages + explored.pages.len(),
        ..limits.clone()
    };
    let mut follow = explored.follow;
    follow.sort_by_key(|request| !takes_input(request));
    let mut pages = std::mem::take(&mut result.sitemap.pages);
    pages.extend(explored.pages);
    let more = crawl_on(
        target.clone(),
        follow,
        SiteMap::from_pages(pages),
        stack,
        policy,
        &limits,
        |page| {
            on_progress(format!(
                "fetched {} (depth {})",
                page.exchange.request.url, page.depth
            ));
        },
    )
    .await;
    result.sitemap = more.sitemap;
    result.errors.extend(more.errors);
    result.unvisited += more.unvisited;
    if more.unvisited > 0 {
        on_progress(crate::limit_note(more.unvisited, max_pages));
    }
    result
}

/// Whether a request sends something worth testing, unlike a plain link.
fn takes_input(request: &Request) -> bool {
    !request.parsed().method.eq_ignore_ascii_case("GET") || request.url.query().is_some()
}

/// Test the pages for DOM-based cross-site scripting.
#[allow(clippy::too_many_arguments)]
pub async fn dom_findings(
    target: &url::Url,
    config: &ScanConfig,
    sitemap: &SiteMap,
    opened: &[url::Url],
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    catalog: &dyn Catalog,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
) -> Vec<Finding> {
    let tested = vane_browser::test_dom(
        &config.browser,
        target,
        opened,
        &sitemap.pages,
        stack,
        policy,
        &limits.scope,
        cancel,
    )
    .await;
    match tested {
        Ok((found, stopped)) => {
            if let Some(reason) = stopped {
                on_progress(format!("browser: stopped early: {reason}"));
            }
            on_progress(format!("browser: {} DOM XSS finding(s)", found.len()));
            found.into_iter().map(|f| finding(f, catalog)).collect()
        }
        Err(e) => {
            on_progress(format!("browser: DOM XSS not tested: {e:#}"));
            Vec::new()
        }
    }
}

fn finding(found: DomFinding, catalog: &dyn Catalog) -> Finding {
    let def = catalog.lookup(DOM_XSS_DEF);
    let (severity, note) = match found.needs_foothold {
        false => (Severity::High, ""),
        true => (
            Severity::Low,
            " An attacker needs another way to put the value there first, or has to talk the visitor into it.",
        ),
    };
    Finding {
        issue_def_id: DOM_XSS_DEF,
        name: def
            .as_ref()
            .map_or_else(|| "DOM XSS".into(), |d| d.name.clone()),
        severity,
        confidence: Confidence::Certain,
        detail: format!(
            "A script of the page runs code taken from {}. The injected code ran in a browser, twice with different values.{note} The flaw is in the page's own JavaScript, not in the server's response. {}",
            found.place, found.proof
        ),
        remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
        url: found.page,
        parameter: Some(found.parameter),
        evidence: found.exchange.into_iter().collect(),
        oast: vec![],
        cwe: def
            .map(|d| d.cwe.iter().cloned().collect())
            .unwrap_or_default(),
    }
}
