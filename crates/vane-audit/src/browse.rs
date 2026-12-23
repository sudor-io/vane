//! The optional browser stages of a scan: discovery after the crawl, DOM XSS
//! during the active audit.

use tokio_util::sync::CancellationToken;
use vane_browser::DomFinding;
use vane_core::check::Catalog;
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::ScanConfig;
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
    let mut pages = std::mem::take(&mut result.sitemap.pages);
    pages.extend(explored.pages);
    let more = crawl_on(
        target.clone(),
        explored.follow,
        SiteMap::from_pages(pages),
        stack,
        policy,
        limits,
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
    result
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
    let place = match (&found.parameter, found.in_fragment) {
        (Some(name), true) => format!("parameter '{name}' in the URL fragment"),
        (Some(name), false) => format!("URL parameter '{name}'"),
        (None, _) => "the URL fragment (after #)".into(),
    };
    Finding {
        issue_def_id: DOM_XSS_DEF,
        name: def
            .as_ref()
            .map_or_else(|| "DOM XSS".into(), |d| d.name.clone()),
        severity: Severity::High,
        confidence: Confidence::Certain,
        detail: format!(
            "A script of the page runs code taken from {place}. Opening this address in a browser ran the injected code, twice with different values: {} The payload is not in the server's response, so the flaw is in the page's own JavaScript.",
            found.proof
        ),
        remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
        url: found.page,
        parameter: Some(found.parameter.unwrap_or_else(|| "(fragment)".into())),
        evidence: found.exchange.into_iter().collect(),
        oast: vec![],
        cwe: def
            .map(|d| d.cwe.iter().cloned().collect())
            .unwrap_or_default(),
    }
}
