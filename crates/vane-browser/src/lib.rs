//! vane-browser — discovery and DOM XSS testing with a real browser.
//!
//! Applications that build their pages in JavaScript show little to a crawler
//! that only reads HTML. Here an installed Chrome or Chromium opens the pages,
//! runs their scripts, and presses their buttons, while every request they
//! make goes through Vane's HTTP stack. The mode is off by default because a
//! browser needs far more memory than the rest of a scan.

mod cdp;
mod dom;
mod messages;
mod tab;

pub use cdp::find;
pub use dom::{test_dom, DomFinding};

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use anyhow::Result;
use bytes::Bytes;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use vane_core::config::BrowserConfig;
use vane_core::http::{Request, Response, ResponseMeta};
use vane_crawl::{looks_destructive, looks_like_logout, request_key, CrawledPage, Scope};
use vane_http::{HttpStack, SendPolicy};

use cdp::Browser;
use tab::{Shared, Tab};

/// Pages opened per kind of address (`/item/1`, `/item/2`, …).
const PER_SHAPE: usize = 2;
/// Buttons pressed per page, and per label over the whole site.
const CLICKS_PER_PAGE: usize = 12;
const CLICKS_PER_LABEL: usize = 2;

const PAGE_SCRIPT: &str = include_str!("page.js");

fn script(call: &str) -> String {
    PAGE_SCRIPT.replace("CALL", call)
}

/// What the browser saw.
#[derive(Debug, Default)]
pub struct Explored {
    /// Requests made by pages that were not known before.
    pub pages: Vec<CrawledPage>,
    /// Links and forms of the pages as they look after their scripts ran.
    pub follow: Vec<Request>,
    /// Pages opened.
    pub visited: Vec<url::Url>,
    /// Why the browser stopped early, if it did.
    pub stopped: Option<String>,
}

/// Address with everything that varies between similar pages removed.
fn shape(url: &url::Url) -> String {
    let digits_out = |text: &str| -> String {
        let mut out = String::new();
        for c in text.chars() {
            match c.is_ascii_digit() {
                true if out.ends_with('0') => {}
                true => out.push('0'),
                false => out.push(c),
            }
        }
        out
    };
    let names = |query: &str| -> String {
        let mut names: Vec<String> = url::form_urlencoded::parse(query.as_bytes())
            .map(|(n, _)| n.into_owned())
            .collect();
        names.sort();
        names.join("&")
    };
    let fragment = url.fragment().filter(|f| is_route(f)).unwrap_or("");
    let (route, route_query) = fragment.split_once('?').unwrap_or((fragment, ""));
    format!(
        "{}?{}#{}?{}",
        digits_out(url.path()),
        names(url.query().unwrap_or("")),
        digits_out(route),
        names(route_query)
    )
}

/// `#/login` and `#!/login` are pages of their own; `#top` is not.
fn is_route(fragment: &str) -> bool {
    fragment.starts_with('/') || fragment.starts_with("!/")
}

/// HTML pages worth opening, those with scripts that read their address first.
fn html_pages(pages: &[CrawledPage]) -> Vec<url::Url> {
    let mut found: Vec<(bool, url::Url)> = pages
        .iter()
        .filter(|p| {
            p.exchange
                .request
                .parsed()
                .method
                .eq_ignore_ascii_case("GET")
        })
        .filter_map(|p| {
            let response = p.exchange.response.as_ref()?;
            let html = response.status() == 200
                && response
                    .header("content-type")
                    .is_some_and(|c| c.contains("html"));
            let body = String::from_utf8_lossy(response.body());
            let scripted = body.contains("<script") || body.contains("<SCRIPT");
            let reads = [
                "location",
                "document.URL",
                "document.referrer",
                "message",
                "Storage",
            ]
            .iter()
            .any(|s| body.contains(s));
            (html && scripted).then(|| (!reads, p.exchange.request.url.clone()))
        })
        .collect();
    found.sort_by_key(|(later, _)| *later);
    found.into_iter().map(|(_, url)| url).collect()
}

#[derive(Default)]
struct Progress {
    queue: VecDeque<(url::Url, usize)>,
    shapes: HashMap<String, usize>,
    opening: usize,
    opened: usize,
    known: HashSet<String>,
    clicked: HashMap<String, usize>,
    out: Explored,
}

impl Progress {
    fn enqueue(&mut self, url: url::Url, depth: usize, shared: &Shared<'_>) {
        let mut url = url;
        if !url.fragment().is_some_and(is_route) {
            url.set_fragment(None);
        }
        let route = url.fragment().unwrap_or("");
        if !shared.on_target(&url) || !shared.scope.allows(&url) || looks_like_logout(route) {
            return;
        }
        if self.queue.iter().any(|(q, _)| *q == url) || self.out.visited.contains(&url) {
            return;
        }
        let seen = self.shapes.entry(shape(&url)).or_insert(0);
        if *seen < PER_SHAPE {
            *seen += 1;
            self.queue.push_back((url, depth));
        }
    }
}

/// Open the target and the pages in `known`, follow what their scripts add,
/// and return everything that was not found without a browser.
#[allow(clippy::too_many_arguments)]
pub async fn explore(
    cfg: &BrowserConfig,
    target: &url::Url,
    known: &[CrawledPage],
    stack: &HttpStack,
    policy: &SendPolicy,
    scope: &Scope,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<Explored> {
    let browser = Browser::launch(cfg).await?;
    let shared = Shared::new(cfg, stack, policy, scope, target);
    let mut start = Progress {
        known: known
            .iter()
            .map(|p| request_key(&p.exchange.request))
            .collect(),
        ..Default::default()
    };
    start.enqueue(target.clone(), 0, &shared);
    for url in html_pages(known) {
        start.enqueue(url, 1, &shared);
    }
    let progress = Mutex::new(start);
    let workers = (0..cfg.tabs.clamp(1, 8))
        .map(|_| explore_tab(&browser, &shared, &progress, max_depth, cancel));
    let ended = futures::future::join_all(workers).await;
    let mut out = progress.into_inner().unwrap().out;
    out.stopped = ended
        .into_iter()
        .filter_map(Result::err)
        .map(|e| e.to_string())
        .next();
    browser.close().await;
    Ok(out)
}

async fn explore_tab(
    browser: &Browser,
    shared: &Shared<'_>,
    progress: &Mutex<Progress>,
    max_depth: usize,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut tab = Tab::open(browser, shared).await?;
    while !cancel.is_cancelled() && !browser.gone() {
        let next = {
            let mut p = progress.lock().unwrap();
            if p.opened >= shared.cfg.max_pages {
                break;
            }
            let next = p.queue.pop_front();
            if let Some((url, _)) = &next {
                p.opened += 1;
                p.opening += 1;
                p.out.visited.push(url.clone());
            } else if p.opening == 0 {
                break; // nobody can add more
            }
            next
        };
        let Some((url, depth)) = next else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let done = explore_page(&mut tab, shared, progress, &url, depth, max_depth).await;
        progress.lock().unwrap().opening -= 1;
        if let Err(e) = done {
            tracing::debug!("browser: {url}: {e:#}");
        }
    }
    if browser.gone() {
        anyhow::bail!("{}", browser.why_gone());
    }
    Ok(())
}

async fn explore_page(
    tab: &mut Tab<'_>,
    shared: &Shared<'_>,
    progress: &Mutex<Progress>,
    url: &url::Url,
    depth: usize,
    max_depth: usize,
) -> Result<()> {
    let loaded = tab.goto(url.as_str()).await;
    collect(tab, shared, progress, depth, max_depth).await?;
    loaded?;
    // Pressing buttons is what submitting a form is: active scans only.
    if !shared.scope.submit_forms {
        return Ok(());
    }
    let here = tab.evaluate("location.href").await?;
    let labels = tab.evaluate(&script("api.clickable()")).await?;
    let mut presses = 0;
    for label in labels.as_array().into_iter().flatten() {
        let Some(label) = label.as_str() else {
            continue;
        };
        if presses == CLICKS_PER_PAGE
            || looks_like_logout(label)
            || (shared.scope.avoids_destructive() && looks_destructive(label))
        {
            continue;
        }
        {
            let mut p = progress.lock().unwrap();
            let clicked = p.clicked.entry(label.to_string()).or_insert(0);
            if *clicked == CLICKS_PER_LABEL {
                continue;
            }
            *clicked += 1;
        }
        presses += 1;
        if tab.evaluate("location.href").await? != here {
            tab.goto(url.as_str()).await?;
        }
        fill(tab).await?;
        tab.act(&script(&format!("api.click({})", Value::from(label))))
            .await?;
        collect(tab, shared, progress, depth, max_depth).await?;
    }
    Ok(())
}

/// Give every empty field a value that fits it.
async fn fill(tab: &mut Tab<'_>) -> Result<()> {
    let fields = tab.evaluate(&script("api.fields()")).await?;
    let values: Vec<Value> = fields
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| {
            let part = |i: usize| f[i].as_str().unwrap_or("");
            vane_crawl::links::smart_value(part(0), part(1)).into()
        })
        .collect();
    if !values.is_empty() {
        tab.evaluate(&script(&format!("api.fill({})", Value::Array(values))))
            .await?;
    }
    Ok(())
}

/// Record what the page requested and what it shows now.
async fn collect(
    tab: &mut Tab<'_>,
    shared: &Shared<'_>,
    progress: &Mutex<Progress>,
    depth: usize,
    max_depth: usize,
) -> Result<()> {
    let view = tab.evaluate(&script("api.look()")).await;
    let exchanges = tab.take_exchanges();
    let opened = std::mem::take(&mut tab.opened);
    let mut p = progress.lock().unwrap();
    for exchange in exchanges {
        if p.known.insert(request_key(&exchange.request)) {
            p.out.pages.push(CrawledPage {
                exchange,
                depth: depth + 1,
            });
        }
    }
    let view = view?;
    let Some(at) = view["url"].as_str().and_then(|u| url::Url::parse(u).ok()) else {
        return Ok(());
    };
    if depth >= max_depth || !shared.on_target(&at) {
        return Ok(());
    }
    let links = view["links"].as_array().into_iter().flatten();
    let found = links
        .filter_map(Value::as_str)
        .chain(opened.iter().map(String::as_str))
        .filter_map(|u| url::Url::parse(u).ok())
        .filter(|u| {
            // Ordinary links are the crawler's; a page has to be opened here
            // only if its content comes from scripts.
            u.fragment().is_some_and(is_route) || !p.known.contains(&format!("GET {u}"))
        })
        .collect::<Vec<_>>();
    p.enqueue(at.clone(), depth + 1, shared);
    for url in found {
        p.enqueue(url, depth + 1, shared);
    }
    let html = view["html"].as_str().unwrap_or("");
    let rendered = Response::from_raw(
        Bytes::from(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}"
        )),
        ResponseMeta::unmeasured(),
    );
    let mut follow: Vec<Request> = vane_crawl::links::extract(&at, &rendered)
        .into_iter()
        .map(Request::get)
        .collect();
    if shared.scope.submit_forms {
        follow.extend(vane_crawl::links::forms(
            &at,
            &rendered,
            shared.scope.avoids_destructive(),
        ));
    }
    for request in follow {
        if p.known.insert(request_key(&request)) {
            p.out.follow.push(request);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_pages_share_a_shape() {
        let s = |u: &str| shape(&u.parse().unwrap());
        assert_eq!(
            s("http://t.test/item/12?b=1&a=2"),
            s("http://t.test/item/7?a=&b=")
        );
        assert_eq!(s("http://t.test/#top"), s("http://t.test/"));
        assert_ne!(s("http://t.test/#/login"), s("http://t.test/"));
        assert_eq!(
            s("http://t.test/#/order/1?q=a"),
            s("http://t.test/#/order/25?q=b")
        );
        assert_ne!(s("http://t.test/#/search?q=a"), s("http://t.test/#/search"));
    }
}
