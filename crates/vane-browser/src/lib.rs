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
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_crawl::{looks_destructive, looks_like_logout, request_key, CrawledPage, Scope};
use vane_http::{HttpStack, SendPolicy};

use cdp::Browser;
use tab::{Shared, Tab};

/// Pages opened per kind of address (`/item/1`, `/item/2`, …).
const PER_SHAPE: usize = 2;
/// Buttons pressed on a page without learning anything new, in all, and per
/// label over the whole site.
const IDLE_CLICKS: usize = 12;
const CLICKS_PER_PAGE: usize = 400;
const CLICKS_PER_LABEL: usize = 2;
/// Menus inside menus: how many presses may lead to a button.
const MENU_DEPTH: usize = 4;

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

/// What a request is for: records of one list differ only in a number.
fn kind(request: &Request) -> String {
    let path: Vec<&str> = request
        .url
        .path()
        .split('/')
        .map(|part| match part.parse::<u64>() {
            Ok(_) => "0",
            Err(_) => part,
        })
        .collect();
    let mut names: Vec<_> = request.url.query_pairs().map(|(n, _)| n).collect();
    names.sort();
    names.dedup();
    let method = &request.parsed().method;
    format!("{method} {}?{}", path.join("/"), names.join("&"))
}

/// Pictures, styles, fonts, and scripts: seeing another one is no reason to
/// press more buttons.
fn is_decoration(exchange: &HttpExchange) -> bool {
    let response = exchange.response.as_ref();
    let kind = response.and_then(|r| r.header("content-type"));
    let kind = kind.unwrap_or("").to_ascii_lowercase();
    ["image/", "font/", "audio/", "video/", "text/css"]
        .iter()
        .any(|k| kind.starts_with(k))
        || kind.contains("javascript")
        || kind.contains("font")
}

/// A button on the page: its number there, and what led to it.
struct Button {
    index: u64,
    label: String,
    /// Labels of the buttons pressed before it appeared, and its own.
    path: String,
    depth: usize,
    /// Pressing it probably replaces the buttons that belong to another entry.
    in_menu: bool,
}

async fn fresh_buttons(tab: &mut Tab<'_>, path: &str, depth: usize) -> Result<Vec<Button>> {
    let found = tab.evaluate(&script("api.fresh()")).await?;
    let mut buttons: Vec<Button> = found
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| {
            let label = b[1].as_str()?.to_string();
            Some(Button {
                index: b[0].as_u64()?,
                path: format!("{path}\n{label}"),
                label,
                depth,
                in_menu: b[2] == true,
            })
        })
        .collect();
    // The first entry of a menu is often shown already, and pressing the
    // second replaces the buttons that belong to it.
    buttons.sort_by_key(|b| b.in_menu);
    Ok(buttons)
}

/// `#/login`, `#!/login`, and `#lesson/3` are pages of their own; `#top` is not.
fn is_route(fragment: &str) -> bool {
    fragment.split('?').next().unwrap_or("").contains('/')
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
    /// Kinds of requests seen, see [`kind`].
    kinds: HashSet<String>,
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
    tracing::debug!("browser: opening {url}");
    let loaded = tab.goto(url.as_str()).await;
    collect(tab, shared, progress, depth, max_depth).await?;
    loaded?;
    // Pressing buttons is what submitting a form is: active scans only.
    if !shared.scope.submit_forms {
        return Ok(());
    }
    let here = tab.evaluate("location.href").await?;
    let mut waiting: VecDeque<Button> = fresh_buttons(tab, "", 0).await?.into();
    let (mut presses, mut idle) = (0, 0);
    while let Some(button) = waiting.pop_front() {
        if presses == CLICKS_PER_PAGE || idle == IDLE_CLICKS {
            break;
        }
        if looks_like_logout(&button.label)
            || (shared.scope.avoids_destructive() && looks_destructive(&button.label))
        {
            continue;
        }
        {
            let mut p = progress.lock().unwrap();
            let clicked = p.clicked.entry(button.path.clone()).or_insert(0);
            if *clicked == CLICKS_PER_LABEL {
                continue;
            }
            *clicked += 1;
        }
        let mut index = Some(button.index);
        if tab.evaluate("location.href").await? != here {
            tab.goto(url.as_str()).await?;
            // The same buttons, numbered anew. What a menu had opened is gone.
            let mut again = fresh_buttons(tab, "", 0).await?;
            let mut renumber = |path: &str| {
                let at = again.iter().position(|b| b.path == path)?;
                Some(again.remove(at).index)
            };
            index = renumber(&button.path);
            waiting = waiting
                .into_iter()
                .filter_map(|b| {
                    let index = renumber(&b.path)?;
                    Some(Button { index, ..b })
                })
                .collect();
        }
        let Some(index) = index else {
            continue;
        };
        fill(tab, shared).await?;
        let pressed = tab.press(&script(&format!("api.click({index})"))).await?;
        if pressed == false {
            continue; // replaced by something else in the meantime
        }
        presses += 1;
        let learned = collect(tab, shared, progress, depth, max_depth).await?;
        idle = if learned { 0 } else { idle + 1 };
        tracing::debug!("browser: pressed {:?}, learned: {learned}", button.label);
        if button.depth < MENU_DEPTH && tab.evaluate("location.href").await? == here {
            // What a menu entry opened comes before the next entry replaces it.
            let opened = fresh_buttons(tab, &button.path, button.depth + 1).await?;
            for button in opened.into_iter().rev() {
                waiting.push_front(button);
            }
        }
    }
    Ok(())
}

/// Give every empty field a value that fits it.
async fn fill(tab: &mut Tab<'_>, shared: &Shared<'_>) -> Result<()> {
    let known = shared.scope.fill(shared.stack.account_password());
    let fields = tab.evaluate(&script("api.fields()")).await?;
    let values: Vec<Value> = fields
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| {
            let part = |i: usize| f[i].as_str().unwrap_or("");
            known.value(part(0), part(1)).into()
        })
        .collect();
    tab.evaluate(&script(&format!("api.fill({})", Value::Array(values))))
        .await?;
    Ok(())
}

/// Record what the page requested and what it shows now. Returns whether the
/// page made a kind of request not seen before.
async fn collect(
    tab: &mut Tab<'_>,
    shared: &Shared<'_>,
    progress: &Mutex<Progress>,
    depth: usize,
    max_depth: usize,
) -> Result<bool> {
    let view = tab.evaluate(&script("api.look()")).await;
    let exchanges = tab.take_exchanges();
    let opened = std::mem::take(&mut tab.opened);
    let mut p = progress.lock().unwrap();
    let mut learned = false;
    for exchange in exchanges {
        if !is_decoration(&exchange) {
            learned |= p.kinds.insert(kind(&exchange.request));
        }
        if p.known.insert(request_key(&exchange.request)) {
            p.out.pages.push(CrawledPage {
                exchange,
                depth: depth + 1,
            });
        }
    }
    let view = view?;
    let Some(at) = view["url"].as_str().and_then(|u| url::Url::parse(u).ok()) else {
        return Ok(learned);
    };
    if depth >= max_depth || !shared.on_target(&at) {
        return Ok(learned);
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
        follow.extend(vane_crawl::links::forms_as(
            &at,
            &rendered,
            shared.scope.avoids_destructive(),
            shared.scope.fill(shared.stack.account_password()),
        ));
    }
    for request in follow {
        if p.known.insert(request_key(&request)) {
            p.out.follow.push(request);
        }
    }
    Ok(learned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_of_one_kind_and_named_pages_are_not() {
        let k = |u: &str| kind(&Request::get(u.parse().unwrap()));
        assert_eq!(
            k("http://t.test/cart/1?q=a"),
            k("http://t.test/cart/22?q=b")
        );
        assert_ne!(k("http://t.test/LEVEL_1"), k("http://t.test/LEVEL_2"));
        assert_ne!(k("http://t.test/x?a=1"), k("http://t.test/x?b=1"));
    }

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
