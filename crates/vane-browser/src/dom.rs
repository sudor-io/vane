//! DOM-based cross-site scripting.
//!
//! Scripts that copy part of the page address into the document, into code, or
//! into a navigation run whatever the address contains. The server never sees
//! the problem, so the only proof is a browser: each part of the address is
//! replaced by a payload that calls a function only this tab has, and a
//! finding is that call.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use tokio_util::sync::CancellationToken;
use vane_core::config::BrowserConfig;
use vane_core::http::HttpExchange;
use vane_crawl::{CrawledPage, Scope};
use vane_http::{HttpStack, SendPolicy};

use crate::cdp::Browser;
use crate::tab::{Shared, Tab};
use crate::{html_pages, is_route, shape};

/// Parameters tested per page.
const MAX_PARAMETERS: usize = 6;

/// A script of the page ran code taken from its address.
#[derive(Debug, Clone)]
pub struct DomFinding {
    /// The page as visited, without the payload.
    pub page: url::Url,
    /// Address that runs the payload when opened.
    pub proof: String,
    /// Parameter name; `None` for the whole fragment.
    pub parameter: Option<String>,
    pub in_fragment: bool,
    /// The document as the server sent it.
    pub exchange: Option<HttpExchange>,
}

/// `N` becomes the number of the probe.
const PAYLOADS: &[&str] = &[
    // Written into the document, also from inside an attribute or element
    // that would otherwise contain it.
    r#"'"></option></select></textarea></title></script><img src=vane: onerror=vaneDomXss(N)>"#,
    // Used as an address, or evaluated (where `javascript:` is a label).
    "javascript:vaneDomXss(N)",
    // Built into a string that is evaluated.
    "'-vaneDomXss(N)-'",
];

#[derive(Debug, Clone, PartialEq)]
enum Place {
    Fragment,
    Query(String),
    /// Parameter of a `#/route?name=value`.
    Route(String),
}

fn places(url: &url::Url) -> Vec<Place> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    match url.fragment().filter(|f| is_route(f)) {
        None => out.push(Place::Fragment),
        Some(route) => {
            let query = route.split_once('?').map_or("", |(_, q)| q);
            for (name, _) in url::form_urlencoded::parse(query.as_bytes()) {
                if seen.insert(name.to_string()) {
                    out.push(Place::Route(name.into_owned()));
                }
            }
        }
    }
    for (name, _) in url.query_pairs() {
        if seen.insert(name.to_string()) {
            out.push(Place::Query(name.into_owned()));
        }
    }
    out.truncate(MAX_PARAMETERS);
    out
}

fn with_value(query: &str, wanted: &str, payload: &str) -> String {
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let value = if name == wanted { payload } else { &value };
        out.append_pair(&name, value);
    }
    // Scripts decode with functions that leave `+` alone.
    out.finish().replace('+', "%20")
}

fn build(url: &url::Url, place: &Place, payload: &str) -> String {
    let mut url = url.clone();
    match place {
        // As text: the browser encodes what an address bar would.
        Place::Fragment => {
            url.set_fragment(None);
            format!("{url}#{payload}")
        }
        Place::Query(name) => {
            let query = with_value(url.query().unwrap_or(""), name, payload);
            url.set_query(Some(&query));
            url.to_string()
        }
        Place::Route(name) => {
            let fragment = url.fragment().unwrap_or("").to_string();
            let (route, query) = fragment.split_once('?').unwrap_or((&fragment, ""));
            url.set_fragment(Some(&format!(
                "{route}?{}",
                with_value(query, name, payload)
            )));
            url.to_string()
        }
    }
}

/// Test the address parts of `visited` and of the HTML pages in `known`.
#[allow(clippy::too_many_arguments)]
pub async fn test_dom(
    cfg: &BrowserConfig,
    target: &url::Url,
    visited: &[url::Url],
    known: &[CrawledPage],
    stack: &HttpStack,
    policy: &SendPolicy,
    scope: &Scope,
    cancel: &CancellationToken,
) -> Result<(Vec<DomFinding>, Option<String>)> {
    let mut shapes = HashSet::new();
    let mut work: VecDeque<(url::Url, Place)> = VecDeque::new();
    // Pages whose own scripts read the address come first in `known`.
    for url in html_pages(known).into_iter().chain(visited.to_vec()) {
        if shapes.len() == cfg.max_pages {
            break;
        }
        if url.origin() == target.origin() && shapes.insert(shape(&url)) {
            work.extend(places(&url).into_iter().map(|p| (url.clone(), p)));
        }
    }
    if work.is_empty() {
        return Ok((Vec::new(), None));
    }
    let browser = Browser::launch(cfg).await?;
    let shared = Shared::new(cfg, stack, policy, scope, target);
    let work = Mutex::new(work);
    let found = Mutex::new(Vec::new());
    let number = AtomicUsize::new(1);
    let workers = (0..cfg.tabs.clamp(1, 8)).map(|_| async {
        let mut tab = Tab::open(&browser, &shared).await?;
        while !cancel.is_cancelled() {
            let next = work.lock().unwrap().pop_front();
            let Some((url, place)) = next else {
                break;
            };
            match test_place(&mut tab, &url, &place, &number).await {
                Ok(hit) => found.lock().unwrap().extend(hit),
                Err(e) if browser.gone() => return Err(e),
                Err(e) => tracing::debug!("browser: {url}: {e:#}"),
            }
        }
        Ok(())
    });
    let ended: Vec<Result<()>> = futures::future::join_all(workers).await;
    let stopped = ended
        .into_iter()
        .filter_map(Result::err)
        .map(|e| e.to_string())
        .next();
    browser.close().await;
    let mut found = found.into_inner().unwrap();
    found.sort_by(|a: &DomFinding, b| (&a.page, &a.parameter).cmp(&(&b.page, &b.parameter)));
    Ok((found, stopped))
}

async fn test_place(
    tab: &mut Tab<'_>,
    url: &url::Url,
    place: &Place,
    number: &AtomicUsize,
) -> Result<Option<DomFinding>> {
    for payload in PAYLOADS {
        // Twice, each with its own number.
        let mut proven = None;
        for _ in 0..2 {
            let n = number.fetch_add(1, Ordering::Relaxed).to_string();
            let address = build(url, place, &payload.replace('N', &n));
            tab.take_exchanges();
            let loaded = tab.goto(&address).await;
            if !tab.hits.contains(&n) {
                loaded?;
                proven = None;
                break;
            }
            // Sent back by the server: that is reflected XSS, which has a
            // check of its own.
            let call = format!("vaneDomXss({n})");
            let exchanges = tab.take_exchanges();
            let returned = exchanges.iter().any(|e| {
                e.response
                    .as_ref()
                    .is_some_and(|r| r.body_contains(call.as_bytes()))
            });
            if returned {
                return Ok(None);
            }
            proven = Some((address, exchanges.into_iter().next()));
        }
        if let Some((proof, exchange)) = proven {
            return Ok(Some(DomFinding {
                page: url.clone(),
                proof,
                parameter: match place {
                    Place::Fragment => None,
                    Place::Query(name) | Place::Route(name) => Some(name.clone()),
                },
                in_fragment: !matches!(place, Place::Query(_)),
                exchange,
            }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_go_into_each_part_of_an_address() {
        let url: url::Url = "http://t.test/p?a=1&b=2".parse().unwrap();
        assert_eq!(
            places(&url),
            [
                Place::Fragment,
                Place::Query("a".into()),
                Place::Query("b".into())
            ]
        );
        assert_eq!(
            build(&url, &Place::Query("b".into()), "x y"),
            "http://t.test/p?a=1&b=x%20y"
        );
        assert_eq!(
            build(&url, &Place::Fragment, "<x>"),
            "http://t.test/p?a=1&b=2#<x>"
        );
        let route: url::Url = "http://t.test/#/search?q=1".parse().unwrap();
        assert_eq!(places(&route), [Place::Route("q".into())]);
        assert_eq!(
            build(&route, &Place::Route("q".into()), "v"),
            "http://t.test/#/search?q=v"
        );
    }
}
