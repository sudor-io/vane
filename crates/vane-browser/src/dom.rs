//! DOM-based cross-site scripting.
//!
//! Scripts that copy part of the page address into the document, into code, or
//! into a navigation run whatever the address contains. The server never sees
//! the problem, so the only proof is a browser: each part of the address is
//! replaced by a payload that calls a function only this tab has, and a
//! finding is that call.
//!
//! The same is done with what else a stranger can hand to a page: messages
//! from another window, the referrer, and the window name. Values in the
//! browser's storage are tested too; they need a second flaw to be filled in.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;
use vane_core::config::BrowserConfig;
use vane_core::http::HttpExchange;
use vane_crawl::{looks_destructive, looks_like_logout, CrawledPage, Scope};
use vane_http::{HttpStack, SendPolicy};

use crate::cdp::Browser;
use crate::messages;
use crate::tab::{Shared, Tab};
use crate::{html_pages, is_route, script, shape};

/// Parameters tested per page.
const MAX_PARAMETERS: usize = 6;
/// Pages on which the same stored value, or the referrer, is tested. Scripts
/// shared by all pages usually do the same with it everywhere.
const PAGES_PER_SOURCE: usize = 4;
const MAX_STORED: usize = 8;
const STRANGER: &str = "https://vane-other-site.test";

/// A script of the page ran code taken from something others can set.
#[derive(Debug, Clone)]
pub struct DomFinding {
    /// The page as visited, without the payload.
    pub page: url::Url,
    /// Where the code was put, in words: "the URL fragment (after #)".
    pub place: String,
    /// Short name of the place, for example the parameter.
    pub parameter: String,
    /// What to do to see it happen.
    pub proof: String,
    /// The value has to be written by the page itself or by another flaw.
    pub needs_foothold: bool,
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
    /// Messages with the shape the listeners of the page expect.
    Message(Vec<Value>),
    /// `local:key` or `session:key`, and the value found there.
    Stored(String, Option<String>),
    Referrer,
    WindowName,
    /// Text box number, and its name.
    Typed(usize, String),
}

impl Place {
    fn describe(&self) -> (String, String) {
        match self {
            Place::Fragment => ("the URL fragment (after #)".into(), "(fragment)".into()),
            Place::Query(name) => (format!("URL parameter '{name}'"), name.clone()),
            Place::Route(name) => (
                format!("parameter '{name}' in the URL fragment"),
                name.clone(),
            ),
            Place::Message(_) => (
                "a message sent by another window (postMessage)".into(),
                "(message)".into(),
            ),
            Place::Stored(place, _) => {
                let (area, key) = place.split_once(':').unwrap_or(("", place));
                (
                    format!("the value '{key}' in the browser's {area} storage"),
                    format!("({area} storage) {key}"),
                )
            }
            Place::Referrer => (
                "the address of the page the visitor came from (document.referrer)".into(),
                "(referrer)".into(),
            ),
            Place::WindowName => ("the window name".into(), "(window name)".into()),
            Place::Typed(_, name) => (format!("the text box '{name}'"), name.clone()),
        }
    }

    /// Whether the payload is part of a request, so that the server could
    /// have sent it back.
    fn is_sent(&self) -> bool {
        matches!(
            self,
            Place::Fragment | Place::Query(_) | Place::Route(_) | Place::Typed(..)
        )
    }
}

/// What the scripts of a page read, as `watch.js` noted it.
fn other_places(state: &Value) -> Vec<Place> {
    let mut out = Vec::new();
    let listeners: Vec<&str> = state["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !listeners.is_empty() {
        out.push(Place::Message(messages::shapes(&listeners)));
    }
    if state["referrer"] == true {
        out.push(Place::Referrer);
    }
    if state["name"] == true {
        out.push(Place::WindowName);
    }
    let stored = state["stored"].as_object().into_iter().flatten();
    out.extend(
        stored
            .take(MAX_STORED)
            .map(|(k, v)| Place::Stored(k.clone(), v.as_str().map(String::from))),
    );
    out
}

/// `payload` as a stored value of the same form as `old`.
fn stored_value(old: Option<&str>, payload: &str) -> String {
    match old.and_then(|o| serde_json::from_str::<Value>(o).ok()) {
        Some(mut value) if value.is_object() || value.is_array() => {
            messages::replace_texts(&mut value, payload);
            value.to_string()
        }
        _ => payload.to_string(),
    }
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
        _ => url.to_string(),
    }
}

/// One thing to do in a tab.
enum Job {
    /// Load the page and see what else its scripts read.
    Survey(url::Url),
    Test(url::Url, Place),
}

/// Test the address parts of `visited` and of the HTML pages in `known`, and
/// whatever else the scripts of these pages read.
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
    let mut work: VecDeque<Job> = VecDeque::new();
    // Pages whose own scripts read the address come first in `known`.
    let mut candidates: Vec<url::Url> = html_pages(known);
    candidates.extend(visited.iter().cloned());
    // Then whatever has a value in it, such as `#/search?q=`.
    candidates.sort_by_key(|url| {
        let route = url
            .fragment()
            .is_some_and(|f| is_route(f) && f.contains('?'));
        !(route || url.query().is_some())
    });
    for url in candidates {
        if shapes.len() == cfg.max_pages {
            break;
        }
        if url.origin() == target.origin() && shapes.insert(shape(&url)) {
            work.extend(places(&url).into_iter().map(|p| Job::Test(url.clone(), p)));
            work.push_back(Job::Survey(url));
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
    let tested: Mutex<HashMap<String, usize>> = Mutex::default();
    let proven: Mutex<HashSet<String>> = Mutex::default();
    let workers = (0..cfg.tabs.clamp(1, 8)).map(|_| async {
        let mut tab = Tab::open(&browser, &shared).await?;
        while !cancel.is_cancelled() {
            let next = work.lock().unwrap().pop_front();
            let Some(job) = next else {
                break;
            };
            let (url, done) = match job {
                Job::Survey(url) => {
                    let read = survey(&mut tab, &url).await;
                    let read = read.map(|places| {
                        let mut tested = tested.lock().unwrap();
                        let new = places.into_iter().filter(|place| {
                            let (key, most) = match place {
                                // The same listener acts the same anywhere.
                                Place::Message(shapes) => (format!("{shapes:?}"), 1),
                                Place::Stored(name, _) => (name.clone(), PAGES_PER_SOURCE),
                                other => (format!("{other:?}"), PAGES_PER_SOURCE),
                            };
                            let count = tested.entry(key).or_default();
                            *count += 1;
                            *count <= most
                        });
                        let new: Vec<Job> = new.map(|p| Job::Test(url.clone(), p)).collect();
                        work.lock().unwrap().extend(new);
                        None
                    });
                    (url, read)
                }
                Job::Test(url, place) => {
                    // The same box in the frame of every page is one flaw.
                    let typed = matches!(place, Place::Typed(..)).then(|| format!("{place:?}"));
                    if typed
                        .as_ref()
                        .is_some_and(|t| proven.lock().unwrap().contains(t))
                    {
                        continue;
                    }
                    let hit = test_place(&mut tab, &url, &place, &number).await;
                    if matches!(hit, Ok(Some(_))) {
                        proven.lock().unwrap().extend(typed);
                    }
                    (url, hit)
                }
            };
            match done {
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
    let mut unique: Vec<DomFinding> = Vec::new();
    for finding in found {
        if !unique.iter().any(|known| same_flaw(known, &finding)) {
            unique.push(finding);
        }
    }
    let found = unique;
    Ok((found, stopped))
}

/// The same parameter of the same page, or of the same route of a single-page
/// application that the server gives out under several addresses.
fn same_flaw(a: &DomFinding, b: &DomFinding) -> bool {
    let route = |f: &DomFinding| f.page.fragment().filter(|r| is_route(r)).map(String::from);
    let body = |f: &DomFinding| {
        let response = f.exchange.as_ref()?.response.as_ref()?;
        Some(response.body().to_vec())
    };
    a.parameter == b.parameter
        && (a.page == b.page
            || (route(a).is_some()
                && route(a) == route(b)
                && body(a).is_some()
                && body(a) == body(b)))
}

async fn survey(tab: &mut Tab<'_>, url: &url::Url) -> Result<Vec<Place>> {
    tab.goto(url.as_str()).await?;
    let state = tab
        .evaluate(
            "(() => { const s = window[Symbol.for('vane')]; if (!s) return null; \
             const m = window.onmessage; \
             return {...s, messages: m ? [...s.messages, String(m)] : s.messages}; })()",
        )
        .await?;
    let mut places = other_places(&state);
    // What a button does with the text is only known by pressing it.
    if tab.shared.scope.submit_forms {
        let boxes = tab.evaluate(&script("api.boxes()")).await?;
        let names = boxes.as_array().into_iter().flatten().enumerate();
        places.extend(names.filter_map(|(i, n)| Some(Place::Typed(i, n.as_str()?.into()))));
    }
    Ok(places)
}

/// Open the page with `payload` in `place`. Returns how to repeat it.
async fn deliver(
    tab: &mut Tab<'_>,
    url: &url::Url,
    place: &Place,
    payload: &str,
) -> (String, Result<()>) {
    match place {
        Place::Fragment | Place::Query(_) | Place::Route(_) => {
            let address = build(url, place, payload);
            let loaded = tab.goto(&address).await;
            (format!("Open this address: {address}"), loaded)
        }
        Place::Message(shapes) => {
            let sent: Vec<Value> = shapes
                .iter()
                .map(|shape| messages::fill(shape, payload))
                .collect();
            let proof = format!(
                "From another site, open the page in a window or frame and send it one of these messages with postMessage: {}",
                sent.iter().map(Value::to_string).collect::<Vec<_>>().join(" or ")
            );
            if let Err(e) = tab.goto(url.as_str()).await {
                return (proof, Err(e));
            }
            // The sender is a real other window, and its origin a foreign one.
            let script = format!(
                "(() => {{ const f = document.createElement('iframe'); f.hidden = true; \
                 document.documentElement.append(f); \
                 for (const data of {}) window.dispatchEvent(new MessageEvent('message', \
                 {{data, origin: '{STRANGER}', source: f.contentWindow}})); }})()",
                Value::Array(sent)
            );
            (proof, tab.act(&script).await.map(|_| ()))
        }
        Place::Stored(name, old) => {
            let value = stored_value(old.as_deref(), payload);
            let proof = format!(
                "Store this value and load the page: {}",
                Value::from(value.as_str())
            );
            let loaded = tab.goto_with(url.as_str(), json!({ name: value })).await;
            (proof, loaded)
        }
        Place::Referrer => {
            let encoded: String =
                url::form_urlencoded::byte_serialize(payload.as_bytes()).collect();
            let from = format!("{STRANGER}/?q={}", encoded.replace('+', "%20"));
            let loaded = tab.goto_from(url.as_str(), &from).await;
            (
                format!("Come to the page from this address: {from}"),
                loaded,
            )
        }
        Place::Typed(index, name) => {
            let proof = format!("Type this into the text box '{name}' and confirm: {payload}");
            let typed = type_into(tab, url, *index, payload).await;
            (proof, typed)
        }
        Place::WindowName => {
            let loaded = tab
                .goto_with(url.as_str(), json!({ "name": payload }))
                .await;
            let proof = format!(
                "Open the page from another site with window.open(address, name) and this name: {payload}"
            );
            (proof, loaded)
        }
    }
}

async fn type_into(tab: &mut Tab<'_>, url: &url::Url, index: usize, text: &str) -> Result<()> {
    tab.goto(url.as_str()).await?;
    let call = format!("api.type({index}, {})", Value::from(text));
    let near = tab.act(&script(&call)).await?;
    let careful = tab.shared.scope.avoids_destructive();
    let button = near.as_array().into_iter().flatten().find(|b| {
        let label = b[1].as_str().unwrap_or("");
        !looks_like_logout(label) && !(careful && looks_destructive(label))
    });
    if let Some(button) = button {
        tab.act(&script(&format!("api.click({})", button[0])))
            .await?;
    }
    Ok(())
}

/// The address the page went to with the typed text, and the text's place in
/// it. A harmless value stands in for the text.
async fn typed_address(tab: &mut Tab<'_>, page: &url::Url) -> Option<(url::Url, Place)> {
    let now = tab.evaluate("location.href").await.ok()?;
    address_with_text(&now.as_str()?.parse().ok()?, page)
}

fn address_with_text(address: &url::Url, page: &url::Url) -> Option<(url::Url, Place)> {
    if address.origin() != page.origin() {
        return None;
    }
    let holds = |text: &str| text.contains("vaneDomXss");
    let fragment = address.fragment().unwrap_or("");
    let route = fragment.split_once('?').map_or("", |(_, q)| q);
    let place = places(address).into_iter().find(|place| match place {
        Place::Fragment => holds(fragment),
        Place::Query(name) => address.query_pairs().any(|(n, v)| n == *name && holds(&v)),
        Place::Route(name) => {
            url::form_urlencoded::parse(route.as_bytes()).any(|(n, v)| n == *name && holds(&v))
        }
        _ => false,
    })?;
    let plain = build(address, &place, "vane").parse().ok()?;
    Some((plain, place))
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
            tab.take_exchanges();
            let (proof, loaded) = deliver(tab, url, place, &payload.replace('N', &n)).await;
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
            if returned && place.is_sent() {
                return Ok(None);
            }
            // The page itself, not what its scripts asked for.
            let mut page = url.clone();
            page.set_fragment(None);
            let is_page = |e: &HttpExchange| {
                let asked = &e.request.url;
                asked.path() == page.path() && e.request.parsed().method == "GET"
            };
            let document = exchanges.into_iter().find(is_page);
            proven = Some((proof, document));
        }
        if let Some((proof, exchange)) = proven {
            // Typing may have changed the address: then a link does it too.
            if matches!(place, Place::Typed(..)) {
                if let Some((address, place)) = typed_address(tab, url).await {
                    let linked = Box::pin(test_place(tab, &address, &place, number)).await;
                    if let Ok(Some(finding)) = linked {
                        return Ok(Some(finding));
                    }
                }
            }
            let (words, parameter) = place.describe();
            return Ok(Some(DomFinding {
                page: url.clone(),
                place: words,
                parameter,
                proof,
                needs_foothold: matches!(place, Place::Stored(..) | Place::Typed(..)),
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

    #[test]
    fn typed_text_is_found_in_the_address() {
        let page: url::Url = "http://t.test/".parse().unwrap();
        let find = |address: &str| address_with_text(&address.parse().unwrap(), &page);
        let (address, place) =
            find("http://t.test/#/find?q=%3Cimg%20vaneDomXss(7)%3E&p=1").unwrap();
        assert_eq!(address.as_str(), "http://t.test/#/find?q=vane&p=1");
        assert_eq!(place, Place::Route("q".into()));
        let (address, place) = find("http://t.test/s?a=1&b='-vaneDomXss(7)-'").unwrap();
        assert_eq!(address.as_str(), "http://t.test/s?a=1&b=vane");
        assert_eq!(place, Place::Query("b".into()));
        assert!(find("http://t.test/#/find?q=1").is_none());
        assert!(find("http://other.test/#/find?q=vaneDomXss(7)").is_none());
    }

    #[test]
    fn what_scripts_read_becomes_places_to_test() {
        let state = json!({
            "messages": ["e => { out.innerHTML = e.data }"],
            "stored": {"local:theme": "dark", "session:draft": null},
            "referrer": true, "name": false, "planted": {}
        });
        let places = other_places(&state);
        assert!(matches!(places[0], Place::Message(_)));
        assert_eq!(places[1], Place::Referrer);
        assert_eq!(
            places[2..],
            [
                Place::Stored("local:theme".into(), Some("dark".into())),
                Place::Stored("session:draft".into(), None)
            ]
        );
        assert!(other_places(&Value::Null).is_empty());
        assert_eq!(stored_value(Some("dark"), "P"), "P");
        assert_eq!(
            stored_value(Some(r#"{"a":"x","n":1,"l":["y"]}"#), "P"),
            r#"{"a":"P","l":["P"],"n":1}"#
        );
    }
}
