//! Parameters a page accepts but nothing on the site mentions.
//!
//! An endpoint fetched without parameters gives the checks nothing to test.
//! Common names are tried many at a time, each with its own marker value: a
//! marker that comes back names its parameter at once, and when a whole group
//! changes the page, halving the group finds the name responsible.

use crate::scheduler::is_static_asset;
use futures::StreamExt;
use std::collections::{HashMap, HashSet};
use vane_checks::diff::{payload_tokens, Baseline, Fingerprint};
use vane_core::active::AuditHttp;
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::InsertionKind;
use vane_crawl::CrawledPage;

/// Names sent in one request (about 2 KB of query string).
const GROUP: usize = 90;
/// Names of the site's own that are tried on top of the common ones.
const MAX_SITE_NAMES: usize = 150;
/// Used where a page shows whatever parameters it is given.
const ANY_NAME: &str = "q";
/// Parameters looked for per page.
const MAX_FOUND: usize = 5;

const COMMON: &[&str] = &[
    "id",
    "name",
    "user",
    "username",
    "email",
    "q",
    "query",
    "search",
    "s",
    "keyword",
    "url",
    "uri",
    "link",
    "href",
    "src",
    "file",
    "filename",
    "fileName",
    "path",
    "dir",
    "folder",
    "page",
    "p",
    "cmd",
    "command",
    "exec",
    "ip",
    "ipaddress",
    "ipAddress",
    "host",
    "hostname",
    "port",
    "domain",
    "address",
    "redirect",
    "redirect_uri",
    "redirectUrl",
    "return",
    "returnTo",
    "returnUrl",
    "return_url",
    "next",
    "continue",
    "goto",
    "target",
    "to",
    "dest",
    "destination",
    "callback",
    "jsonp",
    "data",
    "value",
    "input",
    "text",
    "msg",
    "message",
    "comment",
    "content",
    "body",
    "title",
    "subject",
    "description",
    "type",
    "category",
    "cat",
    "tag",
    "filter",
    "sort",
    "order",
    "orderBy",
    "limit",
    "offset",
    "count",
    "size",
    "start",
    "end",
    "from",
    "date",
    "year",
    "lang",
    "language",
    "locale",
    "country",
    "code",
    "key",
    "token",
    "password",
    "pass",
    "login",
    "uid",
    "userId",
    "user_id",
    "account",
    "item",
    "product",
    "productId",
    "pid",
    "doc",
    "document",
    "template",
    "view",
    "action",
    "module",
    "include",
    "load",
    "read",
    "image",
    "img",
    "imageUrl",
    "picture",
    "download",
    "format",
    "xml",
    "json",
    "expression",
    "expr",
    "eval",
    "ref",
    "source",
    "test",
    "debug",
    "admin",
    "mode",
    "status",
    "state",
    "error",
    "color",
    "theme",
    "style",
    "group",
    "role",
    "session",
    "number",
    "num",
    "amount",
    "price",
    "quantity",
    "version",
    "config",
    "option",
    "param",
    "args",
];

/// Pages worth asking: they answered, take part in the application, and show
/// no parameter of their own.
fn is_candidate(page: &CrawledPage) -> bool {
    let request = &page.exchange.request;
    let answered = page
        .exchange
        .response
        .as_ref()
        .is_some_and(|r| matches!(r.status(), 200 | 400 | 422 | 500));
    answered
        && request.parsed().method.eq_ignore_ascii_case("GET")
        && request.url.query().is_none()
        && !is_static_asset(page)
}

/// Names used elsewhere on the site.
fn site_names(pages: &[CrawledPage]) -> Vec<String> {
    let cfg = vane_core::InsertionPointConfig {
        kinds: ["param_url", "param_body", "param_json"]
            .map(String::from)
            .to_vec(),
        ..Default::default()
    };
    let mut seen: HashSet<String> = COMMON.iter().map(|n| n.to_string()).collect();
    let mut names = Vec::new();
    for page in pages {
        for ip in vane_core::derive_insertion_points(&page.exchange.request, &cfg) {
            let plain = !ip.name.is_empty()
                && ip.name.len() <= 30
                && ip
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
            if ip.kind != InsertionKind::EntireBody && plain && seen.insert(ip.name.clone()) {
                names.push(ip.name);
            }
            if names.len() == MAX_SITE_NAMES {
                return names;
            }
        }
    }
    names
}

/// Names the page itself asks for in an error message.
fn requested_names(response: &Response) -> Vec<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?ix) required\ (?:\w+\ )?parameter\ ['"`]([\w.-]{1,30})['"`]
              | missing\ (?:required\ )?(?:query\ |request\ |url\ )?param(?:eter)?:?\ ['"`]?([\w.-]{1,30})
              | undefined\ (?:index|array\ key):?\ ["']?([\w.-]{1,30})
              | "loc"\s*:\s*\[\s*"query"\s*,\s*"([\w.-]{1,30})""#,
        )
        .expect("static regex")
    });
    let text = String::from_utf8_lossy(response.body());
    re.captures_iter(&text)
        .filter_map(|c| c.iter().skip(1).flatten().next())
        .map(|m| m.as_str().to_string())
        .collect()
}

fn marker(index: usize) -> String {
    format!("vq{index}zx")
}

/// What the parameters are set to.
#[derive(Clone, Copy, PartialEq)]
enum Values {
    /// Each its own marker.
    Markers,
    /// All `1`: a record that exists, where a word is quietly not found.
    Ones,
}

/// `page` with each of `names` set.
fn probe(page: &url::Url, names: &[(usize, String)], values: Values) -> Request {
    let mut url = page.clone();
    url.query_pairs_mut()
        .extend_pairs(names.iter().map(|(i, n)| {
            let value = match values {
                Values::Markers => marker(*i),
                Values::Ones => "1".into(),
            };
            (n, value)
        }));
    Request::get(url)
}

/// Finds the parameters of one page.
struct Search<'a> {
    http: &'a dyn AuditHttp,
    url: &'a url::Url,
    baseline: Baseline,
    ignore: HashSet<String>,
}

impl Search<'_> {
    async fn fetch(&self, names: &[(usize, String)], values: Values) -> Option<Response> {
        self.http.send(probe(self.url, names, values)).await.ok()
    }

    fn same(&self, response: &Response) -> bool {
        self.baseline
            .equivalent(&Fingerprint::of(response), &self.ignore)
    }

    /// The one name in `group`, which changes the page as a whole, that does.
    async fn narrow(
        &self,
        mut group: Vec<(usize, String)>,
        values: Values,
    ) -> Option<(usize, String)> {
        while group.len() > 1 {
            let rest = group.split_off(group.len() / 2);
            // Whichever half still changes the page has it.
            if self.same(&self.fetch(&group, values).await?) {
                group = rest;
            }
        }
        // Twice each, in turn: a page that changes by itself is not a find.
        for _ in 0..2 {
            let plain = self.fetch(&[], values).await?;
            if self.same(&self.fetch(&group, values).await?) || !self.same(&plain) {
                return None;
            }
        }
        group.pop()
    }
}

/// The parameters `page` reacts to.
async fn parameters_of(
    page: &CrawledPage,
    names: &[String],
    http: &dyn AuditHttp,
) -> Option<Vec<String>> {
    let url = &page.exchange.request.url;
    let mut samples = Vec::new();
    let mut names: Vec<String> = names.to_vec();
    for _ in 0..2 {
        let response = http.send(Request::get(url.clone())).await.ok()?;
        for name in requested_names(&response) {
            if !names.contains(&name) {
                names.insert(0, name);
            }
        }
        samples.push(Fingerprint::of(&response));
    }
    let names: Vec<(usize, String)> = names.into_iter().enumerate().collect();
    let markers: Vec<String> = (0..names.len()).map(marker).collect();
    // Pages that show their own address contain every name and marker.
    let ignore = payload_tokens(
        names
            .iter()
            .map(|(_, n)| n.as_str())
            .chain(markers.iter().map(String::as_str))
            .chain(["1"]),
    );
    let baseline = Baseline::from_samples(&samples)?;
    let search = Search {
        ignore: baseline.ignore_with(&ignore),
        http,
        url,
        baseline,
    };

    // What the page does with parameters it cannot know.
    let unknown = [(0, "vanezz1".to_string()), (1, "vanezz2".to_string())];
    let control = search.fetch(&unknown, Values::Markers).await?;
    let echoes_address = control.body_contains(marker(0).as_bytes());
    let mut found = Vec::new();
    if echoes_address {
        // Any name does here, so one stands for all of them.
        found.push(ANY_NAME.to_string());
    }
    if !search.same(&control) {
        return Some(found);
    }
    for group in names.chunks(GROUP) {
        let mut group = group.to_vec();
        for values in [Values::Markers, Values::Ones] {
            while found.len() < MAX_FOUND && !group.is_empty() {
                let Some(response) = search.fetch(&group, values).await else {
                    break;
                };
                let shown: Vec<(usize, String)> = group
                    .iter()
                    .filter(|(i, _)| {
                        !echoes_address && response.body_contains(marker(*i).as_bytes())
                    })
                    .cloned()
                    .collect();
                let hits = if !shown.is_empty() {
                    shown
                } else if !search.same(&response) {
                    let hit = search.narrow(group.clone(), values).await;
                    hit.into_iter().collect()
                } else {
                    Vec::new()
                };
                if hits.is_empty() {
                    break;
                }
                // Once more without them: one can hide the effect of another.
                group.retain(|name| !hits.contains(name));
                found.extend(hits.into_iter().map(|(_, name)| name));
            }
        }
    }
    found.truncate(MAX_FOUND);
    Some(found)
}

/// Pages for the parameters found on `pages`, with sample values, ready to
/// be audited.
pub async fn discover(
    pages: &[CrawledPage],
    http: &dyn AuditHttp,
    concurrency: usize,
) -> Vec<CrawledPage> {
    let mut names: Vec<String> = COMMON.iter().map(|n| n.to_string()).collect();
    names.extend(site_names(pages));
    // Parameters already seen on a path are tested anyway. It may take others:
    // what a page's own script sends is not all its server reads.
    let mut known: HashMap<&str, HashSet<String>> = HashMap::new();
    for page in pages {
        let url = &page.exchange.request.url;
        let seen = url.query_pairs().map(|(name, _)| name.into_owned());
        known.entry(url.path()).or_default().extend(seen);
    }
    let (names, known) = (&names, &known);
    let mut asked = HashSet::new();
    let candidates: Vec<&CrawledPage> = pages
        .iter()
        .filter(|p| is_candidate(p) && asked.insert(p.exchange.request.url.path()))
        .collect();
    futures::stream::iter(candidates)
        .map(|page| async move {
            let mut found = parameters_of(page, names, http).await?;
            if let Some(seen) = known.get(page.exchange.request.url.path()) {
                // Any name does on such a page, so another adds nothing.
                found.retain(|n| !seen.contains(n) && (n != ANY_NAME || seen.is_empty()));
            }
            if found.is_empty() {
                return None;
            }
            let mut url = page.exchange.request.url.clone();
            url.query_pairs_mut().extend_pairs(
                found
                    .iter()
                    .map(|n| (n, vane_crawl::links::smart_value("text", n))),
            );
            let request = Request::get(url);
            let response = http.send(request.clone()).await.ok()?;
            Some(CrawledPage {
                exchange: HttpExchange::observed(request, response),
                depth: page.depth + 1,
            })
        })
        .buffered(concurrency)
        .filter_map(|page| async move { page })
        .collect()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vane_core::http::ResponseMeta;

    #[derive(Default)]
    struct App(AtomicUsize);

    impl AuditHttp for App {
        fn send<'b>(
            &'b self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
            let n = self.0.fetch_add(1, Ordering::Relaxed);
            let query: std::collections::HashMap<String, String> =
                request.url.query_pairs().into_owned().collect();
            let get = |name: &str| query.get(name).cloned();
            let (status, body) = match request.url.path() {
                "/greet" => (200, format!("hello {}", get("name").unwrap_or_default())),
                "/item" => match get("id").as_deref() {
                    None => (200, "choose an item".into()),
                    Some("1") => (200, "a chair".into()),
                    Some(_) => (500, "bad number".into()),
                },
                "/odd" => match get("zorkValue") {
                    None => (
                        400,
                        "Required request parameter 'zorkValue' is missing".into(),
                    ),
                    Some(_) => (200, "fine".into()),
                },
                "/stock" => match get("productId").as_deref() {
                    Some("1") => (200, "in stock".into()),
                    _ => (200, "unknown product".into()),
                },
                "/echo" => (200, format!("you asked for {}", request.url)),
                "/clock" => (200, format!("visitor {} word{n}", n)),
                _ => (200, "nothing to see here".into()),
            };
            Box::pin(async move {
                Ok(Response::from_raw(
                    Bytes::from(format!("HTTP/1.1 {status} X\r\n\r\n{body}")),
                    ResponseMeta::unmeasured(),
                ))
            })
        }
    }

    #[tokio::test]
    async fn finds_only_parameters_that_do_something() {
        let http = App::default();
        let mut pages = Vec::new();
        for path in [
            "/greet",
            "/item",
            "/odd",
            "/stock",
            "/echo",
            "/clock",
            "/plain",
            // Seen with a parameter: that one is known, others may exist.
            "/item?colour=red",
            "/greet?name=Jo",
        ] {
            let request = Request::get(format!("http://t.test{path}").parse().unwrap());
            let response = http.send(request.clone()).await.unwrap();
            pages.push(CrawledPage {
                exchange: HttpExchange::observed(request, response),
                depth: 0,
            });
        }
        let sent = http.0.load(Ordering::Relaxed);
        let found: Vec<String> = discover(&pages, &http, 4)
            .await
            .iter()
            .map(|p| p.exchange.request.url[url::Position::BeforePath..].to_string())
            .collect();
        assert_eq!(
            found,
            [
                "/item?id=1",
                "/odd?zorkValue=vane",
                "/stock?productId=1",
                "/echo?q=vane"
            ]
        );
        let sent = http.0.load(Ordering::Relaxed) - sent;
        assert!(sent < 150, "{sent} requests for 9 pages");
    }
}
