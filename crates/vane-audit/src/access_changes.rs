//! Can the second account change records of the first one?
//!
//! Finding a request that is answered with "200 OK" proves nothing, so the
//! test looks at the record itself: the first account writes a word, a page
//! only it is led to shows the word, the second account sends the same request
//! with another word, and that page now shows the second word in place of the
//! first. Afterwards the first account writes the original value back.

use std::collections::HashSet;

use futures::StreamExt;
use tokio_util::sync::CancellationToken;
use vane_checks::helpers::encode_splice;
use vane_core::active::AuditHttp;
use vane_core::config::InsertionPointConfig;
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::{InsertionKind, InsertionPoint};
use vane_crawl::{looks_destructive, looks_like_logout, request_key, CrawledPage};

const MAX_REQUESTS: usize = 40;
const FIELDS: usize = 3;
/// Pages looked at to find where a value is shown.
const PLACES: usize = 8;

/// One client per account; tokens in forms are kept current by them.
pub struct Accounts<'a> {
    pub first: &'a dyn AuditHttp,
    pub second: &'a dyn AuditHttp,
    pub nobody: &'a dyn AuditHttp,
}

pub struct Changed {
    pub request: Request,
    pub field: String,
    /// The page of the first account that shows the change.
    pub page: url::Url,
    /// The same change also works without a login.
    pub anybody: bool,
    pub restored: bool,
    pub evidence: Vec<HttpExchange>,
}

/// A word made of letters, different each time.
fn word(n: usize) -> String {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let mut rest = (seed ^ ((n as u64) << 50)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let letters: String = (0..9)
        .map(|_| {
            let c = b'a' + (rest % 26) as u8;
            rest /= 26;
            c as char
        })
        .collect();
    format!("vane{letters}")
}

/// Fields holding text of the record, not what identifies or protects it.
fn text_fields(request: &Request) -> Vec<InsertionPoint> {
    let kinds = ["param_body", "param_json", "param_multipart", "param_xml"];
    let cfg = InsertionPointConfig {
        kinds: kinds.map(String::from).to_vec(),
        ..Default::default()
    };
    let points = vane_core::derive_insertion_points(request, &cfg);
    let names: Vec<String> = points.iter().map(|p| p.name.to_ascii_lowercase()).collect();
    // Changing a password would lock the account out of the scan.
    if names
        .iter()
        .any(|n| n.contains("pass") || n.contains("pwd"))
    {
        return Vec::new();
    }
    points
        .into_iter()
        .zip(names)
        .filter(|(p, name)| {
            let skipped = [
                "token", "csrf", "xsrf", "nonce", "mail", "user", "login", "role", "filename",
                "submit", "action", "method", "date", "url",
            ];
            let is_id = name == "id" || name.ends_with("_id") || p.name.ends_with("Id");
            let text = p.original_text();
            let is_string = p.kind != InsertionKind::ParamJson || p.base_value.starts_with(b"\"");
            is_string
                && !is_id
                && !skipped.iter().any(|s| name.contains(s))
                && text.len() <= 200
                && text.chars().any(char::is_alphabetic)
        })
        .map(|(p, _)| p)
        .take(FIELDS)
        .collect()
}

fn worth_testing(request: &Request) -> bool {
    let path = request.url.path().to_ascii_lowercase();
    let method = request.parsed().method.to_ascii_uppercase();
    matches!(method.as_str(), "POST" | "PUT" | "PATCH")
        && !looks_like_logout(&path)
        && !looks_destructive(&path)
        && !["login", "signin", "register", "signup", "search"]
            .iter()
            .any(|w| path.contains(w))
}

/// Pages of the first account that may show what `request` writes.
fn places<'p>(
    request: &Request,
    pages: &'p [CrawledPage],
    linked: &HashSet<String>,
) -> Vec<&'p Request> {
    let path = request.url.path();
    let folder = path.rsplit_once('/').map_or("", |(f, _)| f);
    let mut found: Vec<(usize, &Request)> = pages
        .iter()
        .filter(|p| {
            let r = &p.exchange.request;
            r.parsed().method.eq_ignore_ascii_case("GET")
                && r.url.origin() == request.url.origin()
                && !linked.contains(&request_key(r))
        })
        .filter_map(|p| {
            let (r, response) = (&p.exchange.request, p.exchange.response.as_ref()?);
            let rank = match () {
                _ if r.url.path() == path => 0,
                // The page with the form, or one that refers to the record.
                _ if response.body_contains(path.as_bytes()) => 1,
                _ if folder.len() > 1 && r.url.path().starts_with(folder) => 2,
                _ => return None,
            };
            (response.status() == 200).then_some((rank, r))
        })
        .collect();
    found.sort_by_key(|(rank, _)| *rank);
    found.into_iter().map(|(_, r)| r).take(PLACES).collect()
}

fn shows(response: &Response, word: &str) -> bool {
    response.status() == 200 && response.body_contains(word.as_bytes())
}

/// Try the requests of `pages`; `linked` are the pages the second account is
/// led to by itself, and `for_others` takes the first account's credentials
/// out of a request.
pub async fn find(
    pages: &[CrawledPage],
    linked: &HashSet<String>,
    accounts: &Accounts<'_>,
    for_others: impl Fn(&Request) -> Request,
    cancel: &CancellationToken,
) -> (usize, Vec<Changed>) {
    let mut seen = HashSet::new();
    let candidates: Vec<&Request> = pages
        .iter()
        .filter(|p| {
            p.exchange
                .response
                .as_ref()
                .is_some_and(|r| r.status() < 400)
        })
        .map(|p| &p.exchange.request)
        .filter(|r| worth_testing(r) && seen.insert(request_key(r)))
        .take(MAX_REQUESTS)
        .collect();
    // One after another: two tests may write to the same record.
    let mut out = Vec::new();
    let mut tested = 0;
    let mut work = futures::stream::iter(candidates);
    while let Some(request) = work.next().await {
        if cancel.is_cancelled() {
            break;
        }
        let places = places(request, pages, linked);
        if places.is_empty() {
            continue;
        }
        tested += 1;
        for point in text_fields(request) {
            let changed = test(request, &point, &places, accounts, &for_others).await;
            // Also after a failed attempt, which may have changed something.
            let written = accounts.first.send(request.clone()).await;
            let Some(mut changed) = changed else { continue };
            changed.restored = written.is_ok_and(|r| r.status() < 400)
                && match accounts
                    .first
                    .send(Request::get(changed.page.clone()))
                    .await
                {
                    Ok(page) => !changed.words.iter().any(|w| shows(&page, w)),
                    Err(_) => false,
                };
            out.push(Changed {
                request: request.clone(),
                field: point.name.clone(),
                page: changed.page,
                anybody: changed.anybody,
                restored: changed.restored,
                evidence: changed.evidence,
            });
            break;
        }
    }
    (tested, out)
}

struct Attempt {
    page: url::Url,
    words: [String; 3],
    anybody: bool,
    restored: bool,
    evidence: Vec<HttpExchange>,
}

async fn test(
    request: &Request,
    point: &InsertionPoint,
    places: &[&Request],
    accounts: &Accounts<'_>,
    for_others: &impl Fn(&Request) -> Request,
) -> Option<Attempt> {
    let words = [word(1), word(2), word(3)];
    let with = |word: &str| point.build_request(request, &encode_splice(point, word));
    let sent = accounts.first.send(with(&words[0])).await.ok()?;
    if sent.status() >= 400 {
        return None;
    }
    let mut place = None;
    for candidate in places {
        let page = accounts.first.send((*candidate).clone()).await.ok()?;
        if shows(&page, &words[0]) {
            place = Some(*candidate);
            break;
        }
    }
    let place = place?;

    let attack = for_others(&with(&words[1]));
    let answer = accounts.second.send(attack.clone()).await.ok()?;
    let after = accounts.first.send(place.clone()).await.ok()?;
    // Replaced, not added next to it: anyone may be allowed to add.
    if !shows(&after, &words[1]) || shows(&after, &words[0]) {
        return None;
    }
    let open = for_others(&with(&words[2]));
    let anybody = match accounts.nobody.send(open).await {
        Ok(_) => {
            let page = accounts.first.send(place.clone()).await;
            page.is_ok_and(|p| shows(&p, &words[2]))
        }
        Err(_) => false,
    };
    Some(Attempt {
        page: place.url.clone(),
        words,
        anybody,
        restored: false,
        evidence: vec![
            HttpExchange::observed(attack, answer),
            HttpExchange::observed(place.clone(), after),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn post(path: &str, kind: &str, body: &str) -> Request {
        let url: url::Url = format!("http://t.test{path}").parse().unwrap();
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: t.test\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Request::from_raw(url, Bytes::from(raw))
    }

    #[test]
    fn only_text_of_a_record_is_changed() {
        let names =
            |r: &Request| -> Vec<String> { text_fields(r).into_iter().map(|p| p.name).collect() };
        let form = "application/x-www-form-urlencoded";
        let r = post(
            "/note/7",
            form,
            "id=7&title=abc&csrf_token=zzzz&n=12&body=hello",
        );
        assert_eq!(names(&r), ["title", "body"]);
        let r = post("/me", form, "bio=abc&password=x");
        assert!(names(&r).is_empty(), "never with a password");
        let r = post("/n", "application/json", r#"{"title":"abc","open":true}"#);
        assert_eq!(names(&r), ["title"]);
    }

    #[test]
    fn logins_searches_and_deletions_are_left_alone() {
        let form = "application/x-www-form-urlencoded";
        assert!(worth_testing(&post("/profile/edit", form, "a=b")));
        for path in ["/login", "/search", "/account/delete", "/logout"] {
            assert!(!worth_testing(&post(path, form, "a=b")), "{path}");
        }
        assert!(!worth_testing(&Request::get(
            "http://t.test/a".parse().unwrap()
        )));
        assert_ne!(word(1), word(2));
    }
}
