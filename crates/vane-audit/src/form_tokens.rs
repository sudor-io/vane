//! Current form tokens for every probe.
//!
//! Many forms carry a hidden token (against cross-site request forgery, or as
//! the state of a wizard) that is valid for one session or for a single
//! submission. A probe sent with the token seen during the crawl is rejected
//! before the application looks at the parameter under test, and the scan
//! finds nothing. Here the token is replaced by a current one, read from the
//! page the form is on.
//!
//! Only the exact value seen during the crawl is replaced, so a check that
//! removes or changes the token itself still does.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use regex::Regex;
use vane_core::active::{AuditHttp, H2Probe, H2ProbeOutcome, RawProbeOutcome};
use vane_core::http::{Request, Response};
use vane_crawl::CrawledPage;
use vane_http::{HttpStack, SendError, SendPolicy};

/// Shorter values could occur in a request by chance.
const MIN_TOKEN: usize = 8;

static TOKEN_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)csrf|xsrf|token|nonce|authenticity|verification|viewstate|eventvalidation|form_?key|sesskey")
        .expect("static pattern")
});

/// Headers scripts fill from a cookie, and that cookie.
const HEADER_COOKIES: &[(&str, &str)] =
    &[("X-XSRF-TOKEN", "XSRF-TOKEN"), ("X-CSRFToken", "csrftoken")];

/// How long a token is valid, learned at its first use.
const UNKNOWN: u8 = 0;
const SESSION: u8 = 1;
const ONE_REQUEST: u8 = 2;

/// Reads in a row that may fail before the crawled value is kept. Every probe
/// of the form waits for them. A page too slow to answer would hold up each
/// one, the more so as every timeout ends in a new login, after which the
/// token has to be read again.
const FAILED_READS: u8 = 3;

/// How long a token is trusted after a rejected probe and a look at the page
/// that showed no other. The probes that follow are rejected for themselves.
const CONFIRMED: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Token {
    /// Page with the form.
    page: url::Url,
    field: String,
    /// Value seen during the crawl.
    crawled: String,
    lifetime: Arc<AtomicU8>,
    failed: AtomicU8,
    /// The crawled value is sent as it is: every session gets the same, or
    /// the page can no longer be read.
    fixed: AtomicBool,
}

impl Token {
    fn is_fixed(&self) -> bool {
        self.fixed.load(Ordering::Relaxed)
    }

    /// Take note of what a read of the page gave for this token.
    fn observe(&self, read: &Read, other_session: bool) {
        match read {
            Read::Unreachable => {}
            Read::Values(values) if values.contains_key(&self.field) => {
                self.failed.store(0, Ordering::Relaxed);
                if other_session && values.get(&self.field) == Some(&self.crawled) {
                    self.fixed.store(true, Ordering::Relaxed);
                }
            }
            _ => {
                if self.failed.fetch_add(1, Ordering::Relaxed) + 1 >= FAILED_READS {
                    self.fixed.store(true, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Outcome of reading the page with the form.
enum Read {
    /// Fields of the form; none if it is not there.
    Values(HashMap<String, String>),
    /// No answer in time.
    TooSlow,
    /// The target is down at the moment, which says nothing about the page.
    Unreachable,
}

impl Read {
    fn values(self) -> HashMap<String, String> {
        match self {
            Read::Values(values) => values,
            _ => HashMap::new(),
        }
    }
}

/// The tokens last read from one page in one session.
#[derive(Default)]
struct Current {
    login: Option<u64>,
    values: HashMap<String, String>,
    /// When the page last showed the same tokens after a rejected probe.
    confirmed: Option<Instant>,
}

type Endpoint = (String, String);
/// By session and page.
type Pages = HashMap<(usize, url::Url), Arc<tokio::sync::Mutex<Current>>>;

pub struct FormTokens<'a> {
    inner: &'a dyn AuditHttp,
    stack: &'a HttpStack,
    /// For reading the pages with the forms.
    policy: SendPolicy,
    /// By method and path of the form's target.
    tokens: HashMap<Endpoint, Vec<Token>>,
    current: Mutex<Pages>,
}

fn endpoint(request: &Request) -> Endpoint {
    (
        request.parsed().method.to_ascii_uppercase(),
        request.url.path().to_string(),
    )
}

/// Random-looking: a token whatever its name.
fn looks_random(value: &str) -> bool {
    value.len() >= 20
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=-_.:|".contains(&b))
}

/// Fields of a form submission: query, urlencoded body, and multipart body.
fn fields(request: &Request) -> Vec<(String, String)> {
    static PART: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"name="([^"]+)"\r\n\r\n([^\r\n]*)\r\n"#).expect("static pattern")
    });
    let mut out = request.query_pairs();
    let kind = request
        .header("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if kind.contains("urlencoded") {
        out.extend(url::form_urlencoded::parse(request.body()).into_owned());
    } else if kind.contains("multipart") {
        let body = String::from_utf8_lossy(request.body());
        out.extend(
            PART.captures_iter(&body)
                .map(|c| (c[1].to_string(), c[2].to_string())),
        );
    }
    out
}

fn is_html(response: &Response) -> bool {
    response
        .header("content-type")
        .is_some_and(|c| c.to_ascii_lowercase().contains("html"))
}

impl<'a> FormTokens<'a> {
    /// Learn which forms of the crawled `pages` carry tokens.
    pub fn new(
        inner: &'a dyn AuditHttp,
        stack: &'a HttpStack,
        policy: SendPolicy,
        pages: &[CrawledPage],
    ) -> Self {
        let mut tokens: HashMap<Endpoint, Vec<Token>> = HashMap::new();
        for page in pages {
            let (request, Some(response)) = (&page.exchange.request, &page.exchange.response)
            else {
                continue;
            };
            let is_get = request.parsed().method.eq_ignore_ascii_case("GET");
            if !is_get || response.status() != 200 || !is_html(response) {
                continue;
            }
            for form in vane_crawl::links::forms(&request.url, response, false) {
                let known = tokens.entry(endpoint(&form)).or_default();
                for (field, value) in fields(&form) {
                    let is_token = value.len() >= MIN_TOKEN
                        && (TOKEN_NAME.is_match(&field) || looks_random(&value));
                    if !is_token || known.iter().any(|t| t.crawled == value) {
                        continue;
                    }
                    // What is learned about one form holds for its others.
                    let lifetime = known
                        .iter()
                        .find(|t| t.field == field)
                        .map(|t| t.lifetime.clone())
                        .unwrap_or_default();
                    known.push(Token {
                        page: request.url.clone(),
                        field,
                        crawled: value,
                        lifetime,
                        failed: AtomicU8::new(0),
                        fixed: AtomicBool::new(false),
                    });
                }
            }
        }
        tokens.retain(|_, t| !t.is_empty());
        Self {
            inner,
            stack,
            policy,
            tokens,
            current: Mutex::default(),
        }
    }

    /// Number of form targets that take a token.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Read the tokens `wanted` for `target` from the page they are on.
    async fn read(&self, page: &url::Url, target: &Endpoint) -> Read {
        let response = match self
            .stack
            .send(Request::get(page.clone()), &self.policy)
            .await
        {
            Ok(response) => response,
            Err(SendError::Timeout(_)) => return Read::TooSlow,
            Err(_) => return Read::Unreachable,
        };
        let forms = vane_crawl::links::forms(page, &response, false);
        let form = forms.iter().find(|f| endpoint(f) == *target);
        Read::Values(form.map_or_else(HashMap::new, |f| fields(f).into_iter().collect()))
    }

    async fn send_current(&self, request: Request) -> anyhow::Result<Response> {
        let request = self.with_cookie_headers(request);
        let target = endpoint(&request);
        let raw = request.raw().clone();
        let used: Vec<&Token> = self
            .tokens
            .get(&target)
            .into_iter()
            .flatten()
            .filter(|t| !t.is_fixed() && contains(&raw, &t.crawled))
            .collect();
        let Some(first) = used.first() else {
            return self.inner.send(request).await;
        };
        let (session, login) = self.stack.session_state();
        let cell = self
            .current
            .lock()
            .unwrap()
            .entry((session, first.page.clone()))
            .or_default()
            .clone();
        let mut current = cell.lock().await;

        // Others may have settled it while this one waited.
        if used.iter().all(|t| t.is_fixed()) {
            drop(current);
            return self.inner.send(request).await;
        }
        let learning = used
            .iter()
            .any(|t| t.lifetime.load(Ordering::Relaxed) == UNKNOWN);
        let new_login = current.login.is_some_and(|known| known != login);
        if learning || current.login != Some(login) || one_request(&used) {
            // The crawl was done in the first session.
            let other_session = session != 0 || new_login;
            let mut read = self.read(&first.page, &target).await;
            if let (true, Read::Values(before)) = (learning, &read) {
                let after = self.read(&first.page, &target).await;
                if let Read::Values(after) = &after {
                    for token in &used {
                        let pair = (before.get(&token.field), after.get(&token.field));
                        if let (Some(a), Some(b)) = pair {
                            let lifetime = if a == b { SESSION } else { ONE_REQUEST };
                            token.lifetime.store(lifetime, Ordering::Relaxed);
                        }
                    }
                }
                read = after;
            }
            for token in &used {
                token.observe(&read, other_session);
            }
            *current = Current {
                login: Some(login),
                values: read.values(),
                confirmed: None,
            };
        }

        let values = current.values.clone();
        let prepared = replace(&request, &used, &values);
        if one_request(&used) {
            // The page hands out one token at a time: nobody else may ask for
            // the next one before this is used.
            let response = self.inner.send(prepared).await;
            current.login = None;
            return response;
        }
        drop(current);
        let response = self.inner.send(prepared).await?;
        if !matches!(response.status(), 403 | 419) {
            return Ok(response);
        }
        // Rejected: perhaps because the token was used up or has expired.
        let mut current = cell.lock().await;
        let just_confirmed = current.confirmed.is_some_and(|t| t.elapsed() < CONFIRMED);
        if current.values == values && !just_confirmed {
            current.values = self.read(&first.page, &target).await.values();
            current.confirmed = (current.values == values).then(Instant::now);
        }
        let renewed = current.values.clone();
        drop(current);
        let changed = used.iter().any(|t| {
            renewed.contains_key(&t.field) && renewed.get(&t.field) != values.get(&t.field)
        });
        if !changed {
            return Ok(response);
        }
        let second = self.inner.send(replace(&request, &used, &renewed)).await?;
        if !matches!(second.status(), 403 | 419) {
            for token in &used {
                token.lifetime.store(ONE_REQUEST, Ordering::Relaxed);
            }
        }
        Ok(second)
    }

    /// Bring headers that repeat a cookie in line with the session's cookie.
    fn with_cookie_headers(&self, request: Request) -> Request {
        let mut request = request;
        for (header, cookie) in HEADER_COOKIES {
            let Some(old) = request.header(header).map(str::to_string) else {
                continue;
            };
            let cookies = self.stack.cookies_for(&request.url);
            let Some((_, new)) = cookies.iter().find(|(n, _)| n == cookie) else {
                continue;
            };
            // Scripts read the cookie decoded.
            let new: String =
                url::form_urlencoded::parse(format!("v={}", new.replace('+', "%2B")).as_bytes())
                    .map(|(_, v)| v.into_owned())
                    .collect();
            // A value of another length was changed by a check.
            if old.len() < MIN_TOKEN || old.len() != new.len() || old == new {
                continue;
            }
            let raw = swap(request.raw(), old.as_bytes(), new.as_bytes());
            request = request.with_raw(Bytes::from(raw));
        }
        request
    }
}

fn one_request(used: &[&Token]) -> bool {
    used.iter()
        .any(|t| t.lifetime.load(Ordering::Relaxed) == ONE_REQUEST)
}

fn encoded(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn contains(haystack: &[u8], value: &str) -> bool {
    let has = |v: &str| haystack.windows(v.len()).any(|w| w == v.as_bytes());
    has(value) || has(&encoded(value))
}

/// `raw` with every occurrence of `old` replaced.
fn swap(raw: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        if raw[at..].starts_with(old) {
            out.extend_from_slice(new);
            at += old.len();
        } else {
            out.push(raw[at]);
            at += 1;
        }
    }
    out
}

/// `request` with the crawled value of each token replaced by the current one.
fn replace(request: &Request, used: &[&Token], values: &HashMap<String, String>) -> Request {
    let mut raw = request.raw().to_vec();
    let mut address = request.url.to_string();
    for token in used {
        let Some(new) = values.get(&token.field).filter(|v| !v.is_empty()) else {
            continue;
        };
        let (old_encoded, new_encoded) = (encoded(&token.crawled), encoded(new));
        raw = swap(&raw, old_encoded.as_bytes(), new_encoded.as_bytes());
        // Multipart bodies carry the value as it is.
        if old_encoded != token.crawled {
            raw = swap(&raw, token.crawled.as_bytes(), new.as_bytes());
        }
        address = address.replace(&old_encoded, &new_encoded);
    }
    let mut request = request.with_raw(with_length(raw));
    if let Ok(url) = address.parse() {
        request.url = url;
    }
    request
}

/// Correct `Content-Length` after the body changed.
fn with_length(raw: Vec<u8>) -> Bytes {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return raw.into();
    };
    static LENGTH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(\r\ncontent-length:[ \t]*)\d+").expect("static pattern")
    });
    let head = String::from_utf8_lossy(&raw[..end]);
    let length = raw.len() - end - 4;
    let mut out = LENGTH
        .replace(&head, |c: &regex::Captures<'_>| {
            format!("{}{length}", &c[1])
        })
        .into_owned()
        .into_bytes();
    out.extend_from_slice(&raw[end..]);
    out.into()
}

impl AuditHttp for FormTokens<'_> {
    fn cookies_for(&self, url: &url::Url) -> Vec<(String, String)> {
        self.inner.cookies_for(url)
    }

    fn send<'b>(
        &'b self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
        Box::pin(self.send_current(request))
    }

    fn send_raw<'b>(
        &'b self,
        url: url::Url,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<RawProbeOutcome>> + Send + 'b>> {
        self.inner.send_raw(url, payload, timeout)
    }

    fn send_h2<'b>(
        &'b self,
        url: url::Url,
        probe: H2Probe,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<H2ProbeOutcome>> + Send + 'b>> {
        self.inner.send_h2(url, probe, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(crawled: &str) -> Token {
        Token {
            page: "http://t.test/form".parse().unwrap(),
            field: "csrf".into(),
            crawled: crawled.into(),
            lifetime: Arc::default(),
            failed: AtomicU8::new(0),
            fixed: AtomicBool::new(false),
        }
    }

    #[test]
    fn only_the_crawled_value_is_replaced() {
        let body = "a=1%27&csrf=abc%2Fdef%3D%3D";
        let raw = format!(
            "POST /save?csrf=abc%2Fdef%3D%3D HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let url = "http://t.test/save?csrf=abc%2Fdef%3D%3D".parse().unwrap();
        let request = Request::from_raw(url, raw.into());
        let known = token("abc/def==");
        let values = HashMap::from([("csrf".to_string(), "new+value123".to_string())]);
        let sent = replace(&request, &[&known], &values);
        assert_eq!(sent.body(), b"a=1%27&csrf=new%2Bvalue123");
        assert_eq!(sent.url.query(), Some("csrf=new%2Bvalue123"));
        assert_eq!(sent.header("content-length"), Some("26"));
        // Nothing current is known: sent as it was.
        assert_eq!(
            replace(&request, &[&known], &HashMap::new()).raw(),
            request.raw()
        );
        // A check that changed the token is left alone.
        assert!(!contains(b"a=1&csrf=other", "abc/def=="));
    }

    #[test]
    fn multipart_fields_are_found_and_replaced() {
        let raw = "POST /up HTTP/1.1\r\nHost: t.test\r\nContent-Type: multipart/form-data; boundary=x\r\n\r\n--x\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nabc/def==\r\n--x--\r\n";
        let request = Request::from_raw("http://t.test/up".parse().unwrap(), raw.into());
        assert_eq!(fields(&request), [("csrf".into(), "abc/def==".into())]);
        let values = HashMap::from([("csrf".to_string(), "n/w".to_string())]);
        let sent = replace(&request, &[&token("abc/def==")], &values);
        assert_eq!(fields(&sent), [("csrf".into(), "n/w".into())]);
    }

    #[test]
    fn random_values() {
        assert!(looks_random("9f86d081884c7d659a2feaa0c55ad015"));
        assert!(!looks_random("a normal sentence with 1 digit"));
        assert!(!looks_random("short1"));
    }
}
