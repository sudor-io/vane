//! HTTP message model: immutable, bytes-backed, with lazily parsed views.
//!
//! Requests are stored as raw bytes; the parsed view (method, path, headers,
//! body range) is derived on demand. This is what makes insertion points a
//! byte-range algebra: a splice is `bytes[..start] + payload + bytes[end..]`.

use bytes::Bytes;
use std::ops::Range;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

impl HttpHeader {
    pub fn parse(line: &str) -> Option<Self> {
        let (name, value) = line.split_once(':')?;
        Some(HttpHeader {
            name: name.trim().to_ascii_lowercase(),
            value: value.trim().to_string(),
        })
    }
}

/// Parsed view over a raw request. Offsets are into the raw bytes so that
/// insertion points can be expressed as stable ranges.
#[derive(Debug, Clone)]
pub struct ParsedRequest {
    pub method: String,
    /// Request target as sent (path + query), e.g. `/a/b?x=1`.
    pub target: String,
    pub headers: Vec<HttpHeader>,
    /// Byte range of the body within the raw request.
    pub body: Range<usize>,
    /// Header section range (everything before the blank line).
    pub head: Range<usize>,
}

#[derive(Debug, Clone)]
pub struct ResponseMeta {
    /// Total time from send to last byte, if measured.
    pub elapsed: Option<std::time::Duration>,
    pub remote_addr: Option<std::net::SocketAddr>,
}

impl ResponseMeta {
    pub fn unmeasured() -> Self {
        Self {
            elapsed: None,
            remote_addr: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<HttpHeader>,
    pub body: Range<usize>,
}

/// An outbound request: raw bytes plus the absolute URL it targets.
/// The URL travels separately because the request line may be origin-form.
#[derive(Debug, Clone)]
pub struct Request {
    pub url: Url,
    raw: Bytes,
    parsed: std::sync::OnceLock<ParsedRequest>,
    /// Cookies whose value here is a test payload. The session's own value
    /// must not replace them, and what the server sets for them in return is
    /// not kept.
    tampered_cookies: Vec<String>,
}

impl PartialEq for Request {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url && self.raw == other.raw
    }
}

/// `Accept` of a browser opening an address.
const NAVIGATION_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

impl Request {
    /// Build a GET request for `url` with no extra headers.
    /// Asks for what a browser opening `url` asks for: many frameworks choose
    /// the content type from it, and only an HTML answer runs a script.
    pub fn get(url: Url) -> Request {
        let host = host_header(&url);
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: {NAVIGATION_ACCEPT}\r\nConnection: close\r\n",
            origin_form(&url),
            host
        );
        Self::from_raw(url, Bytes::from(format!("{}\r\n", head)))
    }

    /// Build a request from already-serialized raw bytes destined for `url`.
    pub fn from_raw(url: Url, raw: Bytes) -> Request {
        Self {
            url,
            raw,
            parsed: std::sync::OnceLock::new(),
            tampered_cookies: Vec::new(),
        }
    }

    /// This request with other bytes: a rewritten or refreshed version of it.
    pub fn with_raw(&self, raw: Bytes) -> Request {
        let mut request = Self::from_raw(self.url.clone(), raw);
        request.tampered_cookies = self.tampered_cookies.clone();
        request
    }

    /// This request as a link or a form on another page would send it, if one
    /// can: a script asks for data where a visitor's browser asks for a page.
    pub fn as_navigation(&self) -> Option<Request> {
        let asks_for_a_page = self
            .header("accept")
            .is_some_and(|a| a.to_ascii_lowercase().contains("text/html"));
        let by_a_form = self.header("content-type").is_some_and(|c| {
            let c = c.to_ascii_lowercase();
            c.contains("x-www-form-urlencoded") || c.contains("multipart/form-data")
        });
        let possible = match self.parsed().method.to_ascii_uppercase().as_str() {
            "GET" => self.body().is_empty(),
            "POST" => by_a_form,
            _ => false,
        };
        if asks_for_a_page || !possible {
            return None;
        }
        let body = self.parsed().body.start.min(self.raw.len());
        let mut raw = Vec::with_capacity(self.raw.len() + NAVIGATION_ACCEPT.len());
        for (i, line) in self.raw[..body]
            .split_inclusive(|b| *b == b'\n')
            .enumerate()
        {
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            let dropped = name.eq_ignore_ascii_case(b"accept")
                || name.eq_ignore_ascii_case(b"x-requested-with")
                || (!by_a_form && name.eq_ignore_ascii_case(b"content-type"));
            if i == 0 || !dropped {
                raw.extend_from_slice(line);
            }
            if i == 0 {
                raw.extend_from_slice(format!("Accept: {NAVIGATION_ACCEPT}\r\n").as_bytes());
            }
        }
        raw.extend_from_slice(&self.raw[body..]);
        Some(self.with_raw(Bytes::from(raw)))
    }

    /// Names of the cookies that carry a test payload.
    pub fn tampered_cookies(&self) -> &[String] {
        &self.tampered_cookies
    }

    /// Mark every cookie whose value differs from the one in `base`.
    pub(crate) fn mark_tampered_cookies(&mut self, base: &Request) {
        let before = base.cookies();
        let changed = self.cookies().into_iter().filter(|c| !before.contains(c));
        let names: Vec<String> = changed.map(|(name, _)| name.to_string()).collect();
        for name in names {
            if !self.tampered_cookies.contains(&name) {
                self.tampered_cookies.push(name);
            }
        }
    }

    /// Cookies in the request itself: name and value.
    pub fn cookies(&self) -> Vec<(&str, &str)> {
        self.header("cookie")
            .unwrap_or("")
            .split(';')
            .filter_map(|c| c.split_once('='))
            .map(|(name, value)| (name.trim(), value.trim()))
            .collect()
    }

    pub fn raw(&self) -> &Bytes {
        &self.raw
    }

    pub fn parsed(&self) -> &ParsedRequest {
        self.parsed.get_or_init(|| parse_request_head(&self.raw))
    }

    /// Decoded query parameters of the request URL.
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        self.url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let lname = name.to_ascii_lowercase();
        self.parsed()
            .headers
            .iter()
            .find(|h| h.name == lname)
            .map(|h| h.value.as_str())
    }

    pub fn body(&self) -> &[u8] {
        let r = &self.parsed().body;
        &self.raw[r.start..r.end.min(self.raw.len())]
    }

    /// Byte-level splice: replace `range` (offsets into raw) with `payload`.
    /// This is the primitive every insertion point reduces to.
    pub fn splice(&self, range: Range<usize>, payload: &[u8]) -> Request {
        let end = range.end.min(self.raw.len());
        let mut out = Vec::with_capacity(self.raw.len() + payload.len());
        out.extend_from_slice(&self.raw[..range.start.min(self.raw.len())]);
        out.extend_from_slice(payload);
        out.extend_from_slice(&self.raw[end..]);
        // Content-Length, if present and body-unchanged-length assumptions hold,
        // is the caller's responsibility (audit requests usually go out with
        // fresh framing via the HTTP stack).
        self.with_raw(Bytes::from(out))
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    raw: Bytes,
    parsed: std::sync::OnceLock<ParsedResponse>,
    pub meta: ResponseMeta,
}

impl PartialEq for Response {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Response {
    pub fn from_raw(raw: Bytes, meta: ResponseMeta) -> Response {
        Self {
            raw,
            parsed: std::sync::OnceLock::new(),
            meta,
        }
    }

    pub fn raw(&self) -> &Bytes {
        &self.raw
    }

    pub fn parsed(&self) -> &ParsedResponse {
        self.parsed.get_or_init(|| parse_response_head(&self.raw))
    }

    pub fn status(&self) -> u16 {
        self.parsed().status
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let lname = name.to_ascii_lowercase();
        self.parsed()
            .headers
            .iter()
            .find(|h| h.name == lname)
            .map(|h| h.value.as_str())
    }

    /// All values for a (possibly repeated) header, in order — Set-Cookie etc.
    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        let lname = name.to_ascii_lowercase();
        self.parsed()
            .headers
            .iter()
            .filter(|h| h.name == lname)
            .map(|h| h.value.as_str())
            .collect()
    }

    pub fn body(&self) -> &[u8] {
        let r = &self.parsed().body;
        &self.raw[r.start..r.end.min(self.raw.len())]
    }

    /// Case-insensitive substring search over the body, ASCII-fast.
    pub fn body_contains(&self, needle: &[u8]) -> bool {
        let body = self.body();
        needle.is_empty()
            || body
                .windows(needle.len().max(1))
                .any(|w| w.eq_ignore_ascii_case(needle))
    }
}

/// One request/response round trip with annotations (scanner evidence unit).
#[derive(Debug, Clone)]
pub struct HttpExchange {
    pub request: Request,
    pub response: Option<Response>,
}

impl HttpExchange {
    pub fn observed(request: Request, response: Response) -> Self {
        Self {
            request,
            response: Some(response),
        }
    }
    pub fn unsent(request: Request) -> Self {
        Self {
            request,
            response: None,
        }
    }
}

fn origin_form(url: &Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(q) => format!("{}?{}", path, q),
        None => path.to_string(),
    }
}

fn host_header(url: &Url) -> String {
    match url.port() {
        Some(p) if !is_default_port(url.scheme(), p) => {
            format!("{}:{}", url.host_str().unwrap_or(""), p)
        }
        _ => url.host_str().unwrap_or("").to_string(),
    }
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    matches!((scheme, port), ("http", 80) | ("https", 443))
}

fn parse_request_head(raw: &[u8]) -> ParsedRequest {
    let text = String::from_utf8_lossy(raw);
    let head_end = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
    let head = &text[..head_end];
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    // Request line is `METHOD SP request-target SP HTTP-version`. Split at the
    // first and *last* space: a spliced payload may itself contain spaces, and
    // the routing layer is responsible for percent-encoding them later. Using
    // `split(' ')` here would silently truncate the target for such probes.
    let (method, rest) = match request_line.split_once(' ') {
        Some((m, r)) => (m, r),
        None => (request_line, ""),
    };
    let target = match rest.rsplit_once(' ') {
        Some((t, _version)) => t,
        None => rest,
    }
    .to_string();
    let headers = lines.filter_map(HttpHeader::parse).collect();
    ParsedRequest {
        method: method.to_string(),
        target,
        headers,
        head: 0..head_end,
        body: head_end..raw.len(),
    }
}

fn parse_response_head(raw: &[u8]) -> ParsedResponse {
    let text = String::from_utf8_lossy(raw);
    let head_end = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
    let head = &text[..head_end];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next().unwrap_or("");
    let status = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let reason = parts.next().unwrap_or("").to_string();
    let headers = lines.filter_map(HttpHeader::parse).collect();
    ParsedResponse {
        status,
        reason,
        headers,
        body: head_end..raw.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> Request {
        let url = Url::parse("http://example.com/a?x=1").unwrap();
        Request::from_raw(
            url,
            Bytes::from_static(
                b"POST /a?x=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
            ),
        )
    }

    #[test]
    fn parses_request_view() {
        let r = req();
        assert_eq!(r.parsed().method, "POST");
        assert_eq!(r.parsed().target, "/a?x=1");
        assert_eq!(r.header("HOST"), Some("example.com"));
        assert_eq!(r.body(), b"hello");
    }

    #[test]
    fn a_link_asks_for_a_page() {
        let sent = |head: &str, body: &str| {
            let raw = format!("{head}\r\nHost: t.test\r\nAccept: */*\r\nX-Requested-With: XMLHttpRequest\r\n\r\n{body}");
            Request::from_raw("http://t.test/a?x=1".parse().unwrap(), Bytes::from(raw))
        };
        let get = "GET /a?x=<b> HTTP/1.1\r\nContent-Type: application/json";
        let link = sent(get, "").as_navigation().unwrap();
        assert_eq!(link.parsed().target, "/a?x=<b>");
        assert_eq!(link.header("accept"), Some(NAVIGATION_ACCEPT));
        assert_eq!(link.header("host"), Some("t.test"));
        assert_eq!(link.header("content-type"), None);
        assert_eq!(link.header("x-requested-with"), None);
        assert!(link.as_navigation().is_none(), "it already is one");

        let form = "POST /a HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded";
        let form = sent(form, "x=1").as_navigation().unwrap();
        assert_eq!(form.body(), b"x=1");
        assert!(form.header("content-type").is_some());
        let json = "POST /a HTTP/1.1\r\nContent-Type: application/json";
        assert!(sent(json, "{}").as_navigation().is_none());
    }

    #[test]
    fn splice_replaces_exact_range() {
        let r = req();
        let body_start = r.parsed().body.start;
        let spliced = r.splice(body_start..body_start + 5, b"WORLD");
        assert_eq!(spliced.body(), b"WORLD");
        // and the identity property: splicing the original bytes back
        let back = spliced.splice(body_start..body_start + 5, b"hello");
        assert_eq!(back.raw(), r.raw());
    }

    #[test]
    fn keeps_spaces_inside_the_request_target() {
        // Spliced payloads can contain spaces; only the first and last spaces
        // delimit method and version.
        let raw = "GET /x?q=<script> alert(1) </script> HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let r = Request::from_raw(
            "http://t.test/x?q=1".parse().unwrap(),
            Bytes::from(raw.to_string()),
        );
        assert_eq!(r.parsed().method, "GET");
        assert_eq!(r.parsed().target, "/x?q=<script> alert(1) </script>");
    }

    #[test]
    fn parses_response_view() {
        let resp = Response::from_raw(
            Bytes::from_static(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\nnope"),
            ResponseMeta::unmeasured(),
        );
        assert_eq!(resp.status(), 404);
        assert_eq!(resp.header("content-TYPE"), Some("text/html"));
        assert_eq!(resp.body(), b"nope");
        assert!(resp.body_contains(b"NOPE"));
    }
}
