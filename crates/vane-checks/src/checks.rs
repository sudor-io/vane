//! Passive check corpus.
//!
//! Every check is a pure observer over the exchange; findings carry the
//! exchange as evidence. Ids are stable (`headers.csp.missing` style).

use crate::helpers::*;
use vane_core::check::{Check, CheckContext};
use vane_core::issue::Confidence;
use vane_core::task::CheckScope;
use vane_core::{Finding, Phase};

pub fn all_checks() -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(CspNotEnforced),
        Box::new(CspUntrustedScript),
        Box::new(CspUntrustedStyle),
        Box::new(CspAllowlistedScripts),
        Box::new(XssFilterDisabled),
        Box::new(HstsNotEnforced),
        Box::new(ContentTypeMissing),
        Box::new(CacheableResponse),
        Box::new(CookieNoHttpOnly),
        Box::new(CookieNoSecure),
        Box::new(CookieParentDomain),
        Box::new(SessionTokenInUrl),
        Box::new(PasswordInUrl),
        Box::new(B64Param),
        Box::new(PasswordAutocomplete),
        Box::new(CsrfMissingToken),
        Box::new(CorsArbitraryOrigin),
        Box::new(UnencryptedCommunications),
    ];
    checks.extend(crate::passive_extra::extra_passive_checks());
    checks.extend(crate::passive_more::more_passive_checks());
    checks
}

// ---------------------------------------------------------------- headers

struct CspNotEnforced;
impl Check for CspNotEnforced {
    fn id(&self) -> &'static str {
        "headers.csp.missing"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098441
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        if resp.header("content-security-policy").is_none()
            && resp.header("content-security-policy-report-only").is_none()
            && is_html(resp)
        {
            vec![ctx.finding(
                self.issue_def_id(),
                "No Content-Security-Policy header on an HTML response.".into(),
                Confidence::Certain,
            )]
        } else {
            vec![]
        }
    }
}

/// Parse a CSP header into (directive, [sources]) pairs; None when malformed.
fn parse_csp(value: &str) -> Option<Vec<(String, Vec<String>)>> {
    let mut out = Vec::new();
    for directive in value.split(';') {
        let mut parts = directive.split_whitespace();
        let name = parts.next()?.to_ascii_lowercase();
        if name.is_empty() {
            return None;
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
        out.push((name, parts.map(str::to_ascii_lowercase).collect()));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Sources for `directive`, falling back to default-src.
fn csp_sources<'a>(csp: &'a [(String, Vec<String>)], directive: &str) -> Option<&'a [String]> {
    if let Some((_, srcs)) = csp.iter().find(|(n, _)| n == directive) {
        return Some(srcs);
    }
    csp.iter()
        .find(|(n, _)| n == "default-src")
        .map(|(_, s)| s.as_slice())
}

struct CspUntrustedScript;
impl Check for CspUntrustedScript {
    fn id(&self) -> &'static str {
        "headers.csp.unsafe_script"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098436
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(value) = resp.header("content-security-policy") else {
            return vec![];
        };
        let Some(csp) = parse_csp(value) else {
            return vec![];
        };
        let Some(srcs) = csp_sources(&csp, "script-src") else {
            return vec![];
        };
        let weak: Vec<&str> = srcs
            .iter()
            .map(|s| s.trim_matches('\''))
            .filter(|s| {
                matches!(
                    *s,
                    "unsafe-inline" | "unsafe-eval" | "*" | "http:" | "data:"
                )
            })
            .collect();
        if weak.is_empty() {
            vec![]
        } else {
            vec![ctx.finding(
                self.issue_def_id(),
                format!("script-src sources weaken the policy: {}.", weak.join(", ")),
                Confidence::Certain,
            )]
        }
    }
}

struct CspUntrustedStyle;
impl Check for CspUntrustedStyle {
    fn id(&self) -> &'static str {
        "headers.csp.unsafe_style"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098437
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(value) = resp.header("content-security-policy") else {
            return vec![];
        };
        let Some(csp) = parse_csp(value) else {
            return vec![];
        };
        let Some(srcs) = csp_sources(&csp, "style-src") else {
            return vec![];
        };
        let weak: Vec<&str> = srcs
            .iter()
            .map(|s| s.trim_matches('\''))
            .filter(|s| matches!(*s, "unsafe-inline" | "*" | "http:"))
            .collect();
        if weak.is_empty() {
            vec![]
        } else {
            vec![ctx.finding(
                self.issue_def_id(),
                format!("style-src sources weaken the policy: {}.", weak.join(", ")),
                Confidence::Certain,
            )]
        }
    }
}

struct CspAllowlistedScripts;
impl Check for CspAllowlistedScripts {
    fn id(&self) -> &'static str {
        "headers.csp.allowlisted_scripts"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098435
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(value) = resp.header("content-security-policy") else {
            return vec![];
        };
        let Some(csp) = parse_csp(value) else {
            return vec![];
        };
        let Some(srcs) = csp_sources(&csp, "script-src") else {
            return vec![];
        };
        // Broad scheme-relative or wildcard-prefixed hosts (e.g. *.cdn.com)
        let broad: Vec<&str> = srcs
            .iter()
            .map(String::as_str)
            .filter(|s| s.starts_with("*.") || s.starts_with("https://*."))
            .collect();
        if broad.is_empty() {
            vec![]
        } else {
            vec![ctx.finding(
                self.issue_def_id(),
                format!("script-src allowlists broad origins: {}.", broad.join(", ")),
                Confidence::Tentative,
            )]
        }
    }
}

struct XssFilterDisabled;
impl Check for XssFilterDisabled {
    fn id(&self) -> &'static str {
        "headers.xss_filter_disabled"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        5245360
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        match resp.header("x-xss-protection").map(|v| v.trim()) {
            Some(v) if v.starts_with('0') => vec![ctx.finding(
                self.issue_def_id(),
                "X-XSS-Protection is explicitly disabled (0).".into(),
                Confidence::Certain,
            )],
            _ => vec![],
        }
    }
}

struct HstsNotEnforced;
impl Check for HstsNotEnforced {
    fn id(&self) -> &'static str {
        "headers.hsts_missing"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        16777984
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        if ctx.exchange.request.url.scheme() == "https"
            && resp.header("strict-transport-security").is_none()
        {
            vec![ctx.finding(
                self.issue_def_id(),
                "HTTPS response without Strict-Transport-Security.".into(),
                Confidence::Certain,
            )]
        } else {
            vec![]
        }
    }
}

struct ContentTypeMissing;
impl Check for ContentTypeMissing {
    fn id(&self) -> &'static str {
        "headers.content_type_missing"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        8389888
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        if resp.header("content-type").is_none() {
            vec![ctx.finding(
                self.issue_def_id(),
                "Response has no Content-Type header.".into(),
                Confidence::Certain,
            )]
        } else {
            vec![]
        }
    }
}

struct CacheableResponse;
impl Check for CacheableResponse {
    fn id(&self) -> &'static str {
        "headers.cacheable"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        7340288
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        if ctx.exchange.request.url.scheme() != "https" || !is_html(resp) {
            return vec![];
        }
        let cache_control = resp.header("cache-control").map(str::to_ascii_lowercase);
        let prevents = cache_control
            .map(|c| c.contains("no-store") || c.contains("no-cache"))
            .unwrap_or(false);
        let pragma = resp
            .header("pragma")
            .map(|p| p.eq_ignore_ascii_case("no-cache"));
        if !prevents && !pragma.unwrap_or(false) {
            vec![ctx.finding(
                self.issue_def_id(),
                "HTTPS HTML response without Cache-Control: no-store.".into(),
                Confidence::Tentative,
            )]
        } else {
            vec![]
        }
    }
}

// ---------------------------------------------------------------- cookies

/// One parsed Set-Cookie header value.
pub(crate) struct CookieAttr<'a> {
    pub(crate) name: &'a str,
    pub(crate) httponly: bool,
    pub(crate) secure: bool,
    pub(crate) domain: Option<&'a str>,
    pub(crate) path: Option<&'a str>,
    pub(crate) samesite: Option<&'a str>,
}

pub(crate) fn parse_cookie(value: &str) -> CookieAttr<'_> {
    let mut parts = value.split(';');
    let first = parts.next().unwrap_or("");
    let name = first.split('=').next().unwrap_or("").trim();
    let mut httponly = false;
    let mut secure = false;
    let mut domain = None;
    let mut path = None;
    let mut samesite = None;
    for attr in parts {
        let attr = attr.trim();
        let lower = attr.to_ascii_lowercase();
        if lower == "httponly" {
            httponly = true;
        }
        if lower == "secure" {
            secure = true;
        }
        if lower.starts_with("domain=") {
            domain = attr.split_once('=').map(|(_, v)| v.trim());
        }
        if lower.starts_with("path=") {
            path = attr.split_once('=').map(|(_, v)| v.trim());
        }
        if lower.starts_with("samesite=") {
            samesite = attr.split_once('=').map(|(_, v)| v.trim());
        }
    }
    CookieAttr {
        name,
        httponly,
        secure,
        domain,
        path,
        samesite,
    }
}

struct CookieNoHttpOnly;
impl Check for CookieNoHttpOnly {
    fn id(&self) -> &'static str {
        "cookies.httponly"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        5244416
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        resp.headers_all("set-cookie")
            .iter()
            .filter_map(|v| {
                let c = parse_cookie(v);
                (!c.httponly && looks_session_like(c.name)).then(|| {
                    ctx.finding(
                        self.issue_def_id(),
                        format!("Cookie '{}' set without HttpOnly.", c.name),
                        Confidence::Certain,
                    )
                })
            })
            .collect()
    }
}

struct CookieNoSecure;
impl Check for CookieNoSecure {
    fn id(&self) -> &'static str {
        "cookies.secure"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        5243392
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        resp.headers_all("set-cookie")
            .iter()
            .filter_map(|v| {
                let c = parse_cookie(v);
                (!c.secure && looks_session_like(c.name)).then(|| {
                    ctx.finding(
                        self.issue_def_id(),
                        format!("Cookie '{}' set without Secure.", c.name),
                        Confidence::Certain,
                    )
                })
            })
            .collect()
    }
}

struct CookieParentDomain;
impl Check for CookieParentDomain {
    fn id(&self) -> &'static str {
        "cookies.parent_domain"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        5243648
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let host = ctx
            .exchange
            .request
            .url
            .host_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        resp.headers_all("set-cookie")
            .iter()
            .filter_map(|v| {
                let c = parse_cookie(v);
                let d = c.domain?.trim_start_matches('.').to_ascii_lowercase();
                let widens = !d.is_empty() && d != host && host.ends_with(&format!(".{d}"));
                widens.then(|| {
                    ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "Cookie '{}' scoped to Domain={d}, wider than {host}.",
                            c.name
                        ),
                        Confidence::Certain,
                    )
                })
            })
            .collect()
    }
}

// ------------------------------------------------------- creds & sessions

const SESSION_PARAM_HINTS: &[&str] = &[
    "sessionid",
    "session_id",
    "sessid",
    "sid",
    "jsessionid",
    "phpsessid",
    "asp.net_sessionid",
    "aspsessionid",
    "cfid",
    "cftoken",
    "token",
    "authtoken",
    "auth",
];

pub(crate) fn looks_session_like(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SESSION_PARAM_HINTS
        .iter()
        .any(|h| n == *h || n.contains(h) && n.len() <= h.len() + 4)
}

struct SessionTokenInUrl;
impl Check for SessionTokenInUrl {
    fn id(&self) -> &'static str {
        "session.token_in_url"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        5244672
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let mut out = vec![];
        for (k, v) in ctx.exchange.request.query_pairs() {
            if looks_session_like(&k) && v.len() >= 8 {
                out.push(ctx.finding(
                    self.issue_def_id(),
                    format!("Query parameter '{k}' appears to carry a session token."),
                    Confidence::Tentative,
                ));
            }
        }
        out
    }
}

struct PasswordInUrl;
impl Check for PasswordInUrl {
    fn id(&self) -> &'static str {
        "creds.password_in_url"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        4195328
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let mut out = vec![];
        for (k, _) in ctx.exchange.request.query_pairs() {
            if matches!(
                k.to_ascii_lowercase().as_str(),
                "password" | "passwd" | "pwd" | "pass"
            ) {
                out.push(ctx.finding(
                    self.issue_def_id(),
                    format!("Query parameter '{k}' suggests a password in the URL."),
                    Confidence::Firm,
                ));
            }
        }
        out
    }
}

fn looks_base64(s: &str) -> bool {
    s.len() >= 12
        && s.len().is_multiple_of(4)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        && s.chars().filter(|c| c.is_ascii_uppercase()).count() >= 2
}

struct B64Param;
impl Check for B64Param {
    fn id(&self) -> &'static str {
        "info.b64_param"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        7340544
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        ctx.exchange
            .request
            .query_pairs()
            .iter()
            .filter(|&(_k, v)| looks_base64(v))
            .map(|(k, v)| {
                ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{k}' carries base64-looking data ({} chars).",
                        v.len()
                    ),
                    Confidence::Tentative,
                )
            })
            .collect()
    }
}

// ------------------------------------------------------------ HTML checks

struct PasswordAutocomplete;
impl Check for PasswordAutocomplete {
    fn id(&self) -> &'static str {
        "creds.password_autocomplete"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        5244928
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(doc) = html_document(resp) else {
            return vec![];
        };
        for input in doc.select(&scraper_input()) {
            let attrs: Vec<(String, Option<String>)> = input
                .value()
                .attrs()
                .map(|(k, v)| (k.to_ascii_lowercase(), Some(v.to_string())))
                .collect();
            let get = |name: &str| {
                attrs
                    .iter()
                    .find(|(k, _)| k == name)
                    .and_then(|(_, v)| v.clone())
            };
            if get("type").as_deref() == Some("password")
                && get("autocomplete")
                    .map(|a| a.eq_ignore_ascii_case("on"))
                    .unwrap_or(false)
            {
                return vec![ctx.finding(
                    self.issue_def_id(),
                    "Password input explicitly enables autocomplete.".into(),
                    Confidence::Certain,
                )];
            }
        }
        vec![]
    }
}

struct CsrfMissingToken;
impl Check for CsrfMissingToken {
    fn id(&self) -> &'static str {
        "csrf.missing_token"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098944
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(doc) = html_document(resp) else {
            return vec![];
        };
        let mut out = vec![];
        for form in doc.select(&scraper_form()) {
            let method = form
                .value()
                .attr("method")
                .unwrap_or("get")
                .to_ascii_lowercase();
            if method != "post" {
                continue;
            }
            let has_password = form.select(&scraper_input()).any(|i| {
                i.value()
                    .attr("type")
                    .unwrap_or("")
                    .eq_ignore_ascii_case("password")
            });
            if !has_password {
                continue;
            }
            let has_token = form.select(&scraper_input()).any(|i| {
                let n = i.value().attr("name").unwrap_or("").to_ascii_lowercase();
                n.contains("csrf")
                    || n.contains("token")
                    || n.contains("anticsrf")
                    || n.contains("xsrf")
            });
            if !has_token {
                out.push(ctx.finding(
                    self.issue_def_id(),
                    "POST login form carries no anti-CSRF token.".into(),
                    Confidence::Tentative,
                ));
            }
        }
        out
    }
}

// ------------------------------------------------------------------- CORS

struct CorsArbitraryOrigin;
impl Check for CorsArbitraryOrigin {
    fn id(&self) -> &'static str {
        "cors.arbitrary_origin"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098689
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let allow_origin = resp.header("access-control-allow-origin");
        let allow_creds = resp
            .header("access-control-allow-credentials")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !allow_creds {
            return vec![];
        }
        let wild = allow_origin.map(|o| o.trim() == "*").unwrap_or(false);
        let reflected = allow_origin
            .and_then(|o| {
                ctx.exchange
                    .request
                    .header("origin")
                    .map(|req_o| o.trim() == req_o.trim())
            })
            .unwrap_or(false);
        if wild || reflected {
            vec![ctx.finding(
                self.issue_def_id(),
                "Endpoint allows credentialed access from arbitrary origins.".into(),
                Confidence::Certain,
            )]
        } else {
            vec![]
        }
    }
}

// ------------------------------------------------------------- transport

struct UnencryptedCommunications;
impl Check for UnencryptedCommunications {
    fn id(&self) -> &'static str {
        "tls.cleartext"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        16777728
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        if ctx.exchange.request.url.scheme() == "http" {
            // Host-level issue: anchor the finding to the origin so
            // consolidation collapses the per-page duplicates into one.
            let mut f = ctx.finding(
                self.issue_def_id(),
                "Target reached over unencrypted HTTP.".into(),
                Confidence::Certain,
            );
            f.url = url::Url::parse(&ctx.exchange.request.url.origin().ascii_serialization())
                .unwrap_or_else(|_| f.url.clone());
            vec![f]
        } else {
            vec![]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TomlCatalog;
    use bytes::Bytes;
    use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
    use vane_core::issue::Severity;

    fn exchange(url: &str, response: &str) -> HttpExchange {
        let url: url::Url = url.parse().unwrap();
        let request = Request::get(url.clone());
        let response = Response::from_raw(
            Bytes::from(response.to_string()),
            ResponseMeta::unmeasured(),
        );
        HttpExchange::observed(request, response)
    }

    fn run_one(check: &dyn Check, ex: &HttpExchange) -> Vec<Finding> {
        let catalog = TomlCatalog::embedded();
        let ctx = CheckContext {
            exchange: ex,
            catalog: &catalog,
        };
        check.run(&ctx)
    }

    fn find(id: &str, ex: &HttpExchange) -> Option<Finding> {
        all_checks()
            .into_iter()
            .find(|c| c.id() == id)
            .and_then(|c| run_one(c.as_ref(), ex).into_iter().next())
    }

    #[test]
    fn csp_missing_on_html() {
        let ex = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>x</p>",
        );
        assert!(find("headers.csp.missing", &ex).is_some());
    }

    #[test]
    fn csp_present_no_finding() {
        let ex = exchange("http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'\r\n\r\n<p>x</p>");
        assert!(find("headers.csp.missing", &ex).is_none());
        assert!(find("headers.csp.unsafe_script", &ex).is_none());
    }

    #[test]
    fn csp_unsafe_script_flagged() {
        let ex = exchange("http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'unsafe-inline' 'self'\r\n\r\nx");
        let f = find("headers.csp.unsafe_script", &ex).unwrap();
        assert_eq!(f.severity, Severity::Info);
    }

    #[test]
    fn csp_wildcard_subdomain_allowlisted() {
        let ex = exchange("http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src https://*.cdn.example\r\n\r\nx");
        assert!(find("headers.csp.allowlisted_scripts", &ex).is_some());
    }

    #[test]
    fn cookie_without_httponly_flagged() {
        let ex = exchange("http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessid=abcdef123456\r\n\r\nx");
        let f = find("cookies.httponly", &ex).unwrap();
        assert_eq!(f.severity, Severity::Low);
        assert!(find("cookies.secure", &ex).is_some());
    }

    #[test]
    fn cookie_with_all_flags_clean() {
        let ex = exchange("http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessid=abcdef123456; HttpOnly; Secure\r\n\r\nx");
        assert!(find("cookies.httponly", &ex).is_none());
        assert!(find("cookies.secure", &ex).is_none());
    }

    #[test]
    fn cookie_parent_domain_flagged() {
        let ex = exchange("http://app.t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessid=1; Domain=.t.test\r\n\r\nx");
        assert!(find("cookies.parent_domain", &ex).is_some());
    }

    #[test]
    fn session_token_in_url() {
        let ex = exchange(
            "http://t.test/page?sessionid=abcdef123456&ok=1",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nx",
        );
        let f = find("session.token_in_url", &ex).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert!(find("creds.password_in_url", &ex).is_none());
    }

    #[test]
    fn password_in_url() {
        let ex = exchange(
            "http://t.test/login?password=hunter2",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nx",
        );
        assert!(find("creds.password_in_url", &ex).is_some());
    }

    #[test]
    fn b64_param_detected() {
        let ex = exchange(
            "http://t.test/?d=SGVsbG9Xb3JsZA==",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nx",
        );
        assert!(find("info.b64_param", &ex).is_some());
    }

    #[test]
    fn password_autocomplete_detected() {
        let ex = exchange("http://t.test/login",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><form method=\"post\"><input type=\"password\" name=\"pw\" autocomplete=\"on\"><input type=\"submit\"></form></body></html>");
        assert!(find("creds.password_autocomplete", &ex).is_some());
    }

    #[test]
    fn csrf_missing_on_login_form() {
        let ex = exchange("http://t.test/login",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"POST\"><input type=\"password\" name=\"pw\"><input name=\"user\"></form>");
        assert!(find("csrf.missing_token", &ex).is_some());
    }

    #[test]
    fn csrf_token_present_clean() {
        let ex = exchange("http://t.test/login",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"POST\"><input type=\"password\" name=\"pw\"><input type=\"hidden\" name=\"csrf_token\" value=\"x\"></form>");
        assert!(find("csrf.missing_token", &ex).is_none());
    }

    #[test]
    fn cors_wildcard_with_credentials_flagged() {
        let ex = HttpExchange::observed(
            {
                let u: url::Url = "http://t.test/api".parse().unwrap();
                let raw = "GET /api HTTP/1.1\r\nHost: t.test\r\nOrigin: http://evil.test\r\n\r\n".to_string();
                Request::from_raw(u, Bytes::from(raw))
            },
            Response::from_raw(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n\r\n{}"),
                ResponseMeta::unmeasured()),
        );
        let f = find("cors.arbitrary_origin", &ex).unwrap();
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn cors_no_credentials_clean() {
        let ex = exchange(
            "http://t.test/api",
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}",
        );
        assert!(find("cors.arbitrary_origin", &ex).is_none());
    }

    #[test]
    fn cleartext_transport_flagged() {
        let ex = exchange("http://t.test/", "HTTP/1.1 200 OK\r\n\r\nx");
        assert!(find("tls.cleartext", &ex).is_some());
    }

    #[test]
    fn xss_filter_disabled_flagged() {
        let ex = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nX-XSS-Protection: 0\r\nContent-Type: text/html\r\n\r\nx",
        );
        assert!(find("headers.xss_filter_disabled", &ex).is_some());
    }

    #[test]
    fn all_checks_declare_p1_and_request_scope() {
        for c in all_checks() {
            assert_eq!(c.phase(), Phase::P1, "{}", c.id());
            assert_eq!(c.scope(), CheckScope::Request, "{}", c.id());
        }
    }
}
