//! Additional passive hygiene checks (Phase 5e corpus expansion).
//!
//! Six pure-observer checks complement the original Group D set: malformed
//! CSP syntax, Content-Type/body mismatch, missing nosniff, missing frame
//! protection, cookies without SameSite, and cookie prefix invariant
//! violations. All are P1 / Request scope like the original passive corpus.

use crate::checks::{looks_session_like, parse_cookie};
use crate::helpers::*;
use vane_core::check::{Check, CheckContext};
use vane_core::issue::Confidence;
use vane_core::task::CheckScope;
use vane_core::{Finding, Phase};

pub fn extra_passive_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(CspMalformed),
        Box::new(ContentTypeIncorrect),
        Box::new(NoSniffMissing),
        Box::new(FrameProtectionMissing),
        Box::new(CookieSameSiteMissing),
        Box::new(CookiePrefixViolation),
    ]
}

// ------------------------------------------------------------------- CSP

fn malformed_csp_reason(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Some("policy is empty".to_string());
    }
    for raw in trimmed.split(';') {
        let directive = raw.trim();
        if directive.is_empty() {
            continue;
        }
        let mut parts = directive.split_whitespace();
        let Some(name) = parts.next() else {
            return Some("directive has no name".to_string());
        };
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Some(format!("invalid directive name '{name}'"));
        }
        for source in parts {
            if source.chars().any(char::is_control) {
                return Some("control character in directive".to_string());
            }
            let starts_quote = source.starts_with('\'');
            let ends_quote = source.ends_with('\'');
            if starts_quote != ends_quote || source == "'" {
                return Some(format!("unterminated quote in source '{source}'"));
            }
        }
    }
    None
}

struct CspMalformed;
impl Check for CspMalformed {
    fn id(&self) -> &'static str {
        "headers.csp_malformed"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098438
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(value) = resp.header("content-security-policy") else {
            return vec![];
        };
        let Some(reason) = malformed_csp_reason(value) else {
            return vec![];
        };
        vec![ctx.finding(
            self.issue_def_id(),
            format!("Content-Security-Policy header has malformed syntax: {reason}."),
            Confidence::Firm,
        )]
    }
}

// ---------------------------------------------------------- content type

fn looks_like_html_body(body: &str) -> bool {
    let start = body.trim_start().to_ascii_lowercase();
    start.starts_with("<!doctype html")
        || start.starts_with("<html")
        || start.starts_with("<head")
        || start.starts_with("<body")
        || start.starts_with("<title")
}

struct ContentTypeIncorrect;
impl Check for ContentTypeIncorrect {
    fn id(&self) -> &'static str {
        "headers.content_type_incorrect"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        8389632
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(ct) = resp.header("content-type") else {
            return vec![];
        };
        let ct_lower = ct.to_ascii_lowercase();
        let body = String::from_utf8_lossy(resp.body());
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return vec![];
        }
        let ct_html = ct_lower.contains("html") || ct_lower.contains("xml");
        if looks_like_html_body(trimmed) && !ct_html {
            return vec![ctx.finding(
                self.issue_def_id(),
                format!("Response body looks like HTML but Content-Type is '{ct}'."),
                Confidence::Firm,
            )];
        }
        let looks_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'));
        if looks_json
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
            && (ct_lower.contains("html") || ct_lower.contains("x-www-form-urlencoded"))
        {
            return vec![ctx.finding(
                self.issue_def_id(),
                format!("Response body is JSON but Content-Type is '{ct}'."),
                Confidence::Firm,
            )];
        }
        vec![]
    }
}

// -------------------------------------------------------- header hardening

struct NoSniffMissing;
impl Check for NoSniffMissing {
    fn id(&self) -> &'static str {
        "headers.nosniff_missing"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000300
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(ct) = resp.header("content-type") else {
            return vec![];
        };
        let ct = ct.to_ascii_lowercase();
        let sniffable = ct.contains("html")
            || ct.contains("javascript")
            || ct.contains("css")
            || ct.contains("json")
            || ct.contains("xml");
        if !sniffable || resp.body().is_empty() {
            return vec![];
        }
        let protected = resp
            .header("x-content-type-options")
            .map(|v| {
                v.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("nosniff"))
            })
            .unwrap_or(false);
        if protected {
            vec![]
        } else {
            vec![ctx.finding(
                self.issue_def_id(),
                format!("Response with Content-Type '{ct}' lacks X-Content-Type-Options: nosniff."),
                Confidence::Firm,
            )]
        }
    }
}

fn csp_has_frame_ancestors(value: &str) -> bool {
    for directive in value.split(';') {
        let mut parts = directive.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        if !name.eq_ignore_ascii_case("frame-ancestors") {
            continue;
        }
        let values: Vec<&str> = parts.collect();
        if values.is_empty() {
            return false;
        }
        return !values.iter().any(|v| {
            let lower = v.to_ascii_lowercase();
            lower == "*" || lower.starts_with("http:") || lower.starts_with("https:")
        });
    }
    false
}

struct FrameProtectionMissing;
impl Check for FrameProtectionMissing {
    fn id(&self) -> &'static str {
        "headers.frame_protection"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000301
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        if !is_html(resp) {
            return vec![];
        }
        let xfo_protects = resp
            .header("x-frame-options")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("deny") || v.eq_ignore_ascii_case("sameorigin")
            })
            .unwrap_or(false);
        let csp_protects = resp
            .header("content-security-policy")
            .map(csp_has_frame_ancestors)
            .unwrap_or(false);
        if xfo_protects || csp_protects {
            vec![]
        } else {
            vec![ctx.finding(
                self.issue_def_id(),
                "HTML response can be framed: no X-Frame-Options and no CSP frame-ancestors directive."
                    .into(),
                Confidence::Firm,
            )]
        }
    }
}

// ----------------------------------------------------------------- cookies

struct CookieSameSiteMissing;
impl Check for CookieSameSiteMissing {
    fn id(&self) -> &'static str {
        "cookies.samesite"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000302
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        resp.headers_all("set-cookie")
            .iter()
            .filter_map(|value| {
                let cookie = parse_cookie(value);
                let same_site_present = cookie
                    .samesite
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
                (looks_session_like(cookie.name) && !same_site_present).then(|| {
                    ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "Session-like cookie '{}' has no explicit SameSite attribute.",
                            cookie.name
                        ),
                        Confidence::Firm,
                    )
                })
            })
            .collect()
    }
}

struct CookiePrefixViolation;
impl Check for CookiePrefixViolation {
    fn id(&self) -> &'static str {
        "cookies.prefix"
    }
    fn phase(&self) -> Phase {
        Phase::P1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000303
    }
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let mut out = Vec::new();
        for value in resp.headers_all("set-cookie") {
            let cookie = parse_cookie(value);
            if cookie.name.starts_with("__Secure-") {
                if !cookie.secure {
                    out.push(ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "__Secure- cookie '{}' is set without the Secure attribute.",
                            cookie.name
                        ),
                        Confidence::Certain,
                    ));
                }
            } else if cookie.name.starts_with("__Host-") {
                let mut problems = Vec::new();
                if !cookie.secure {
                    problems.push("missing Secure");
                }
                if cookie.domain.is_some() {
                    problems.push("has Domain");
                }
                if cookie.path != Some("/") {
                    problems.push("Path is not /");
                }
                if !problems.is_empty() {
                    out.push(ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "__Host- cookie '{}' violates prefix requirements ({}).",
                            cookie.name,
                            problems.join(", ")
                        ),
                        Confidence::Certain,
                    ));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn run(check_id: &str, ex: &HttpExchange) -> Vec<Finding> {
        let check = extra_passive_checks()
            .into_iter()
            .find(|c| c.id() == check_id)
            .unwrap_or_else(|| panic!("missing check {check_id}"));
        let catalog = crate::TomlCatalog::embedded();
        check.run(&CheckContext {
            exchange: ex,
            catalog: &catalog,
        })
    }

    #[test]
    fn malformed_csp_detected_and_valid_tolerated() {
        let malformed = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self\r\n\r\nx",
        );
        let f = run("headers.csp_malformed", &malformed);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].detail.contains("unterminated quote"));

        let empty = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: \r\n\r\nx",
        );
        assert!(run("headers.csp_malformed", &empty)[0]
            .detail
            .contains("empty"));

        let bad_name = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default_src 'self'\r\n\r\nx",
        );
        assert!(run("headers.csp_malformed", &bad_name)[0]
            .detail
            .contains("invalid directive name"));

        let valid = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline';\r\n\r\nx",
        );
        assert!(run("headers.csp_malformed", &valid).is_empty());
    }

    #[test]
    fn content_type_mismatch_detected() {
        let html_as_text = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<!doctype html><html></html>",
        );
        let f = run("headers.content_type_incorrect", &html_as_text);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Low);

        let json_as_html = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{\"ok\":true}",
        );
        assert_eq!(
            run("headers.content_type_incorrect", &json_as_html).len(),
            1
        );

        let clean_html = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>x</html>",
        );
        assert!(run("headers.content_type_incorrect", &clean_html).is_empty());
        let clean_json = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
        );
        assert!(run("headers.content_type_incorrect", &clean_json).is_empty());
        let plain = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\njust text",
        );
        assert!(run("headers.content_type_incorrect", &plain).is_empty());
    }

    #[test]
    fn nosniff_and_frame_protection_checks() {
        let missing = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>x</html>",
        );
        assert_eq!(run("headers.nosniff_missing", &missing).len(), 1);
        assert_eq!(run("headers.frame_protection", &missing).len(), 1);

        let protected = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\r\n<html>x</html>",
        );
        assert!(run("headers.nosniff_missing", &protected).is_empty());
        assert!(run("headers.frame_protection", &protected).is_empty());

        let csp_frame = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: frame-ancestors 'self'\r\n\r\n<html>x</html>",
        );
        assert!(run("headers.frame_protection", &csp_frame).is_empty());

        let wildcard_frame = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: frame-ancestors *\r\n\r\n<html>x</html>",
        );
        assert_eq!(run("headers.frame_protection", &wildcard_frame).len(), 1);

        let non_sniffable = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nPNG",
        );
        assert!(run("headers.nosniff_missing", &non_sniffable).is_empty());
        assert!(run("headers.frame_protection", &non_sniffable).is_empty());
    }

    #[test]
    fn cookie_samesite_and_prefix_checks() {
        let missing_samesite = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessionid=abc; HttpOnly; Secure\r\n\r\nx",
        );
        let f = run("cookies.samesite", &missing_samesite);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("sessionid"));

        let with_samesite = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessionid=abc; HttpOnly; Secure; SameSite=Lax\r\n\r\nx",
        );
        assert!(run("cookies.samesite", &with_samesite).is_empty());

        let bad_secure_prefix = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nSet-Cookie: __Secure-sid=abc; Path=/\r\n\r\nx",
        );
        assert_eq!(run("cookies.prefix", &bad_secure_prefix).len(), 1);

        let ok_secure_prefix = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nSet-Cookie: __Secure-sid=abc; Secure; Path=/\r\n\r\nx",
        );
        assert!(run("cookies.prefix", &ok_secure_prefix).is_empty());

        let bad_host_prefix = exchange(
            "http://t.test/",
            "HTTP/1.1 200 OK\r\nSet-Cookie: __Host-sid=abc; Secure; Path=/\r\nSet-Cookie: __Host-sid2=abc; Secure; Domain=t.test; Path=/\r\nSet-Cookie: __Host-sid3=abc; Secure; Path=/app\r\n\r\nx",
        );
        let f = run("cookies.prefix", &bad_host_prefix);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|x| x.detail.contains("__Host-")));
    }
}
