//! Active check corpus (Phase 2): probes driven per insertion point.

use crate::reflection::{breakout_probe, executed, find_reflections, ReflectContext};
use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::Request;
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::{InsertionPoint, Phase};

pub fn all_active_checks() -> Vec<Box<dyn ActiveCheck>> {
    let mut checks: Vec<Box<dyn ActiveCheck>> = vec![
        Box::new(ReflectedXss),
        Box::new(SqlInjectionError),
        Box::new(FilePathTraversal),
        Box::new(OpenRedirect),
        Box::new(JwtNoneAlg),
    ];
    checks.extend(crate::injection::injection_checks());
    checks.extend(crate::blind_checks::all_blind_checks());
    checks
}

/// Unique per-probe canary so evidence is attributable.
fn marker(check: &str, nonce: u32) -> String {
    format!("vane{check}{nonce:04x}")
}

fn probe_request(ip: &InsertionPoint, base: &Request, payload: &[u8]) -> Request {
    ip.build_request(base, payload)
}

// ------------------------------------------------------------- reflected XSS

struct ReflectedXss;
impl ActiveCheck for ReflectedXss {
    fn id(&self) -> &'static str {
        "xss.reflected"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        2097920
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point else {
                return vec![];
            };
            let Some(base_resp) = ctx.exchange.response.as_ref() else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let canary = marker("Xss", ip.range.start as u32);

            // Step 1: plain canary → find reflection contexts.
            let probe = probe_request(ip, base, canary.as_bytes());
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            let contexts: Vec<ReflectContext> = find_reflections(resp.body(), canary.as_bytes())
                .into_iter()
                .map(|(_, c)| c)
                .collect();
            if contexts.is_empty() {
                return vec![];
            }

            // Step 2: breakout probes for each observed context.
            let mut findings = Vec::new();
            for context in contexts {
                for payload in breakout_probe(context, &canary) {
                    let probe = probe_request(ip, base, &payload);
                    let Ok(resp) = ctx.http.send(probe.clone()).await else {
                        continue;
                    };
                    if executed(resp.body(), canary.as_bytes()) {
                        let mut f = ctx.finding(
                            self.issue_def_id(),
                            format!(
                                "Parameter '{}' reflects into {} context and breaks out to script execution (canary {canary}).",
                                ip.name, context_name(context)
                            ),
                            Confidence::Certain,
                        );
                        f.severity = Severity::High;
                        f.evidence = vec![
                            ctx.exchange.clone(),
                            vane_core::http::HttpExchange::observed(probe, resp),
                        ];
                        findings.push(f);
                        return findings; // one confirmed finding per parameter
                    }
                }
            }
            // No execution: do not report (reflection alone is at most informational).
            let _ = base_resp;
            findings
        })
    }
}

fn context_name(c: ReflectContext) -> &'static str {
    match c {
        ReflectContext::HtmlText => "HTML text",
        ReflectContext::InsideTag => "tag structure",
        ReflectContext::AttrDouble => "double-quoted attribute",
        ReflectContext::AttrSingle => "single-quoted attribute",
        ReflectContext::AttrUnquoted => "unquoted attribute",
        ReflectContext::Comment => "HTML comment",
        ReflectContext::ScriptString => "script string",
        ReflectContext::ScriptCode => "script code",
        ReflectContext::Style => "style",
    }
}

// ---------------------------------------------------------- SQLi (error-based)

const SQL_ERRORS: &[(&str, &str)] = &[
    ("you have an error in your sql syntax", "MySQL"),
    ("warning: mysql", "MySQL"),
    (
        "unclosed quotation mark after the character string",
        "MSSQL",
    ),
    ("microsoft sql server", "MSSQL"),
    ("quoted string not properly terminated", "Oracle"),
    ("ora-", "Oracle"),
    ("psql: error", "PostgreSQL"),
    ("pg_query", "PostgreSQL"),
    ("sqlite3.", "SQLite"),
    ("sqlite_", "SQLite"),
    ("syntax error at or near", "PostgreSQL"),
    ("odbc", "ODBC"),
    ("jdbc", "JDBC"),
    ("hy000", "ODBC/SQLSTATE general"),
];

struct SqlInjectionError;
impl ActiveCheck for SqlInjectionError {
    fn id(&self) -> &'static str {
        "sqli.error"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        1049088
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let mut findings = Vec::new();

            for payload in [
                b"'\"(".as_slice(),
                b"'; SELECT 1--".as_slice(),
                b"1 OR 1=1--".as_slice(),
            ] {
                let probe = probe_request(ip, base, payload);
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let body_lower = String::from_utf8_lossy(resp.body()).to_ascii_lowercase();
                if let Some((sig, backend)) =
                    SQL_ERRORS.iter().find(|(sig, _)| body_lower.contains(sig))
                {
                    let mut f = ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "Parameter '{}' produced a {backend} error signature (\"{sig}\") when a quote-bearing payload was injected.",
                            ip.name
                        ),
                        Confidence::Firm,
                    );
                    f.severity = Severity::High;
                    f.evidence = vec![
                        ctx.exchange.clone(),
                        vane_core::http::HttpExchange::observed(probe, resp),
                    ];
                    findings.push(f);
                    break;
                }
            }
            findings
        })
    }
}

// ------------------------------------------------------------ path traversal

struct FilePathTraversal;
impl ActiveCheck for FilePathTraversal {
    fn id(&self) -> &'static str {
        "traversal.file"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        1049344
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let mut findings = Vec::new();

            for payload in [
                "../../../etc/passwd",
                "....//....//....//etc/passwd",
                "..%2f..%2f..%2fetc%2fpasswd",
            ] {
                let probe = probe_request(ip, base, payload.as_bytes());
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let body = String::from_utf8_lossy(resp.body());
                // /etc/passwd signature: root:x:0:0
                if body.contains("root:x:0:0") || body.contains("root:*:0:0") {
                    let mut f = ctx.finding(
                        self.issue_def_id(),
                        format!("Parameter '{}' with traversal payload '{payload}' disclosed /etc/passwd content.", ip.name),
                        Confidence::Certain,
                    );
                    f.severity = Severity::High;
                    f.evidence = vec![
                        ctx.exchange.clone(),
                        vane_core::http::HttpExchange::observed(probe, resp),
                    ];
                    findings.push(f);
                    break;
                }
            }
            findings
        })
    }
}

// ------------------------------------------------------------- open redirect

struct OpenRedirect;
impl ActiveCheck for OpenRedirect {
    fn id(&self) -> &'static str {
        "redirect.open"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        5243136
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            // Don't follow: observe the first response only.
            let target = "http://vane-redirect-canary.test/";
            let probe = probe_request(ip, base, target.as_bytes());
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            let redirected = resp
                .header("location")
                .map(|loc| loc.contains("vane-redirect-canary.test"))
                .unwrap_or(false)
                && (300..400).contains(&resp.status());
            if redirected {
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' controls the redirect Location to an external origin.",
                        ip.name
                    ),
                    Confidence::Certain,
                );
                f.severity = Severity::Low;
                f.evidence = vec![
                    ctx.exchange.clone(),
                    vane_core::http::HttpExchange::observed(probe, resp),
                ];
                vec![f]
            } else {
                vec![]
            }
        })
    }
}

// ----------------------------------------------------------------- JWT none

/// Decode JWT parts (no signature verification — inspection only).
pub fn jwt_parts(token: &str) -> Option<(serde_json::Value, serde_json::Value)> {
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let header = b64_decode_json(header_b64)?;
    let payload = b64_decode_json(payload_b64)?;
    Some((header, payload))
}

fn b64_decode_json(s: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn b64_encode_json(v: &serde_json::Value) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string().as_bytes())
}

struct JwtNoneAlg;
impl ActiveCheck for JwtNoneAlg {
    fn id(&self) -> &'static str {
        "jwt.none"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2099457
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            // Find JWT-shaped values in query params and cookies.
            let candidates: Vec<String> = {
                let mut v: Vec<String> = ctx
                    .exchange
                    .request
                    .query_pairs()
                    .into_iter()
                    .map(|(_, val)| val)
                    .collect();
                if let Some(cookie) = ctx.exchange.request.header("cookie") {
                    v.extend(
                        cookie
                            .split(';')
                            .filter_map(|c| c.split_once('=').map(|(_, x)| x.trim().to_string())),
                    );
                }
                v.retain(|t| t.split('.').count() == 3 && t.len() > 20);
                v
            };
            let mut findings = Vec::new();
            for token in candidates {
                let Some((header, payload)) = jwt_parts(&token) else {
                    continue;
                };
                if header.get("alg").and_then(|a| a.as_str()) != Some("HS256") {
                    continue;
                }
                // Forge: alg=none, drop signature.
                let mut new_header = header.clone();
                new_header["alg"] = serde_json::json!("none");
                let forged = format!(
                    "{}.{}.x",
                    b64_encode_json(&new_header),
                    b64_encode_json(&payload)
                );
                // Send the forged token in every position the original appeared.
                let mut probe = ctx.exchange.request.clone();
                let raw = String::from_utf8_lossy(probe.raw()).replace(&token, &forged);
                probe = Request::from_raw(probe.url.clone(), bytes::Bytes::from(raw.into_bytes()));
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                // Accepted if not rejected: 401/403 = still verified; anything else = accepted.
                if resp.status() != 401 && resp.status() != 403 {
                    let mut f = ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "A token with alg=none (signature dropped) was accepted by the endpoint (status {}).",
                            resp.status()
                        ),
                        Confidence::Firm,
                    );
                    f.severity = Severity::High;
                    f.evidence = vec![
                        ctx.exchange.clone(),
                        vane_core::http::HttpExchange::observed(probe, resp),
                    ];
                    findings.push(f);
                    break;
                }
            }
            findings
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_parts_decodes() {
        let (h, p) = jwt_parts("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZGEifQ.sig").unwrap();
        assert_eq!(h["alg"], "HS256");
        assert_eq!(p["sub"], "ada");
    }

    #[test]
    fn markers_are_unique_per_ip() {
        assert_ne!(marker("Xss", 1), marker("Xss", 2));
    }
}
