//! Additional active checks (Phase 5e corpus expansion).
//!
//! Adds SQL injection boolean/time-based checks, JWT weak-HMAC and
//! unverified-signature checks, active CORS origin probing, HTTP PUT method
//! detection, backup/source disclosure probes, and GraphQL introspection /
//! field-suggestion checks. All requests go through the scoped `AuditHttp`
//! interface.

use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use sha2::{Digest, Sha256};

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::{HttpExchange, Request};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::Phase;

use crate::active_checks::{b64_encode_json, jwt_parts};
use crate::helpers::encode_splice;

pub fn extra_active_checks() -> Vec<Box<dyn ActiveCheck>> {
    vec![
        Box::new(SqliBoolean),
        Box::new(SqliTime),
        Box::new(JwtWeakHmac),
        Box::new(JwtUnverified),
        Box::new(CorsOriginProbe),
        Box::new(CorsSubdomainProbe),
        Box::new(CorsNullProbe),
        Box::new(HttpPutEnabled),
        Box::new(DisclosureBackup),
        Box::new(DisclosureSource),
        Box::new(GraphqlIntrospection),
        Box::new(GraphqlSuggestions),
    ]
}

fn authority(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn origin_form(url: &url::Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_string(),
    }
}

/// Build a raw request to the same URL/path as `base` with a chosen method,
/// extra headers, and optional body. Used for OPTIONS/POST probes where the
/// method or body cannot be expressed via insertion-point splicing.
fn raw_request(
    base: &Request,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> Request {
    let target = if base.parsed().target.is_empty() {
        origin_form(&base.url)
    } else {
        base.parsed().target.clone()
    };
    let authority = authority(&base.url);
    let mut raw =
        format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");
    raw.push_str(body);
    Request::from_raw(base.url.clone(), Bytes::from(raw.into_bytes()))
}

fn with_origin(base: &Request, origin: &str) -> Request {
    let raw = base.raw();
    let head_end = base.parsed().head.end.min(raw.len());
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let body = &raw[head_end..];
    let trimmed = head.strip_suffix("\r\n\r\n").unwrap_or(&head);
    let mut lines: Vec<String> = trimmed.split("\r\n").map(str::to_string).collect();
    let mut found = false;
    for line in &mut lines {
        if let Some((name, _)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("origin") {
                *line = format!("Origin: {origin}");
                found = true;
                break;
            }
        }
    }
    if !found {
        lines.push(format!("Origin: {origin}"));
    }
    let mut out = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
    out.extend_from_slice(body);
    Request::from_raw(base.url.clone(), Bytes::from(out))
}

// --------------------------------------------------------- SQL injection

fn bool_payload_pairs(orig: &str) -> [(String, String); 2] {
    [
        (format!("{orig}' AND '1'='1"), format!("{orig}' AND '1'='2")),
        (format!("{orig} AND 1=1"), format!("{orig} AND 1=2")),
    ]
}

struct SqliBoolean;
impl ActiveCheck for SqliBoolean {
    fn id(&self) -> &str {
        "sqli.boolean"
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
            let Some(base_resp) = ctx.exchange.response.as_ref() else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let base_status = base_resp.status();
            if !(200..400).contains(&base_status) {
                return vec![];
            }
            let base_body = base_resp.body().to_vec();
            let orig = String::from_utf8_lossy(&ip.base_value).into_owned();
            let orig = if orig.is_empty() {
                "1".to_string()
            } else {
                orig
            };

            for (true_payload, false_payload) in bool_payload_pairs(&orig) {
                let true_req = ip.build_request(base, &encode_splice(ip, &true_payload));
                let false_req = ip.build_request(base, &encode_splice(ip, &false_payload));
                let Ok(true_resp) = ctx.http.send(true_req.clone()).await else {
                    continue;
                };
                let Ok(false_resp) = ctx.http.send(false_req.clone()).await else {
                    continue;
                };
                if true_resp.status() != base_status || false_resp.status() != base_status {
                    continue;
                }
                let true_body = true_resp.body();
                let false_body = false_resp.body();
                if true_body == false_body {
                    continue;
                }
                let true_matches_base = true_body == base_body.as_slice();
                let false_matches_base = false_body == base_body.as_slice();
                if true_matches_base == false_matches_base {
                    continue;
                }
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' returned a baseline-matching body for boolean-true payload '{}' but a different body for boolean-false payload '{}' (same status {}).",
                        ip.name, true_payload, false_payload, base_status
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![
                    ctx.exchange.clone(),
                    HttpExchange::observed(true_req, true_resp),
                    HttpExchange::observed(false_req, false_resp),
                ];
                return vec![f];
            }
            vec![]
        })
    }
}

fn time_payloads(orig: &str) -> [String; 4] {
    [
        format!("{orig}' AND SLEEP(1)-- "),
        format!("{orig} AND SLEEP(1)"),
        format!("{orig}'; SELECT pg_sleep(1)-- "),
        format!("{orig}'; WAITFOR DELAY '0:0:1'-- "),
    ]
}

struct SqliTime;
impl ActiveCheck for SqliTime {
    fn id(&self) -> &str {
        "sqli.time"
    }
    fn phase(&self) -> Phase {
        Phase::A4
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
            let base_elapsed = ctx
                .exchange
                .response
                .as_ref()
                .and_then(|r| r.meta.elapsed)
                .unwrap_or(Duration::ZERO);
            let threshold = Duration::from_millis(800).max(base_elapsed.saturating_mul(3));
            let orig = String::from_utf8_lossy(&ip.base_value).into_owned();
            let orig = if orig.is_empty() {
                "1".to_string()
            } else {
                orig
            };

            for payload in time_payloads(&orig) {
                let probe = ip.build_request(base, &encode_splice(ip, &payload));
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let Some(elapsed) = resp.meta.elapsed else {
                    continue;
                };
                if elapsed < threshold {
                    continue;
                }
                if !(200..500).contains(&resp.status()) {
                    continue;
                }
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' with time-delay payload '{}' responded in {} ms (baseline {} ms; threshold {} ms), consistent with a database time-delay injection.",
                        ip.name,
                        payload,
                        elapsed.as_millis(),
                        base_elapsed.as_millis(),
                        threshold.as_millis()
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

// ---------------------------------------------------------------- JWT

fn jwt_candidates(req: &Request) -> Vec<String> {
    let mut list = Vec::new();
    let mut push = |value: &str| {
        let value = value.trim();
        if value.split('.').count() == 3
            && value.len() > 20
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            list.push(value.to_string());
        }
    };
    for (_, value) in req.query_pairs() {
        push(&value);
    }
    if let Some(cookie) = req.header("cookie") {
        for part in cookie.split(';') {
            if let Some((_, value)) = part.split_once('=') {
                push(value);
            }
        }
    }
    if let Some(auth) = req.header("authorization") {
        for prefix in ["Bearer ", "bearer "] {
            if let Some(token) = auth.strip_prefix(prefix) {
                push(token);
            }
        }
    }
    list.sort();
    list.dedup();
    list
}

const WEAK_JWT_SECRETS: &[&str] = &[
    "secret",
    "password",
    "123456",
    "changeme",
    "jwtsecret",
    "jwt-secret",
    "your-256-bit-secret",
    "supersecret",
    "admin",
    "development",
    "test",
];

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_pad[i] ^= key_block[i];
        outer_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn jwt_hmac_valid(token: &str, secret: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(signature_bytes) =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature.trim_end_matches('='))
    else {
        return false;
    };
    if signature_bytes.len() != 32 {
        return false;
    }
    let expected = hmac_sha256(secret.as_bytes(), format!("{header}.{payload}").as_bytes());
    expected.as_slice() == signature_bytes.as_slice()
}

struct JwtWeakHmac;
impl ActiveCheck for JwtWeakHmac {
    fn id(&self) -> &str {
        "jwt.weak_hmac"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2099459
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            for token in jwt_candidates(&ctx.exchange.request) {
                let Some((header, _)) = jwt_parts(&token) else {
                    continue;
                };
                if header.get("alg").and_then(|v| v.as_str()) != Some("HS256") {
                    continue;
                }
                for secret in WEAK_JWT_SECRETS {
                    if !jwt_hmac_valid(&token, secret) {
                        continue;
                    }
                    let mut f = ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "An HS256 JWT in the request verifies against the weak secret '{secret}', allowing token forgery for arbitrary claims."
                        ),
                        Confidence::Certain,
                    );
                    f.severity = Severity::High;
                    f.evidence = vec![ctx.exchange.clone()];
                    return vec![f];
                }
            }
            vec![]
        })
    }
}

struct JwtUnverified;
impl ActiveCheck for JwtUnverified {
    fn id(&self) -> &str {
        "jwt.unverified"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000304
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let req = &ctx.exchange.request;
            for token in jwt_candidates(req) {
                let Some((header, payload)) = jwt_parts(&token) else {
                    continue;
                };
                let Some(alg) = header.get("alg").and_then(|v| v.as_str()) else {
                    continue;
                };
                if alg.eq_ignore_ascii_case("none") {
                    continue;
                }
                let mut new_payload = payload.clone();
                let Some(obj) = new_payload.as_object_mut() else {
                    continue;
                };
                obj.insert("vane_probe".into(), serde_json::json!("unverified"));
                let bogus_sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(b"vane-invalid-signature");
                let forged = format!(
                    "{}.{}.{}",
                    b64_encode_json(&header),
                    b64_encode_json(&new_payload),
                    bogus_sig
                );
                let raw = String::from_utf8_lossy(req.raw());
                let replaced = raw.replace(&token, &forged);
                if replaced == raw {
                    continue;
                }
                let probe = Request::from_raw(req.url.clone(), Bytes::from(replaced.into_bytes()));
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                if !(200..300).contains(&resp.status()) {
                    continue;
                }
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "A JWT with claims altered and an invalid signature was accepted with status {}.",
                        resp.status()
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

// ---------------------------------------------------------------- CORS

fn cors_accepts(resp: &vane_core::http::Response, origin: &str) -> bool {
    let allow_origin = resp
        .header("access-control-allow-origin")
        .map(|v| v.trim().eq_ignore_ascii_case(origin))
        .unwrap_or(false);
    let allow_creds = resp
        .header("access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    allow_origin && allow_creds
}

struct CorsOriginProbe;
impl ActiveCheck for CorsOriginProbe {
    fn id(&self) -> &str {
        "cors.origin_probe"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        2098689
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let origin = "https://vane-cors-probe.invalid";
            let probe = with_origin(&ctx.exchange.request, origin);
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            if !cors_accepts(&resp, origin) {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                format!(
                    "Endpoint reflected arbitrary Origin '{origin}' into Access-Control-Allow-Origin with credentials enabled."
                ),
                Confidence::Certain,
            );
            f.severity = Severity::High;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

struct CorsSubdomainProbe;
impl ActiveCheck for CorsSubdomainProbe {
    fn id(&self) -> &str {
        "cors.subdomain_origin"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000305
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let Some(host) = ctx.exchange.request.url.host_str() else {
                return vec![];
            };
            if host.parse::<std::net::IpAddr>().is_ok() {
                return vec![];
            }
            let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
            let parent = if labels.len() >= 2 {
                labels[labels.len() - 2..].join(".")
            } else {
                host.to_string()
            };
            let origin = format!("https://vane-cors-probe.{parent}");
            let probe = with_origin(&ctx.exchange.request, &origin);
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            if !cors_accepts(&resp, &origin) {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                format!(
                    "Endpoint reflected sibling-subdomain Origin '{origin}' with credentials enabled, implying all '{parent}' subdomains are trusted."
                ),
                Confidence::Firm,
            );
            f.severity = Severity::Medium;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

struct CorsNullProbe;
impl ActiveCheck for CorsNullProbe {
    fn id(&self) -> &str {
        "cors.null_origin"
    }
    fn phase(&self) -> Phase {
        Phase::A1
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000306
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let probe = with_origin(&ctx.exchange.request, "null");
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            if !cors_accepts(&resp, "null") {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                "Endpoint reflected Origin: null into Access-Control-Allow-Origin with credentials enabled.".into(),
                Confidence::Certain,
            );
            f.severity = Severity::High;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

// ------------------------------------------------------------- HTTP PUT

struct HttpPutEnabled;
impl ActiveCheck for HttpPutEnabled {
    fn id(&self) -> &str {
        "config.http_put"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000307
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let probe = raw_request(&ctx.exchange.request, "OPTIONS", &[], "");
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            if !(200..300).contains(&resp.status()) {
                return vec![];
            }
            let Some(allow) = resp.header("allow") else {
                return vec![];
            };
            let allows_put = allow
                .split(',')
                .any(|method| method.trim().eq_ignore_ascii_case("PUT"));
            if !allows_put {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                format!("OPTIONS response advertises PUT as allowed: Allow: {allow}"),
                Confidence::Firm,
            );
            f.severity = Severity::High;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

// ------------------------------------------------------ disclosure probes

struct DisclosureBackup;
impl ActiveCheck for DisclosureBackup {
    fn id(&self) -> &str {
        "disclosure.backup"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000308
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let req = &ctx.exchange.request;
            let path = req.url.path();
            if path == "/" || path.ends_with('/') {
                return vec![];
            }
            let Some(filename) = path.rsplit('/').next().filter(|f| !f.is_empty()) else {
                return vec![];
            };
            let base_body = ctx
                .exchange
                .response
                .as_ref()
                .map(|r| r.body().to_vec())
                .unwrap_or_default();
            let variants = [
                format!("{path}.bak"),
                format!("{path}~"),
                format!("{path}.old"),
                format!("{path}.save"),
            ];
            for variant in variants {
                let mut probe_url = req.url.clone();
                probe_url.set_path(&variant);
                probe_url.set_query(None);
                let probe = Request::get(probe_url.clone());
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                if resp.status() != 200 || resp.body().is_empty() {
                    continue;
                }
                if !base_body.is_empty() && resp.body() == base_body.as_slice() {
                    continue;
                }
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Backup variant '{}' of '{filename}' returned 200 with {} bytes of different content.",
                        variant,
                        resp.body().len()
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::Low;
                f.url = probe_url;
                f.parameter = None;
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

fn looks_like_env(text: &str) -> bool {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if value.trim().is_empty() || key.is_empty() {
                continue;
            }
            let upper = key.to_ascii_uppercase();
            let sensitive = upper.contains("PASSWORD")
                || upper.contains("SECRET")
                || upper.contains("KEY")
                || upper.contains("TOKEN")
                || upper.starts_with("DB_")
                || upper.starts_with("APP_");
            if sensitive && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return true;
            }
        }
    }
    false
}

fn source_signature(path: &str, body: &str) -> Option<&'static str> {
    match path {
        "/.git/HEAD" => {
            let trimmed = body.trim();
            if trimmed.starts_with("ref: refs/") {
                Some("Git HEAD reference")
            } else if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some("Git commit hash")
            } else {
                None
            }
        }
        "/.env" => looks_like_env(body).then_some("environment file with secret-like keys"),
        "/.svn/entries" => {
            let first = body.lines().next().unwrap_or("").trim();
            (first.parse::<u32>().is_ok() || body.contains("\ndir\n") || body.starts_with("dir\n"))
                .then_some("Subversion entries metadata")
        }
        "/WEB-INF/web.xml" => body
            .to_ascii_lowercase()
            .contains("<web-app")
            .then_some("Java web application deployment descriptor"),
        _ => None,
    }
}

struct DisclosureSource;
impl ActiveCheck for DisclosureSource {
    fn id(&self) -> &str {
        "disclosure.source"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Host
    }
    fn issue_def_id(&self) -> u32 {
        9000309
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = &ctx.exchange.request.url;
            let origin = format!("{}://{}", url.scheme(), authority(url));
            let mut findings = Vec::new();
            for path in ["/.git/HEAD", "/.env", "/.svn/entries", "/WEB-INF/web.xml"] {
                let Ok(probe_url) = format!("{origin}{path}").parse::<url::Url>() else {
                    continue;
                };
                let probe = Request::get(probe_url.clone());
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                if resp.status() != 200 || resp.body().is_empty() {
                    continue;
                }
                let body = String::from_utf8_lossy(resp.body());
                let Some(kind) = source_signature(path, &body) else {
                    continue;
                };
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Publicly reachable '{path}' contains {kind} ({} bytes).",
                        body.len()
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::Low;
                f.url = probe_url;
                f.parameter = None;
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                findings.push(f);
            }
            findings
        })
    }
}

// -------------------------------------------------------------- GraphQL

fn looks_like_graphql(req: &Request) -> bool {
    req.url.path().to_ascii_lowercase().contains("graphql")
        || req
            .query_pairs()
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("query") && v.contains("__schema"))
}

fn graphql_probe(req: &Request, query: &str) -> Request {
    let body = format!("{{\"query\":\"{}\"}}", query.replace('"', "\\\""));
    raw_request(
        req,
        "POST",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        &body,
    )
}

struct GraphqlIntrospection;
impl ActiveCheck for GraphqlIntrospection {
    fn id(&self) -> &str {
        "graphql.introspection"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000310
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let req = &ctx.exchange.request;
            if !looks_like_graphql(req) {
                return vec![];
            }
            let probe = graphql_probe(
                req,
                "query VaneIntrospection { __schema { queryType { name } types { name } } }",
            );
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            let body = String::from_utf8_lossy(resp.body());
            if !(200..300).contains(&resp.status())
                || !body.contains("__schema")
                || !body.contains("types")
            {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                "GraphQL endpoint returned schema metadata for an introspection query.".into(),
                Confidence::Firm,
            );
            f.severity = Severity::Low;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

struct GraphqlSuggestions;
impl ActiveCheck for GraphqlSuggestions {
    fn id(&self) -> &str {
        "graphql.suggestions"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        9000311
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let req = &ctx.exchange.request;
            if !looks_like_graphql(req) {
                return vec![];
            }
            let probe = graphql_probe(req, "query VaneSuggestion { vaneUnknownField }");
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            let body = String::from_utf8_lossy(resp.body()).to_ascii_lowercase();
            if !(body.contains("did you mean") || body.contains("suggestion")) {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                "GraphQL validation error for an unknown field included field-name suggestions."
                    .into(),
                Confidence::Firm,
            );
            f.severity = Severity::Low;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_extra_checks_declare_unique_ids() {
        let checks = extra_active_checks();
        assert_eq!(checks.len(), 12);
        let mut ids = std::collections::HashSet::new();
        for check in &checks {
            assert!(
                ids.insert(check.id().to_string()),
                "duplicate {}",
                check.id()
            );
            assert!(matches!(check.phase(), Phase::A1 | Phase::A2 | Phase::A4));
        }
        assert!(checks.iter().any(|c| c.id() == "sqli.boolean"));
        assert!(checks.iter().any(|c| c.id() == "graphql.introspection"));
    }

    #[test]
    fn jwt_hmac_and_payload_helpers() {
        let secret = "secret";
        let h = b64_encode_json(&serde_json::json!({"alg":"HS256","typ":"JWT"}));
        let p = b64_encode_json(&serde_json::json!({"sub":"ada"}));
        let signing = format!("{h}.{p}");
        let sig = hmac_sha256(secret.as_bytes(), signing.as_bytes());
        let token = format!(
            "{signing}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig)
        );
        assert!(jwt_hmac_valid(&token, secret));
        assert!(!jwt_hmac_valid(&token, "wrong"));
        let candidates = {
            let url: url::Url = format!("http://t.test/?t={token}").parse().unwrap();
            jwt_candidates(&Request::get(url))
        };
        assert_eq!(candidates, vec![token]);
    }

    #[test]
    fn payload_helpers_and_source_signatures() {
        let pairs = bool_payload_pairs("1");
        assert!(pairs[0].0.contains("'1'='1"));
        assert!(pairs[0].1.contains("'1'='2"));
        assert!(pairs[1].0.ends_with("AND 1=1"));
        let times = time_payloads("1");
        assert!(times.iter().any(|t| t.contains("SLEEP(1)")));
        assert!(times.iter().any(|t| t.contains("pg_sleep(1)")));
        assert!(times.iter().any(|t| t.contains("WAITFOR DELAY")));

        assert!(looks_like_env("APP_ENV=prod\nDB_PASSWORD=hunter2\n"));
        assert!(!looks_like_env("<html>hello</html>"));
        assert_eq!(
            source_signature("/.git/HEAD", "ref: refs/heads/main\n"),
            Some("Git HEAD reference")
        );
        assert_eq!(
            source_signature("/.env", "DB_PASSWORD=x\n"),
            Some("environment file with secret-like keys")
        );
        assert!(source_signature("/WEB-INF/web.xml", "<web-app></web-app>").is_some());
        assert!(source_signature("/.svn/entries", "12\ndir\n").is_some());
        assert!(source_signature("/.git/HEAD", "<html>404</html>").is_none());
    }

    #[test]
    fn cors_origin_rewrite_and_graphql_detection() {
        let url: url::Url = "http://app.example.com/page?q=1".parse().unwrap();
        let raw = "GET /page?q=1 HTTP/1.1\r\nHost: app.example.com\r\nCookie: a=1\r\n\r\n";
        let base = Request::from_raw(url, Bytes::from(raw.as_bytes().to_vec()));
        let probe = with_origin(&base, "https://evil.test");
        let text = String::from_utf8_lossy(probe.raw());
        assert!(text.contains("Origin: https://evil.test\r\n"), "{text}");
        assert!(text.contains("Cookie: a=1\r\n"), "{text}");
        assert!(looks_like_graphql(&Request::from_raw(
            "http://t.test/graphql".parse().unwrap(),
            Bytes::from_static(b"GET /graphql HTTP/1.1\r\nHost: t.test\r\n\r\n")
        )));
        let gql_probe = graphql_probe(&base, "query { __schema }");
        let text = String::from_utf8_lossy(gql_probe.raw());
        assert!(text.starts_with("POST /page?q=1 HTTP/1.1\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: application/json\r\n"),
            "{text}"
        );
        assert!(text.contains("\"query\""), "{text}");
    }
}
