//! Additional active checks.
//!
//! Adds SQL injection boolean/time-based checks, JWT weak-HMAC and
//! unverified-signature checks, active CORS origin probing, HTTP PUT method
//! detection, backup/source disclosure probes, and GraphQL introspection /
//! field-suggestion checks. All requests go through the scoped `AuditHttp`
//! interface.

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
//
// Boolean inference: the page for a TRUE condition must be equivalent to the
// unmodified page while the page for a FALSE condition must be materially
// different — measured with the response-diff engine against a baseline built
// from repeated fresh loads (so CSRF tokens, timestamps, and other dynamic
// content never decide the outcome). Independent TRUE/FALSE pairs with
// different literals must reproduce the same split before reporting.
//
// Some applications look the value up and then compare it again themselves, so
// no condition gives the normal page back. There the page for TRUE is the
// reference instead. As that proves less, one more pair is needed whose
// payloads differ only in `<` and `>`: a word search cannot tell them apart.

/// One boolean syntax family: builds (true, false) payloads from the original
/// value and two distinct literals.
struct BoolFamily {
    label: &'static str,
    build: fn(&str, &str, &str) -> (String, String),
    /// The same with a condition on the order of the two literals.
    order: fn(&str, &str, &str) -> (String, String),
}

const BOOL_FAMILIES: &[BoolFamily] = &[
    BoolFamily {
        label: "single-quoted string",
        build: |o, a, b| {
            (
                format!("{o}' AND '{a}'='{a}"),
                format!("{o}' AND '{a}'='{b}"),
            )
        },
        order: |o, a, b| {
            (
                format!("{o}' AND '{a}'<'{b}"),
                format!("{o}' AND '{a}'>'{b}"),
            )
        },
    },
    BoolFamily {
        label: "double-quoted string",
        build: |o, a, b| {
            (
                format!("{o}\" AND \"{a}\"=\"{a}"),
                format!("{o}\" AND \"{a}\"=\"{b}"),
            )
        },
        order: |o, a, b| {
            (
                format!("{o}\" AND \"{a}\"<\"{b}"),
                format!("{o}\" AND \"{a}\">\"{b}"),
            )
        },
    },
    BoolFamily {
        label: "numeric",
        build: |o, a, b| {
            let (x, y) = (literal_number(a), literal_number(b));
            (format!("{o} AND {x}={x}"), format!("{o} AND {x}={y}"))
        },
        order: |o, a, b| {
            let (x, y) = ordered_numbers(a, b);
            (format!("{o} AND {x}<{y}"), format!("{o} AND {x}>{y}"))
        },
    },
    BoolFamily {
        label: "single-quoted string with comment",
        build: |o, a, b| {
            (
                format!("{o}' AND '{a}'='{a}'-- -"),
                format!("{o}' AND '{a}'='{b}'-- -"),
            )
        },
        order: |o, a, b| {
            (
                format!("{o}' AND '{a}'<'{b}'-- -"),
                format!("{o}' AND '{a}'>'{b}'-- -"),
            )
        },
    },
    BoolFamily {
        label: "parenthesised numeric",
        build: |o, a, b| {
            let (x, y) = (literal_number(a), literal_number(b));
            (format!("{o}) AND ({x}={x}"), format!("{o}) AND ({x}={y}"))
        },
        order: |o, a, b| {
            let (x, y) = ordered_numbers(a, b);
            (format!("{o}) AND ({x}<{y}"), format!("{o}) AND ({x}>{y}"))
        },
    },
];

/// Stable small integer derived from a literal (numeric families).
fn literal_number(s: &str) -> u32 {
    s.bytes()
        .fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32))
        % 9000
        + 1000
}

fn ordered_numbers(a: &str, b: &str) -> (u32, u32) {
    let (x, y) = (literal_number(a), literal_number(b));
    (x.min(y), x.max(y))
}

/// Two-letter literal pairs: the first pair builds the probe, the others the
/// confirmation. A page that shows an encrypted or hashed copy of the value
/// differs at random, which one repetition does not rule out.
const LITERALS: [(&str, &str); 4] = [("vq", "vz"), ("kw", "kx"), ("pd", "ph"), ("tj", "tn")];

async fn fingerprint(
    http: &dyn vane_core::AuditHttp,
    request: &Request,
) -> Option<(crate::diff::Fingerprint, vane_core::http::Response)> {
    let resp = http.send(request.clone()).await.ok()?;
    Some((crate::diff::Fingerprint::of(&resp), resp))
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
            use crate::diff::{encoding_residue, payload_tokens, Baseline};
            let Some(ip) = ctx.insertion_point else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let orig = ip.original_text();
            let orig = orig.trim_matches('"').to_string();
            let orig = if orig.is_empty() {
                "1".to_string()
            } else {
                orig
            };

            // Fresh baseline: two loads of the unmodified request (plus the
            // crawl-time response) expose dynamic content.
            let mut samples = Vec::new();
            if let Some(r) = ctx.exchange.response.as_ref() {
                samples.push(crate::diff::Fingerprint::of(r));
            }
            for _ in 0..2 {
                if let Some((fp, _)) = fingerprint(ctx.http, base).await {
                    samples.push(fp);
                }
            }
            if samples.len() < 2 {
                return vec![];
            }
            let Some(baseline) = Baseline::from_samples(&samples) else {
                return vec![]; // status flaps between loads: not diffable
            };
            if baseline.reference.status >= 500 {
                return vec![];
            }

            for family in BOOL_FAMILIES {
                let mut rounds = Vec::new();
                let mut ok = true;
                let mut quiet = None;
                let mut baseline = baseline.clone();
                // Set once the page for TRUE replaces the normal page as the
                // reference: the request that loads it.
                let mut own_page: Option<Request> = None;
                for (round, (a, b)) in LITERALS.into_iter().enumerate() {
                    // The confirming round runs with all other scan traffic
                    // paused, against a baseline measured the same way: other
                    // checks changing the application's state between two
                    // loads must not look like a query condition.
                    if round == 1 {
                        let http = quiet.insert(ctx.http.quiet().await);
                        let reference = own_page.as_ref().unwrap_or(base);
                        let mut samples = Vec::new();
                        for _ in 0..2 {
                            let sample = fingerprint(http.as_ref(), reference).await;
                            samples.extend(sample.map(|(fp, _)| fp));
                        }
                        match Baseline::from_samples(&samples) {
                            Some(fresh) if samples.len() == 2 => baseline = fresh,
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    let http = quiet.as_deref().unwrap_or(ctx.http);
                    let (t_payload, f_payload) = (family.build)(&orig, a, b);
                    let mut ignore = baseline
                        .ignore_with(&payload_tokens([t_payload.as_str(), f_payload.as_str()]));
                    ignore.extend(encoding_residue());
                    let t_req = ip.build_request(base, &encode_splice(ip, &t_payload));
                    let f_req = ip.build_request(base, &encode_splice(ip, &f_payload));
                    let Some((t_fp, t_resp)) = fingerprint(http, &t_req).await else {
                        ok = false;
                        break;
                    };
                    if !baseline.equivalent(&t_fp, &ignore) {
                        // A refused or failing request says nothing.
                        if round > 0 || t_fp.status >= 400 {
                            ok = false;
                            break;
                        }
                        let again = fingerprint(http, &f_req).await;
                        let same = [t_fp.clone(), t_fp.clone()];
                        match (Baseline::from_samples(&same), again) {
                            (Some(own), Some((f, _))) if own.different(&f, &ignore) => {
                                baseline = own;
                                own_page = Some(t_req.clone());
                            }
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    let Some((f_fp, f_resp)) = fingerprint(http, &f_req).await else {
                        ok = false;
                        break;
                    };
                    if !baseline.different(&f_fp, &ignore) {
                        ok = false;
                        break;
                    }
                    // Re-load TRUE after FALSE: the split must not be an
                    // artefact of ordering or of the target changing state.
                    let Some((t2_fp, _)) = fingerprint(http, &t_req).await else {
                        ok = false;
                        break;
                    };
                    if !baseline.equivalent(&t2_fp, &ignore) {
                        ok = false;
                        break;
                    }
                    rounds.push((t_payload, f_payload, t_req, t_resp, f_req, f_resp));
                }
                if !ok || rounds.len() != LITERALS.len() {
                    continue;
                }
                if own_page.is_some() {
                    let http = quiet.as_deref().unwrap_or(ctx.http);
                    let (a, b) = LITERALS[0];
                    let (t_payload, f_payload) = (family.order)(&orig, a, b);
                    let mut ignore = baseline
                        .ignore_with(&payload_tokens([t_payload.as_str(), f_payload.as_str()]));
                    ignore.extend(encoding_residue());
                    let load = |payload: &str| {
                        let request = ip.build_request(base, &encode_splice(ip, payload));
                        async move { fingerprint(http, &request).await }
                    };
                    let holds = load(&t_payload).await;
                    let fails = load(&f_payload).await;
                    if !holds.is_some_and(|(fp, _)| baseline.equivalent(&fp, &ignore))
                        || !fails.is_some_and(|(fp, _)| baseline.different(&fp, &ignore))
                    {
                        continue;
                    }
                }
                let (t_payload, f_payload, t_req, t_resp, f_req, f_resp) = rounds.remove(0);
                let (t2, f2, ..) = &rounds[0];
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' behaves as a {} SQL boolean condition: the boolean-true payload '{}' returned {} while the boolean-false payload '{}' returned a materially different page (status {}). An independent pair ('{}' / '{}') reproduced the split with no other scan traffic running; the baseline was measured over {} fresh loads with dynamic content excluded.",
                        ip.name,
                        family.label,
                        t_payload,
                        if own_page.is_some() {
                            "a page of its own that every true condition returns"
                        } else {
                            "a page equivalent to the baseline"
                        },
                        f_payload,
                        baseline.reference.status,
                        t2,
                        f2,
                        samples.len()
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![
                    ctx.exchange.clone(),
                    HttpExchange::observed(t_req, t_resp),
                    HttpExchange::observed(f_req, f_resp),
                ];
                return vec![f];
            }
            vec![]
        })
    }
}

// ------------------------------------------------------- SQLi (time-based)
//
// A delay is only attributed to injection when it *scales with the requested
// delay*: a short-delay probe, a zero-delay control, and a long-delay probe
// must each land where the baseline jitter says they should. Single slow
// responses (network spikes, cold caches, GC pauses) cannot satisfy all three.

struct TimeTemplate {
    dbms: &'static str,
    build: fn(&str, u32) -> String,
}

const TIME_TEMPLATES: &[TimeTemplate] = &[
    TimeTemplate {
        dbms: "MySQL",
        build: |o, d| format!("{o}' AND SLEEP({d})-- -"),
    },
    TimeTemplate {
        dbms: "MySQL",
        // `x AND SLEEP(2)` alone is valid PHP too; the comparison is not.
        build: |o, d| format!("{o} AND SLEEP({d})=0"),
    },
    // Without a comment, so that it also works inside brackets and lists. The
    // result is NULL, which selects no record, whatever the statement does.
    TimeTemplate {
        dbms: "MySQL",
        build: |o, d| format!("{o}'-NULLIF((SELECT * FROM (SELECT SLEEP({d}))x),0)-'"),
    },
    TimeTemplate {
        dbms: "MySQL",
        build: |o, d| format!("{o}\"-NULLIF((SELECT * FROM (SELECT SLEEP({d}))x),0)-\""),
    },
    // In place of the value: the column to sort by, or a number where the
    // application removes AND and OR.
    TimeTemplate {
        dbms: "MySQL",
        build: |_, d| format!("NULLIF((SELECT * FROM (SELECT SLEEP({d}))x),0)"),
    },
    TimeTemplate {
        dbms: "PostgreSQL",
        build: |o, d| format!("{o}'; SELECT pg_sleep({d})-- -"),
    },
    TimeTemplate {
        dbms: "PostgreSQL",
        build: |o, d| format!("{o}'||(SELECT NULL FROM pg_sleep({d}))||'"),
    },
    TimeTemplate {
        dbms: "PostgreSQL",
        build: |o, d| format!("{o} AND 1=(SELECT 1 FROM pg_sleep({d}))"),
    },
    TimeTemplate {
        dbms: "PostgreSQL",
        build: |_, d| format!("(SELECT NULL::int FROM pg_sleep({d}))"),
    },
    TimeTemplate {
        dbms: "Microsoft SQL Server",
        build: |o, d| format!("{o}'; WAITFOR DELAY '0:0:{d}'-- -"),
    },
    TimeTemplate {
        dbms: "Microsoft SQL Server",
        build: |o, d| format!("{o}; WAITFOR DELAY '0:0:{d}'-- -"),
    },
    TimeTemplate {
        dbms: "Oracle",
        build: |o, d| format!("{o}'||DBMS_PIPE.RECEIVE_MESSAGE('vn',{d})||'"),
    },
];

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
            let orig = ip.original_text();
            let orig = orig.trim_matches('"').to_string();
            let orig = if orig.is_empty() {
                "1".to_string()
            } else {
                orig
            };

            let found =
                crate::timing::find_delay(ctx, ip, TIME_TEMPLATES, |t, d| (t.build)(&orig, d))
                    .await;
            if let Some((index, proof, timing)) = found {
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' accepted {} time-delay syntax: {}, consistent with server-side SQL execution.",
                        ip.name,
                        TIME_TEMPLATES[index].dbms,
                        proof.describe(timing)
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = proof.evidence;
                return vec![f];
            }
            vec![]
        })
    }
}

#[cfg(test)]
mod sqli_tests {
    use super::*;

    #[test]
    fn boolean_families_differ_only_in_the_comparison() {
        for fam in BOOL_FAMILIES {
            let (t, f) = (fam.build)("7", "vq", "vz");
            assert_ne!(t, f);
            assert!(t.starts_with('7') && f.starts_with('7'));
        }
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
            f.severity = Severity::Info;
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

// ------------------------------------------------------ disclosure probes

/// Whether the server gives a page like `hit` for names that cannot exist
/// either: an application that answers everything, or one whose route takes
/// any text in this position (`/level/easy` and so `/level/easy.bak`).
async fn answers_made_up_names(
    http: &dyn vane_core::AuditHttp,
    url: &url::Url,
    path: &str,
    variant: &str,
    hit: &vane_core::http::Response,
) -> bool {
    use crate::diff::{payload_tokens, Baseline, Fingerprint};
    let dir = &path[..=path.rfind('/').unwrap_or(0)];
    let suffix = &variant[path.len()..];
    let hit = Fingerprint::of(hit);
    for made_up in [format!("{path}.vaneq7"), format!("{dir}vaneq7x{suffix}")] {
        let mut control = url.clone();
        control.set_path(&made_up);
        let mut samples = Vec::new();
        for _ in 0..2 {
            let Some((fp, _)) = fingerprint(http, &Request::get(control.clone())).await else {
                break;
            };
            if fp.status != 200 {
                break;
            }
            samples.push(fp);
        }
        if samples.len() < 2 {
            continue;
        }
        let Some(baseline) = Baseline::from_samples(&samples) else {
            continue;
        };
        let ignore = baseline.ignore_with(&payload_tokens([variant, made_up.as_str()]));
        if baseline.equivalent(&hit, &ignore) {
            return true;
        }
    }
    false
}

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
                if answers_made_up_names(ctx.http, &probe_url, path, &variant, &resp).await {
                    return vec![];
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
                // The rest of a repository can be downloaded once its metadata
                // is public; an environment file is the secrets themselves.
                f.severity = match path {
                    "/.env" => Severity::High,
                    _ => Severity::Medium,
                };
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
        let (t, f) = (BOOL_FAMILIES[0].build)("1", "vq", "vz");
        assert_eq!(t, "1' AND 'vq'='vq");
        assert_eq!(f, "1' AND 'vq'='vz");
        let times: Vec<String> = TIME_TEMPLATES.iter().map(|t| (t.build)("1", 2)).collect();
        assert!(times.iter().any(|t| t.contains("SLEEP(2)")));
        assert!(times.iter().any(|t| t.contains("pg_sleep(2)")));
        assert!(times.iter().any(|t| t.contains("WAITFOR DELAY '0:0:2'")));
        // An OR would make an UPDATE or DELETE touch every record.
        assert!(times.iter().all(|t| !t.contains(" OR ")));
        // Filters that remove these words must leave one payload usable.
        assert!(times
            .iter()
            .map(|t| t.to_lowercase())
            .any(|t| t.contains("sleep(2)") && !t.contains("or") && !t.contains("and")));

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
