//! End-to-end tests for the expanded check corpus: passive hygiene scans
//! plus direct check execution against a live HTTP fixture (SQLi boolean/time,
//! JWT weak/unverified, CORS, HTTP PUT, disclosure, GraphQL, SSTI/SSI OAST).

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_checks::active_checks::all_active_checks;
use vane_checks::TomlCatalog;
use vane_core::active::{ActiveCheck, ActiveCheckContext, AuditHttp};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::{derive_insertion_points, OastConfig, RedirectPolicy, ScanConfig};
use vane_http::{HttpStack, SendPolicy, StackAuditHttp};
use vane_oast::OastServer;

const WEAK_JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZGEiLCJyb2xlIjoidXNlciJ9.EhhGbGwT199D9Eogv2IjkrgfO0yvPJWo1sbLoc2v6ho";

fn resp_with(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(body);
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Fixture routes for the passive scan test.
async fn passive_fixture() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    total += n;
                    if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let path = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .split('?')
                    .next()
                    .unwrap_or("/");
                let out = match path {
                    "/" => resp_with(
                        200,
                        "OK",
                        &[
                            ("Content-Type", "text/html"),
                            ("Content-Security-Policy", "default-src 'self"),
                            ("Set-Cookie", "sessionid=abcdef12345; HttpOnly; Secure"),
                            ("Set-Cookie", "__Secure-sid=abc; Path=/"),
                        ],
                        "<html><a href='/mismatch'>mismatch</a><a href='/clean'>clean</a></html>",
                    ),
                    "/mismatch" => resp_with(
                        200,
                        "OK",
                        &[("Content-Type", "text/plain")],
                        "<!doctype html><html><body>mislabeled</body></html>",
                    ),
                    "/clean" => resp_with(
                        200,
                        "OK",
                        &[
                            ("Content-Type", "text/html"),
                            (
                                "Content-Security-Policy",
                                "default-src 'self'; frame-ancestors 'none'",
                            ),
                            ("X-Frame-Options", "DENY"),
                            ("X-Content-Type-Options", "nosniff"),
                            (
                                "Set-Cookie",
                                "sessionid=abcdef; HttpOnly; Secure; SameSite=Lax",
                            ),
                            ("Set-Cookie", "__Host-sid=abc; Secure; Path=/"),
                        ],
                        "<html><body>clean page</body></html>",
                    ),
                    "/robots.txt" => resp_with(404, "Not Found", &[], ""),
                    _ => resp_with(404, "Not Found", &[], ""),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

#[tokio::test]
async fn passive_extra_checks_find_hygiene_issues_and_clean_page_stays_clean() {
    let base = passive_fixture().await;
    let mut cfg = ScanConfig {
        selection: vane_core::SelectionConfig {
            passive: true,
            light_active: false,
            medium_active: false,
            intrusive_active: false,
            selected_issues: vec![],
        },
        ..Default::default()
    };
    cfg.execution.max_requests_per_second = None;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    let expected = [
        (2098438u32, "csp malformed"),
        (8389632, "content-type incorrect"),
        (9000300, "nosniff missing"),
        (9000301, "frame protection"),
        (9000302, "cookie samesite"),
        (9000303, "cookie prefix"),
    ];
    let new_ids = [2098438u32, 8389632, 9000300, 9000301, 9000302, 9000303];
    for (id, label) in expected {
        assert!(
            output.findings.iter().any(|f| f.issue_def_id == id),
            "missing {label} ({id}): {:?}",
            output
                .findings
                .iter()
                .map(|f| f.issue_def_id)
                .collect::<Vec<_>>()
        );
    }
    let mismatch = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 8389632)
        .unwrap();
    assert_eq!(mismatch.url.path(), "/mismatch");
    let clean_findings: Vec<_> = output
        .findings
        .iter()
        .filter(|f| f.url.path() == "/clean" && new_ids.contains(&f.issue_def_id))
        .map(|f| f.issue_def_id)
        .collect();
    assert!(
        clean_findings.is_empty(),
        "clean page should not trigger new passive checks: {clean_findings:?}"
    );
}

// ------------------------------------------------------------------ live fixture

async fn fetch(url: &str) {
    let Some(rest) = url.strip_prefix("http://") else {
        return;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (authority, 80),
    };
    let Ok(mut stream) = tokio::net::TcpStream::connect((host, port)).await else {
        return;
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(req.as_bytes()).await;
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf).await;
}

fn http_url_in(text: &str) -> Option<String> {
    let start = text.find("http://")?;
    Some(
        text[start..]
            .chars()
            .take_while(|c| !matches!(c, '\'' | '"' | ')' | ' ' | '>' | ';'))
            .collect(),
    )
}

fn ssti_executes(expr: &str) -> bool {
    expr.contains("os.popen('curl ")
        || expr.contains("<%= system('curl ")
        || expr.contains("freemarker.template.utility.Execute")
        || expr.contains("$rt.exec('curl ")
        || expr.contains("|filter('system')")
}

static JITTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Seconds requested by an injected SLEEP(n) / pg_sleep(n) /
/// WAITFOR DELAY '0:0:n' / DBMS_PIPE.RECEIVE_MESSAGE(…, n) expression.
fn injected_sleep_seconds(v: &str) -> Option<u64> {
    let lower = v.to_ascii_lowercase();
    for marker in ["sleep(", "pg_sleep(", "receive_message('vn',"] {
        if let Some(i) = lower.find(marker) {
            let digits: String = lower[i + marker.len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            return digits.parse().ok();
        }
    }
    if let Some(i) = lower.find("waitfor delay '0:0:") {
        let digits: String = lower[i + 19..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        return digits.parse().ok();
    }
    None
}

/// Evaluate the trailing `AND lhs=rhs` of an injected value the way a SQL
/// engine would (quotes, parentheses, and `-- ` comments stripped).
fn sql_condition_holds(id: &str) -> bool {
    let Some(i) = id.find(" AND ") else {
        return true;
    };
    let cond = id[i + 5..].split("--").next().unwrap_or("");
    let clean = |s: &str| {
        s.trim()
            .trim_matches(|c| c == '\'' || c == '"' || c == '(' || c == ')')
            .to_string()
    };
    match cond.split_once('=') {
        Some((l, r)) => clean(l) == clean(r),
        None => true,
    }
}

async fn active_fixture() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let head_end = loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut lines = head.split("\r\n");
                let mut req_line = lines.next().unwrap_or("").split_whitespace();
                let method = req_line.next().unwrap_or("GET").to_string();
                let target = req_line.next().unwrap_or("/").to_string();
                let path = target.split('?').next().unwrap_or("/").to_string();
                let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                    }
                }
                let content_length = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = buf[head_end..].to_vec();
                while body.len() < content_length {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(content_length);
                let body_text = String::from_utf8_lossy(&body).to_string();
                let param = |name: &str| -> String {
                    query
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| percent_decode(v))
                        .unwrap_or_default()
                };
                let origin = headers.get("origin").cloned().unwrap_or_default();

                if path == "/sqli-time" {
                    if let Some(secs) = injected_sleep_seconds(&param("id")) {
                        tokio::time::sleep(Duration::from_secs(secs)).await;
                    }
                }
                if path == "/slow-jitter" {
                    // Not injectable: one slow response every few requests.
                    let n = JITTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n % 4 == 3 {
                        tokio::time::sleep(Duration::from_millis(2_500)).await;
                    }
                }

                let out = match path.as_str() {
                    "/sqli-bool" => {
                        // Emulates `SELECT … WHERE id = '<id>'`: the trailing
                        // `AND x=y` condition filters the single row. The page
                        // carries a fresh CSRF token and timestamp on every
                        // load, like a real application.
                        let id = param("id");
                        let rows = if sql_condition_holds(&id) {
                            "<tr><td>1</td><td>alice</td><td>admin</td></tr>"
                        } else {
                            ""
                        };
                        let nonce = JITTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        resp_with(
                            200,
                            "OK",
                            &[("Content-Type", "text/html")],
                            &format!(
                                "<html><form><input type=hidden name=csrf value=a{nonce:08x}f></form><table>{rows}</table><p>rendered at 17000{nonce:05}</p></html>"
                            ),
                        )
                    }
                    "/dynamic-safe" => {
                        // Not injectable, highly dynamic page: must not be
                        // reported by any differential check.
                        let nonce = JITTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        resp_with(
                            200,
                            "OK",
                            &[("Content-Type", "text/html")],
                            &format!(
                                "<html><input name=csrf value=b{nonce:012x}><p>visitor {nonce}</p><p>ad slot {}</p></html>",
                                if nonce.is_multiple_of(2) { "shoes" } else { "hats" }
                            ),
                        )
                    }
                    "/slow-jitter" => resp_with(200, "OK", &[("Content-Type", "text/plain")], "ok"),
                    "/sqli-reflect" => {
                        let id = param("id");
                        resp_with(
                            200,
                            "OK",
                            &[("Content-Type", "text/plain")],
                            &format!("you searched: {id}"),
                        )
                    }
                    "/sqli-time" => resp_with(200, "OK", &[("Content-Type", "text/plain")], "ok"),
                    "/jwt" => resp_with(200, "OK", &[("Content-Type", "text/plain")], "ok"),
                    // Reads the claims and never looks at the signature.
                    "/jwt-unverified" => {
                        let body = match param("t").starts_with("eyJ") {
                            true => "your orders: three books",
                            false => "please log in first",
                        };
                        resp_with(200, "OK", &[("Content-Type", "text/plain")], body)
                    }
                    "/cors-any" => {
                        if origin == "https://vane-cors-probe.invalid" {
                            resp_with(
                                200,
                                "OK",
                                &[
                                    ("Content-Type", "application/json"),
                                    ("Access-Control-Allow-Origin", &origin),
                                    ("Access-Control-Allow-Credentials", "true"),
                                ],
                                "{}",
                            )
                        } else {
                            resp_with(200, "OK", &[("Content-Type", "application/json")], "{}")
                        }
                    }
                    "/cors-null" => {
                        if origin == "null" {
                            resp_with(
                                200,
                                "OK",
                                &[
                                    ("Content-Type", "application/json"),
                                    ("Access-Control-Allow-Origin", "null"),
                                    ("Access-Control-Allow-Credentials", "true"),
                                ],
                                "{}",
                            )
                        } else {
                            resp_with(200, "OK", &[("Content-Type", "application/json")], "{}")
                        }
                    }
                    "/put" => {
                        if method == "OPTIONS" {
                            resp_with(200, "OK", &[("Allow", "GET, PUT")], "")
                        } else {
                            resp_with(200, "OK", &[("Content-Type", "text/plain")], "ok")
                        }
                    }
                    "/no-put" => {
                        if method == "OPTIONS" {
                            resp_with(200, "OK", &[("Allow", "GET")], "")
                        } else {
                            resp_with(200, "OK", &[("Content-Type", "text/plain")], "ok")
                        }
                    }
                    "/app.js" => resp_with(
                        200,
                        "OK",
                        &[("Content-Type", "application/javascript")],
                        "console.log('ok');",
                    ),
                    "/app.js.bak" => resp_with(
                        200,
                        "OK",
                        &[("Content-Type", "text/plain")],
                        "const API_KEY = 'secret';",
                    ),
                    "/.env" => resp_with(
                        200,
                        "OK",
                        &[("Content-Type", "text/plain")],
                        "DB_PASSWORD=hunter2\n",
                    ),
                    "/graphql" => {
                        if method == "POST" && body_text.contains("__schema") {
                            resp_with(
                                200,
                                "OK",
                                &[("Content-Type", "application/json")],
                                r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}"#,
                            )
                        } else if method == "POST" && body_text.contains("vaneUnknownField") {
                            resp_with(
                                200,
                                "OK",
                                &[("Content-Type", "application/json")],
                                r#"{"errors":[{"message":"Cannot query field 'vaneUnknownField'. Did you mean 'user'?"}]}"#,
                            )
                        } else {
                            resp_with(
                                200,
                                "OK",
                                &[("Content-Type", "application/json")],
                                r#"{"data":{}}"#,
                            )
                        }
                    }
                    "/ssti" => {
                        let expr = param("expr");
                        if ssti_executes(&expr) {
                            if let Some(url) = http_url_in(&expr) {
                                fetch(&url).await;
                            }
                        }
                        resp_with(200, "OK", &[("Content-Type", "text/plain")], "handled")
                    }
                    "/ssi" => {
                        let expr = param("expr");
                        if (expr.contains("<!--#exec") || expr.contains("<!--#include"))
                            && http_url_in(&expr).is_some()
                        {
                            if let Some(url) = http_url_in(&expr) {
                                fetch(&url).await;
                            }
                        }
                        resp_with(200, "OK", &[("Content-Type", "text/plain")], "handled")
                    }
                    _ => resp_with(
                        200,
                        "OK",
                        &[("Content-Type", "text/html")],
                        "<html>root</html>",
                    ),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

fn fast_config() -> ScanConfig {
    let mut cfg = ScanConfig::default();
    cfg.execution.max_requests_per_second = None;
    cfg.execution.redirect = RedirectPolicy::Never;
    cfg
}

async fn exchange_for(stack: &HttpStack, policy: &SendPolicy, url: String) -> HttpExchange {
    let req = Request::get(url.parse().unwrap());
    let resp = stack.send(req.clone(), policy).await.unwrap();
    HttpExchange::observed(req, resp)
}

fn find_check(id: &str) -> Box<dyn ActiveCheck> {
    all_active_checks()
        .into_iter()
        .find(|c| c.id() == id)
        .unwrap_or_else(|| panic!("check {id} not registered"))
}

async fn run_request_check(
    check_id: &str,
    exchange: &HttpExchange,
    cfg: &ScanConfig,
    audit_http: &StackAuditHttp<'_>,
    oast: Option<&OastServer>,
) -> Vec<vane_core::Finding> {
    let catalog = TomlCatalog::embedded();
    let ips = derive_insertion_points(&exchange.request, &cfg.insertion_points);
    let check = find_check(check_id);
    let ctx = ActiveCheckContext {
        exchange,
        insertion_point: None,
        insertion_points: &ips,
        catalog: &catalog,
        http: audit_http,
        oast: oast.map(|o| o as &dyn vane_core::oast::Oast),
        stored: None,
    };
    check.run(&ctx).await
}

async fn run_ip_check(
    check_id: &str,
    exchange: &HttpExchange,
    cfg: &ScanConfig,
    audit_http: &StackAuditHttp<'_>,
    param: &str,
) -> Vec<vane_core::Finding> {
    let catalog = TomlCatalog::embedded();
    let ips = derive_insertion_points(&exchange.request, &cfg.insertion_points);
    let ip = ips
        .iter()
        .find(|ip| ip.name == param && ip.kind == vane_core::InsertionKind::ParamUrl)
        .unwrap_or_else(|| panic!("missing param_url {param}"));
    let check = find_check(check_id);
    let ctx = ActiveCheckContext {
        exchange,
        insertion_point: Some(ip),
        insertion_points: &ips,
        catalog: &catalog,
        http: audit_http,
        oast: None,
        stored: None,
    };
    check.run(&ctx).await
}

#[tokio::test]
async fn sqli_boolean_and_time_checks_work_against_live_fixture() {
    let base = active_fixture().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());

    let ex = exchange_for(&stack, &policy, format!("{base}/sqli-bool?id=1")).await;
    let findings = run_ip_check("sqli.boolean", &ex, &cfg, &audit_http, "id").await;
    assert_eq!(findings.len(), 1, "expected boolean SQLi finding");
    assert_eq!(findings[0].issue_def_id, 1049088);
    assert_eq!(findings[0].parameter.as_deref(), Some("id"));
    assert!(
        findings[0].detail.contains("boolean-true"),
        "{}",
        findings[0].detail
    );
    assert_eq!(findings[0].evidence.len(), 3);

    let reflect = exchange_for(&stack, &policy, format!("{base}/sqli-reflect?id=hello")).await;
    let findings = run_ip_check("sqli.boolean", &reflect, &cfg, &audit_http, "id").await;
    assert!(
        findings.is_empty(),
        "reflected payloads must not look like boolean SQLi"
    );

    let timed = exchange_for(&stack, &policy, format!("{base}/sqli-time?id=1")).await;
    let findings = run_ip_check("sqli.time", &timed, &cfg, &audit_http, "id").await;
    assert_eq!(findings.len(), 1, "expected time-based SQLi finding");
    assert!(
        findings[0].detail.contains("time-delay"),
        "{}",
        findings[0].detail
    );
    // Baseline, short delay, zero-delay control, long delay.
    assert_eq!(findings[0].evidence.len(), 4);

    // Negative controls: a highly dynamic page is not boolean-injectable, and
    // an endpoint with random slow responses is not time-injectable.
    let dynamic = exchange_for(&stack, &policy, format!("{base}/dynamic-safe?id=1")).await;
    let findings = run_ip_check("sqli.boolean", &dynamic, &cfg, &audit_http, "id").await;
    assert!(findings.is_empty(), "dynamic page flagged: {findings:?}");
    let jitter = exchange_for(&stack, &policy, format!("{base}/slow-jitter?id=1")).await;
    let findings = run_ip_check("sqli.time", &jitter, &cfg, &audit_http, "id").await;
    assert!(findings.is_empty(), "jittery page flagged: {findings:?}");
}

#[tokio::test]
async fn jwt_checks_detect_weak_hmac_and_unverified_signature() {
    let base = active_fixture().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());

    let ex = exchange_for(&stack, &policy, format!("{base}/jwt?t={WEAK_JWT}")).await;
    let findings = run_request_check("jwt.weak_hmac", &ex, &cfg, &audit_http, None).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].issue_def_id, 2099459);
    assert!(
        findings[0].detail.contains("secret"),
        "{}",
        findings[0].detail
    );
    assert_eq!(
        findings[0].confidence,
        vane_core::issue::Confidence::Certain
    );

    let ex = exchange_for(
        &stack,
        &policy,
        format!("{base}/jwt-unverified?t={WEAK_JWT}"),
    )
    .await;
    let findings = run_request_check("jwt.unverified", &ex, &cfg, &audit_http, None).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].issue_def_id, 9000304);
    assert!(
        findings[0].detail.contains("invalid signature"),
        "{}",
        findings[0].detail
    );
    assert_eq!(findings[0].evidence.len(), 3);

    // A page that is the same for everybody proves nothing.
    let ex = exchange_for(&stack, &policy, format!("{base}/jwt?t={WEAK_JWT}")).await;
    let findings = run_request_check("jwt.unverified", &ex, &cfg, &audit_http, None).await;
    assert!(findings.is_empty(), "{findings:?}");
}

/// `/stored`: a cache keeps the user's page under any address ending in .css.
/// `/live`: such an address is answered anew each time, in similar words.
/// `/header`: stored too, open to everybody, but a header changes it.
async fn caching_site() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut kept: HashMap<String, String> = HashMap::new();
        let mut number = 1000;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split(' ').nth(1).unwrap_or("/").to_string();
            number += 1;
            let known = head.contains("session=1");
            let body = match kept.get(&target) {
                Some(page) if !target.starts_with("/live") => page.clone(),
                _ if target.starts_with("/header") => {
                    let own = head.to_lowercase().contains("x-forwarded-host");
                    format!(
                        "scripts come from {}",
                        if own { "here" } else { "elsewhere, far away" }
                    )
                }
                None if !known => "please log in".to_string(),
                _ => format!("welcome back, your ticket is {number}"),
            };
            if known && target.ends_with(".css") {
                kept.insert(target, body.clone());
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    base
}

#[tokio::test]
async fn cache_deception_needs_the_stored_page_itself() {
    let base = caching_site().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());
    for (path, expected) in [("/stored", 1), ("/live", 0), ("/header", 0)] {
        let url: url::Url = format!("{base}{path}").parse().unwrap();
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nCookie: session=1\r\nX-Forwarded-Host: a\r\n\r\n",
            url.authority()
        );
        let request = Request::from_raw(url, Bytes::from(raw.into_bytes()));
        let response = stack.send(request.clone(), &policy).await.unwrap();
        let ex = HttpExchange::observed(request, response);
        let found = run_request_check("cache.deception", &ex, &cfg, &audit_http, None).await;
        assert_eq!(found.len(), expected, "{path}: {found:?}");
    }
}

/// A cache that tells pages apart by path and the parameter `banner` only, in
/// front of pages that build addresses from `X-Forwarded-Host`.
async fn poisonable_site() -> (String, Arc<Mutex<HashMap<String, String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let kept: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    let shared = kept.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let url: url::Url = format!("http://t{}", head.split(' ').nth(1).unwrap_or("/"))
                .parse()
                .unwrap();
            let banner = url.query_pairs().find(|(n, _)| n == "banner");
            let key = format!("{}|{}", url.path(), banner.map(|b| b.1).unwrap_or_default());
            let host = head
                .lines()
                .find_map(|l| {
                    l.to_lowercase()
                        .strip_prefix("x-forwarded-host: ")
                        .map(String::from)
                })
                .unwrap_or_else(|| "cdn.example".into());
            let (state, body) = match shared.lock().unwrap().entry(key) {
                Entry::Occupied(page) => ("HIT", page.get().clone()),
                Entry::Vacant(place) => (
                    "MISS",
                    place.insert(format!("<script src=//{host}/a.js>")).clone(),
                ),
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nX-Cache-Status: {state}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (base, kept)
}

#[tokio::test]
async fn cache_poisoning_is_tested_where_no_visitor_gets_the_probe() {
    let (base, kept) = poisonable_site().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());
    // Only the first address has a part the cache looks at.
    for (path, expected) in [("/a?size=2&banner=x", 1), ("/b?size=2", 0), ("/c", 0)] {
        let ex = exchange_for(&stack, &policy, format!("{base}{path}")).await;
        // Forget the page, so that the first answer is not a stored one.
        kept.lock().unwrap().clear();
        let found = run_request_check("cache.poisoning", &ex, &cfg, &audit_http, None).await;
        assert_eq!(found.len(), expected, "{path}: {found:?}");
        let kept = kept.lock().unwrap();
        for visited in ["/a|x", "/b|", "/c|"] {
            let page = kept.get(visited).map(String::as_str).unwrap_or("");
            assert!(!page.contains(".test"), "{path}: visitors get {page}");
        }
    }
}

struct FakeCorsHttp;

impl AuditHttp for FakeCorsHttp {
    fn send<'a>(
        &'a self,
        request: Request,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Response>> + Send + 'a>>
    {
        let origin = request.header("origin").unwrap_or("").to_string();
        Box::pin(async move {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 0\r\n\r\n"
            );
            Ok(Response::from_raw(
                Bytes::from(raw.into_bytes()),
                ResponseMeta::unmeasured(),
            ))
        })
    }
}

#[tokio::test]
async fn cors_probes_http_put_and_subdomain_check() {
    let base = active_fixture().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());

    let ex = exchange_for(&stack, &policy, format!("{base}/cors-any")).await;
    let f = run_request_check("cors.origin_probe", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 2098689);
    assert!(f[0].detail.contains("vane-cors-probe.invalid"));

    let ex = exchange_for(&stack, &policy, format!("{base}/cors-null")).await;
    let f = run_request_check("cors.null_origin", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 9000306);
    assert!(f[0].detail.contains("null"));

    // Subdomain check is exercised with a synthetic AuditHttp so the hostname
    // does not need DNS resolution.
    let url: url::Url = "http://app.example.test/cors-sub".parse().unwrap();
    let exchange = HttpExchange::observed(
        Request::get(url.clone()),
        Response::from_raw(
            Bytes::from_static(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            ResponseMeta::unmeasured(),
        ),
    );
    let catalog = TomlCatalog::embedded();
    let check = find_check("cors.subdomain_origin");
    let ctx = ActiveCheckContext {
        exchange: &exchange,
        insertion_point: None,
        insertion_points: &[],
        catalog: &catalog,
        http: &FakeCorsHttp,
        oast: None,
        stored: None,
    };
    let f = check.run(&ctx).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 9000305);
    assert!(
        f[0].detail.contains("vane-cors-probe.example.test"),
        "{}",
        f[0].detail
    );

    let ip_url: url::Url = "http://127.0.0.1/cors-sub".parse().unwrap();
    let ip_exchange = HttpExchange::observed(
        Request::get(ip_url),
        Response::from_raw(
            Bytes::from_static(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            ResponseMeta::unmeasured(),
        ),
    );
    let ctx = ActiveCheckContext {
        exchange: &ip_exchange,
        insertion_point: None,
        insertion_points: &[],
        catalog: &catalog,
        http: &FakeCorsHttp,
        oast: None,
        stored: None,
    };
    assert!(check.run(&ctx).await.is_empty(), "IP hosts are skipped");

    let ex = exchange_for(&stack, &policy, format!("{base}/put")).await;
    let f = run_request_check("config.http_put", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 9000307);
    assert!(f[0].detail.contains("PUT"));

    let ex = exchange_for(&stack, &policy, format!("{base}/no-put")).await;
    let f = run_request_check("config.http_put", &ex, &cfg, &audit_http, None).await;
    assert!(f.is_empty());
}

#[tokio::test]
async fn disclosure_and_graphql_checks_find_planted_files_and_schema() {
    let base = active_fixture().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());

    let ex = exchange_for(&stack, &policy, format!("{base}/app.js")).await;
    let f = run_request_check("disclosure.backup", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 9000308);
    assert_eq!(f[0].url.path(), "/app.js.bak");
    assert_eq!(f[0].evidence.len(), 2);

    let ex = exchange_for(&stack, &policy, format!("{base}/")).await;
    let f = run_request_check("disclosure.source", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].issue_def_id, 9000309);
    assert_eq!(f[0].url.path(), "/.env");

    let ex = exchange_for(&stack, &policy, format!("{base}/graphql")).await;
    let f = run_request_check("graphql.introspection", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 9000310);
    let f = run_request_check("graphql.suggestions", &ex, &cfg, &audit_http, None).await;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].issue_def_id, 9000311);
}

#[tokio::test]
async fn ssti_and_ssi_oast_checks_confirm_template_execution() {
    let oast_cfg = OastConfig {
        enabled: true,
        zone: "oast.vane.test".into(),
        wait_ms: 150,
        ..Default::default()
    };
    let oast = OastServer::start(&oast_cfg).await.unwrap();
    let base = active_fixture().await;
    let cfg = fast_config();
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let audit_http = StackAuditHttp::new(&stack, policy.clone());

    let ex = exchange_for(&stack, &policy, format!("{base}/ssti?expr=hello")).await;
    let f = run_request_check("ssti.oast", &ex, &cfg, &audit_http, Some(&oast)).await;
    assert_eq!(f.len(), 1, "expected ssti.oast finding");
    assert_eq!(f[0].issue_def_id, 1052800);
    assert!(
        f[0].oast.iter().any(|i| i.protocol == "http"),
        "{:?}",
        f[0].oast
    );
    assert_eq!(f[0].parameter.as_deref(), Some("expr"));

    let ex = exchange_for(&stack, &policy, format!("{base}/ssi?expr=hello")).await;
    let f = run_request_check("ssi.oast", &ex, &cfg, &audit_http, Some(&oast)).await;
    assert_eq!(f.len(), 1, "expected ssi.oast finding");
    assert_eq!(f[0].issue_def_id, 9000312);
    assert!(
        f[0].oast.iter().any(|i| i.protocol == "http"),
        "{:?}",
        f[0].oast
    );
}
