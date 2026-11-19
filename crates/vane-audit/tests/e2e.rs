//! End-to-end: fixture vulnerable target → crawl → passive checks → findings.
//!
//! The fixture server serves a deliberately misconfigured site; the test
//! asserts the pipeline discovers pages (robots/sitemap/HTML links) and
//! raises the expected evidence-backed findings.

use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use vane_audit::run_passive_scan;
use vane_core::issue::Severity;
use vane_core::ScanConfig;

const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

/// Rewrite the declared Content-Length to the actual body size (fixtures are
/// hand-written; a stale length truncates the body at the client).
fn fix_content_length(raw: &str) -> String {
    let (head, body) = match raw.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => return raw.to_string(),
    };
    let kept: Vec<&str> = head
        .split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with("content-length:"))
        .collect();
    format!(
        "{}\r\nContent-Length: {}\r\n\r\n{}",
        kept.join("\r\n"),
        body.len(),
        body
    )
}

/// Fixture server: routes map path → raw response; loop accepts connections.
async fn fixture_server(routes: HashMap<String, &'static str>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                // Read one request head (fixture requests carry no body).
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
                    .unwrap_or("/")
                    .to_string();
                let resp: &str = routes.get(&path).copied().unwrap_or(NOT_FOUND);
                let fixed = fix_content_length(resp);
                let _ = stream.write_all(fixed.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

#[tokio::test]
async fn passive_scan_finds_issues_on_fixture() {
    let routes: HashMap<String, &'static str> = HashMap::from([
        (
            "/robots.txt".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 44\r\n\r\nUser-agent: *\nSitemap: /sitemap.xml\n",
        ),
        (
            "/sitemap.xml".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 20\r\n\r\n<urlset><url><loc>/from-sitemap</loc></url></urlset>",
        ),
        (
            "/from-sitemap".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 9\r\n\r\n<html></html>",
        ),
        // Landing page: no CSP, weak cookie, XSS filter off, links onward.
        (
            "/".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessid=abcdef0123456789\r\nX-XSS-Protection: 0\r\nContent-Length: 0\r\n\r\n<html><a href=\"/legacy?sessionid=deadbeef1234\">legacy</a><a href=\"/api/data?d=SGVsbG9Xb3JsZA==\">api</a><a href=\"/login\">login</a></html>",
        ),
        // Login: POST password form without CSRF token, autocomplete on.
        (
            "/login".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n<html><body><form method=\"post\" action=\"/login\"><input type=\"password\" name=\"pw\" autocomplete=\"on\"><input type=\"submit\"></form></body></html>",
        ),
        (
            "/api/data".to_string(),
            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        ),
        (
            "/legacy".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n<a href=\"/login\">login</a> <a href=\"http://127.0.0.1:1/outside\">ext</a>",
        ),
    ]);

    let base = fixture_server(routes).await;
    let target: url::Url = format!("{base}/").parse().unwrap();

    let cfg = ScanConfig::default();
    let cancel = CancellationToken::new();
    let output = run_passive_scan(target, cfg, cancel, |_| {}).await.unwrap();

    // Crawl coverage: sitemap-discovered page, html links, robots.
    let visited: Vec<String> = output
        .sitemap
        .pages
        .iter()
        .map(|p| p.exchange.request.url.path().to_string())
        .collect();
    assert!(
        visited.contains(&"/from-sitemap".to_string()),
        "sitemap discovery: {visited:?}"
    );
    assert!(
        visited.contains(&"/login".to_string()),
        "html link crawl: {visited:?}"
    );
    assert!(
        visited.contains(&"/legacy".to_string()),
        "query-param link crawl: {visited:?}"
    );

    // Findings by issue-definition id.
    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    let has = |id: u32| ids.contains(&id);
    assert!(has(2098441), "CSP missing: {ids:?}");
    assert!(has(5244416), "cookie HttpOnly: {ids:?}");
    assert!(has(5243392), "cookie Secure: {ids:?}");
    assert!(has(5244672), "session token in URL: {ids:?}");
    assert!(has(5245360), "XSS filter disabled: {ids:?}");
    assert!(has(5244928), "password autocomplete: {ids:?}");
    assert!(has(2098944), "CSRF missing token: {ids:?}");
    assert!(has(2098689), "CORS arbitrary origin: {ids:?}");
    assert!(has(7340544), "base64 param: {ids:?}");

    // High-severity CORS present and evidence-backed.
    let cors = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 2098689)
        .unwrap();
    assert_eq!(cors.severity, Severity::High);
    assert!(
        cors.evidence.iter().all(|e| e.response.is_some()),
        "evidence must include responses"
    );

    // Crawler stayed in scope (the off-host link must not be fetched).
    assert!(
        output.crawl_errors.is_empty(),
        "unexpected crawl errors: {:?}",
        output.crawl_errors
    );
}
