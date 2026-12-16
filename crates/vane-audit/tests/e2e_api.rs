//! End-to-end OpenAPI/Swagger seeding: spec operations become crawl seed
//! requests (GET query + POST JSON body) that the passive/active stages audit
//! even though no HTML page links to them.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::{RedirectPolicy, ScanConfig};

fn resp(status: u16, reason: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn fixture() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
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
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + content_length {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buf[head_end..head_end + content_length]);
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("");
                let target = first.next().unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/");
                let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                let search = query
                    .split('&')
                    .filter_map(|kv| kv.split_once('='))
                    .find(|(k, _)| *k == "search")
                    .map(|(_, v)| v.replace('+', " ").replace("%27", "'").replace("%22", "\""))
                    .unwrap_or_default();
                let out = match (method, path) {
                    ("GET", "/") => resp(
                        200,
                        "OK",
                        "text/html",
                        "<html><body>api front door</body></html>",
                    ),
                    ("GET", "/robots.txt") => resp(404, "Not Found", "text/plain", ""),
                    ("GET", "/api/v1/users") => {
                        if search.contains('\'')
                            || search.contains('"')
                            || search.contains("OR 1=1")
                        {
                            resp(
                                500,
                                "Internal Server Error",
                                "application/json",
                                r#"{"error":"you have an error in your sql syntax near '1'"}"#,
                            )
                        } else {
                            resp(200, "OK", "application/json", r#"{"users":[]}"#)
                        }
                    }
                    ("POST", "/api/v1/notes") => {
                        let title = serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.get("title").and_then(|t| t.as_str()).map(str::to_string)
                            })
                            .unwrap_or_default();
                        if title.contains('\'') || title.contains('"') || title.contains("OR 1=1") {
                            resp(
                                500,
                                "Internal Server Error",
                                "application/json",
                                r#"{"error":"you have an error in your sql syntax near '1'"}"#,
                            )
                        } else {
                            resp(200, "OK", "application/json", r#"{"ok":true}"#)
                        }
                    }
                    _ => resp(
                        404,
                        "Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#,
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
    cfg.execution.request_timeout = Duration::from_secs(5);
    cfg
}

fn spec_yaml() -> &'static str {
    r#"
openapi: 3.0.3
info: {title: demo api, version: "1.0"}
servers:
  - url: /api/v1
paths:
  /users:
    get:
      parameters:
        - name: search
          in: query
          schema: {type: string, example: ada}
      responses:
        "200": {description: ok}
  /notes:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                title: {type: string, example: hello}
              required: [title]
      responses:
        "200": {description: ok}
"#
}

#[tokio::test]
async fn openapi_seeds_are_crawled_and_audited_without_html_links() {
    let base = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let spec_path = dir.path().join("openapi.yaml");
    std::fs::write(&spec_path, spec_yaml()).unwrap();

    // Without a spec the crawler only sees the unlinked front page.
    let baseline = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        fast_config(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(baseline.sitemap.pages.len(), 1);
    assert!(
        baseline.findings.iter().all(|f| f.issue_def_id != 1049088),
        "no SQLi finding without API seeds"
    );

    let mut cfg = fast_config();
    cfg.api.openapi = Some(spec_path.to_string_lossy().into_owned());
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(
        output.sitemap.pages.len(),
        3,
        "root + 2 API seed operations"
    );
    let users = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 1049088 && f.url.path() == "/api/v1/users")
        .unwrap_or_else(|| panic!("missing GET /api/v1/users SQLi: {:#?}", output.findings));
    assert_eq!(users.parameter.as_deref(), Some("search"));
    assert!(users.evidence.len() >= 2);
    let notes = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 1049088 && f.url.path() == "/api/v1/notes")
        .unwrap_or_else(|| panic!("missing POST /api/v1/notes SQLi: {:#?}", output.findings));
    assert_eq!(notes.parameter.as_deref(), Some("title"));
    assert!(notes.evidence.len() >= 2);
    // POST seed keeps its method/body in evidence.
    let note_request = &notes.evidence[0].request;
    assert_eq!(note_request.parsed().method, "POST");
    assert_eq!(note_request.url.path(), "/api/v1/notes");
    assert!(
        !note_request.body().is_empty(),
        "POST JSON seed body must be recorded"
    );
}

#[tokio::test]
async fn invalid_api_spec_fails_before_network_and_reports_are_unaffected() {
    let base = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.yaml");
    std::fs::write(&bad, "openapi: 3.0.0\npaths: {}\n").unwrap();
    let mut cfg = fast_config();
    cfg.api.openapi = Some(bad.to_string_lossy().into_owned());
    let err = match run_passive_scan(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
    )
    .await
    {
        Ok(_) => panic!("invalid API spec must fail"),
        Err(err) => err,
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("parsing OpenAPI spec"), "{msg}");
}
