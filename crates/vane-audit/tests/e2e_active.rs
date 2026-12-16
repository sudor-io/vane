//! End-to-end active scan: fixture target with planted active vulnerabilities
//! (reflected XSS, error-based SQLi, path traversal, open redirect, JWT none)
//! plus the preset activation matrix (light vs intrusive change behavior).

use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use vane_audit::run_passive_scan;
use vane_core::{Phase, ScanConfig};

const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

fn resp_ok(ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn redirect(loc: &str) -> String {
    format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n")
}

/// Percent-decode + '+'→space, like a real server's query parsing.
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

/// Fixture server with an in-memory HTML index page linking to vuln endpoints.
async fn vuln_server() -> String {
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
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();
                let query = target
                    .split_once('?')
                    .map(|(_, q)| q.to_string())
                    .unwrap_or_default();

                let params: HashMap<String, String> = query
                    .split('&')
                    .filter_map(|kv| {
                        kv.split_once('=')
                            .map(|(k, v)| (k.to_string(), percent_decode(v)))
                    })
                    .collect();
                let get = |k: &str| params.get(k).cloned().unwrap_or_default();

                let out: String = match path.as_str() {
                    "/" => resp_ok(
                        "text/html",
                        "<html><a href='/xss?name=friend'>xss</a><a href='/sqli?id=1'>sqli</a><a href='/file?doc=readme.txt'>file</a><a href='/go?next=/home'>redirect</a><a href='/jwt'>jwt</a></html>",
                    ),
                    "/xss" => resp_ok("text/html", &format!("<html><body>Hello {}!</body></html>", get("name"))),
                    "/sqli" => {
                        let id = get("id");
                        if id.contains('\'') || id.contains("1 OR") {
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nContent-Length: 71\r\n\r\n<html>Database error: you have an error in your SQL syntax near '1'</html>".to_string()
                        } else {
                            resp_ok("text/html", "<html>row 1</html>")
                        }
                    }
                    "/file" => {
                        let doc = get("doc");
                        if doc.contains("../") {
                            resp_ok("text/plain", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
                        } else {
                            resp_ok("text/plain", "file contents here")
                        }
                    }
                    "/go" => {
                        let next = get("next");
                        if next.starts_with("http://") || next.starts_with("https://") {
                            redirect(&next)
                        } else {
                            redirect("/home")
                        }
                    }
                    "/jwt" => {
                        // Token from ?t=; accept alg=none variants (no 401).
                        let token = get("t");
                        if token.contains(".x") && token.starts_with("eyJhbGciOiJub25lI") {
                            resp_ok("application/json", "{\"user\":\"ada\",\"role\":\"admin\"}")
                        } else {
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_string()
                        }
                    }
                    _ => NOT_FOUND.to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

/// Lightweight HTTP GET for the JWT check's forged-token probe: reuse vane-http.
async fn http_get(stack: &vane_http::HttpStack, url: &str) -> u16 {
    use vane_core::http::Request;
    let policy = vane_http::SendPolicy::from_config(&ScanConfig::default());
    let req = Request::get(url.parse().unwrap());
    stack
        .send(req, &policy)
        .await
        .map(|r| r.status())
        .unwrap_or(0)
}

#[tokio::test]
async fn active_scan_finds_planted_vulnerabilities() {
    let base = vuln_server().await;

    // Config: default (light) already enables A1+A2 where these checks live.
    let cfg = ScanConfig::default();
    let cancel = CancellationToken::new();
    let progress: std::sync::Mutex<Vec<String>> = Default::default();
    let output = run_passive_scan(format!("{base}/").parse().unwrap(), cfg, cancel, |m| {
        progress.lock().unwrap().push(m);
    })
    .await
    .unwrap();

    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    let has = |id: u32| ids.contains(&id);
    assert!(has(2097920), "reflected XSS: {ids:?}");
    assert!(has(1049088), "error SQLi: {ids:?}");
    assert!(has(1049344), "path traversal: {ids:?}");
    assert!(has(5243136), "open redirect: {ids:?}");

    // Evidence quality: active findings carry their probe exchange.
    let xss = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 2097920)
        .unwrap();
    assert!(xss.evidence.len() >= 2, "XSS finding needs probe evidence");
    assert_eq!(xss.parameter.as_deref(), Some("name"));

    // JWT check (Request scope) — verify the fixture accepts alg=none directly.
    let stack = vane_http::HttpStack::new(&ScanConfig::default()).unwrap();
    // forged: header {"alg":"none"} . payload {} . empty-ish sig → path expects ".x"
    use base64::Engine;
    let b64 = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    let forged = format!("{}.{}.x", b64(r#"{"alg":"none"}"#), b64("{}"));
    let status = http_get(&stack, &format!("{base}/jwt?t={forged}")).await;
    assert_eq!(status, 200, "fixture should accept alg=none token");
    // and reject the standard signed form (sanity for the fixture)
    let status2 = http_get(&stack, &format!("{base}/jwt?t=abc.def.ghi")).await;
    assert_eq!(status2, 401);
}

#[tokio::test]
async fn preset_activation_matrix_controls_checks() {
    // Passive-only preset must not enable any active phase.
    let passive = vane_core::ScanConfig {
        selection: vane_core::SelectionConfig {
            passive: true,
            light_active: false,
            medium_active: false,
            intrusive_active: false,
            selected_issues: vec![],
        },
        ..Default::default()
    };
    let phases = Phase::enabled_phases(&passive);
    assert!(phases.iter().all(|p| p.is_passive()));

    // Intrusive preset must include every active check's phase.
    let intrusive = vane_core::ScanConfig {
        selection: vane_core::SelectionConfig {
            passive: true,
            light_active: true,
            medium_active: true,
            intrusive_active: true,
            selected_issues: vec![],
        },
        ..Default::default()
    };
    let phases = Phase::enabled_phases(&intrusive);
    for check in vane_checks::active_checks::all_active_checks() {
        assert!(
            phases.contains(&check.phase()),
            "intrusive preset must enable {} (phase {:?})",
            check.id(),
            check.phase()
        );
    }

    // End-to-end: passive-only scan must NOT produce active findings.
    let base = vuln_server().await;
    let cancel = CancellationToken::new();
    let output = run_passive_scan(format!("{base}/").parse().unwrap(), passive, cancel, |_| {})
        .await
        .unwrap();
    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    assert!(
        !ids.contains(&2097920),
        "no XSS under passive-only: {ids:?}"
    );
    assert!(
        !ids.contains(&1049088),
        "no SQLi under passive-only: {ids:?}"
    );
}
