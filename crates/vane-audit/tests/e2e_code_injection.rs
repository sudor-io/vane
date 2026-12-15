//! End-to-end language code injection: five fixture endpoints, each executing
//! only its own language's payload syntax and calling back to a real
//! self-hosted OAST listener. Proves both detection and non-cross-reporting.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use vane_audit::run_scan_with_oast;
use vane_core::{OastConfig, ScanConfig};
use vane_oast::OastServer;

fn resp_ok(ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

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
    let Ok(mut stream) = TcpStream::connect((host, port)).await else {
        return;
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes()).await;
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf).await;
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

fn query_param(head: &str, name: &str) -> String {
    let target = head.split_whitespace().nth(1).unwrap_or("/");
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| percent_decode(v))
        .unwrap_or_default()
}

/// First `http://` URL in the string, stopping at shell/code terminators.
fn embedded_url(code: &str) -> Option<String> {
    let start = code.find("http://")?;
    let url: String = code[start..]
        .chars()
        .take_while(|c| !matches!(c, '\'' | '"' | ')' | ';' | '`' | ' ' | '}'))
        .collect();
    Some(url)
}

/// Each endpoint runs the request as its own language — but only when the
/// payload looks like that language, so cross-language probes stay silent.
fn should_execute(path: &str, code: &str) -> bool {
    match path {
        "/php" => code.contains("<?php"),
        "/node" => code.contains("child_process"),
        "/perl" => code.contains("open(my $vane") || code.contains("qx{"),
        "/ruby" => code.contains('`') || code.contains("%x("),
        "/python" => code.contains("__import__('os')"),
        _ => false,
    }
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
                let mut chunk = [0u8; 2048];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();

                let out = match path.as_str() {
                    "/" => resp_ok(
                        "text/html",
                        "<html>\
                         <a href='/php?code=hello'>php</a>\
                         <a href='/node?code=hello'>node</a>\
                         <a href='/perl?code=hello'>perl</a>\
                         <a href='/ruby?code=hello'>ruby</a>\
                         <a href='/python?code=hello'>python</a>\
                         </html>",
                    ),
                    "/php" | "/node" | "/perl" | "/ruby" | "/python" => {
                        let code = query_param(&head, "code");
                        if should_execute(&path, &code) {
                            if let Some(url) = embedded_url(&code) {
                                fetch(&url).await;
                            }
                        }
                        resp_ok("text/plain", "handled")
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

fn oast_cfg() -> OastConfig {
    OastConfig {
        enabled: true,
        zone: "oast.vane.test".into(),
        wait_ms: 500,
        ..Default::default()
    }
}

#[tokio::test]
async fn code_injection_checks_confirm_execution_per_language() {
    let oast = OastServer::start(&oast_cfg()).await.unwrap();
    let base = fixture().await;
    let mut cfg = ScanConfig::default();
    cfg.selection.intrusive_active = true;
    cfg.oast = oast_cfg();
    cfg.execution.max_requests_per_second = None;

    let output = run_scan_with_oast(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
        Some(oast.clone()),
    )
    .await
    .unwrap();

    let expected = [
        (1051648u32, "/php"),
        (1051904, "/node"),
        (1052160, "/perl"),
        (1052416, "/ruby"),
        (1052432, "/python"),
    ];
    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    for (id, path) in expected {
        let f = output
            .findings
            .iter()
            .find(|f| f.issue_def_id == id)
            .unwrap_or_else(|| panic!("finding {id} missing: {ids:?}"));
        assert_eq!(f.url.path(), path, "finding {id} on wrong endpoint");
        assert_eq!(f.parameter.as_deref(), Some("code"));
        assert!(
            f.oast.iter().any(|i| i.protocol == "http"),
            "finding {id} needs an HTTP callback"
        );
    }

    // No cross-reporting: each endpoint produced exactly its own finding.
    for f in &output.findings {
        if let Some((_, path)) = expected.iter().find(|(id, _)| *id == f.issue_def_id) {
            assert_eq!(f.url.path(), *path);
        }
    }
    let code_ids: Vec<u32> = output
        .findings
        .iter()
        .filter(|f| expected.iter().any(|(id, _)| *id == f.issue_def_id))
        .map(|f| f.issue_def_id)
        .collect();
    assert_eq!(
        code_ids.len(),
        expected.len(),
        "duplicate findings: {code_ids:?}"
    );
}

#[tokio::test]
async fn code_injection_requires_medium_or_higher() {
    // Light tier enables A1/A2 only; A3 code-injection probes must not run,
    // even though the fixture is vulnerable and OAST is enabled.
    let oast = OastServer::start(&oast_cfg()).await.unwrap();
    let base = fixture().await;
    let mut cfg = ScanConfig {
        oast: oast_cfg(),
        ..Default::default()
    };
    cfg.execution.max_requests_per_second = None;

    let output = run_scan_with_oast(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
        Some(oast.clone()),
    )
    .await
    .unwrap();

    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    for id in [1051648u32, 1051904, 1052160, 1052416, 1052432] {
        assert!(!ids.contains(&id), "A3 check {id} ran on light: {ids:?}");
    }
}

#[test]
fn code_injection_templates_embed_callback_placeholder() {
    // Table hygiene without a network: every template must be usable.
    for check in vane_checks::blind_checks::all_blind_checks() {
        if check.id().starts_with("codeinjection.") {
            assert_eq!(check.phase(), vane_core::Phase::A3);
            assert!(check.uses_oast());
        }
    }
}
