//! End-to-end declarative checks: YAML checks loaded into the runner exercise
//! response matching, marker matching, phase gating, insertion-point filters,
//! and OAST callback confirmation.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_scan_with_checks;
use vane_core::issue::Confidence;
use vane_core::{ScanConfig, Severity};

const DSL: &str = r#"
id: dsl.sqli-signature
issue_def_id: 1049088
phase: A2
confidence: firm
insertion_kinds: [param_url]
probes:
  - payload: "'"
    detail: "Single quote on '{param}' triggered the synthetic SQL error signature."
    match:
      status: [200]
      body_contains: ["VANE_SQL_SIGNATURE"]
---
id: dsl.marker-echo
issue_def_id: 9000001
phase: A2
confidence: firm
name: "Reflected marker (declarative)"
severity: medium
remediation: "Escape or reject reflected marker input."
cwe: ["CWE-74"]
skip_parameters: [q, endpoint]
probes:
  - payload: "{marker}"
    match:
      body_contains_marker: true
---
id: dsl.a3-gated
issue_def_id: 5243136
phase: A3
probes:
  - payload: "'"
    match:
      body_contains: ["VANE_SQL_SIGNATURE"]
---
id: dsl.ssrf-callback
issue_def_id: 3146256
phase: A2
confidence: certain
insertion_kinds: [param_url]
skip_parameters: [q, token]
detail: "Callback received for parameter '{param}' from the injected URL."
probes:
  - payload: "{oast}"
    match:
      oast: true
"#;

fn resp_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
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
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, port),
            Err(_) => return,
        },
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

async fn fixture() -> String {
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
                let path = target.split('?').next().unwrap_or("/");
                let param = |name: &str| -> String {
                    target
                        .split_once('?')
                        .map(|(_, q)| q)
                        .unwrap_or("")
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| percent_decode(v))
                        .unwrap_or_default()
                };
                let out = match path {
                    "/" => resp_ok(
                        "<html>\
                         <a href='/sqli?q=hello'>sqli</a>\
                         <a href='/echo?token=hello'>echo</a>\
                         <a href='/proxy?endpoint=hello'>proxy</a>\
                         </html>",
                    ),
                    "/sqli" => {
                        let q = param("q");
                        if q.contains('\'') {
                            resp_ok("<html><p>VANE_SQL_SIGNATURE: syntax failure</p></html>")
                        } else {
                            resp_ok("<html><p>ok</p></html>")
                        }
                    }
                    "/echo" => {
                        let token = param("token");
                        resp_ok(&format!("<html><p>{}</p></html>", html_escape(&token)))
                    }
                    "/proxy" => {
                        let endpoint = param("endpoint");
                        if endpoint.starts_with("http://127.0.0.1:") {
                            fetch(&endpoint).await;
                            resp_ok("<html><p>fetched</p></html>")
                        } else {
                            resp_ok("<html><p>ok</p></html>")
                        }
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

#[tokio::test]
async fn dsl_checks_match_report_and_respect_phase_gates() {
    let base = fixture().await;
    let checks = vane_dsl::load_checks(DSL).unwrap();
    assert_eq!(checks.len(), 4);
    let extra: Vec<Box<dyn vane_core::active::ActiveCheck>> =
        checks.into_iter().map(|c| Box::new(c) as _).collect();

    let mut cfg = ScanConfig::default(); // light: A1/A2 only
    cfg.oast.enabled = true;
    cfg.oast.zone = "oast.vane.test".into();
    cfg.oast.wait_ms = 800;

    let output = run_scan_with_checks(
        base.parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
        extra,
    )
    .await
    .unwrap();

    let summary: Vec<_> = output
        .findings
        .iter()
        .map(|f| {
            (
                f.issue_def_id,
                f.url.path().to_string(),
                f.parameter.clone(),
            )
        })
        .collect();

    // Response-matched check with detail template expansion.
    let sqli = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 1049088 && f.url.path() == "/sqli")
        .unwrap_or_else(|| panic!("missing dsl sqli finding: {summary:?}"));
    assert_eq!(sqli.parameter.as_deref(), Some("q"));
    assert_eq!(sqli.confidence, Confidence::Firm);
    assert!(
        sqli.detail
            .contains("Single quote on 'q' triggered the synthetic SQL error signature."),
        "detail template not expanded: {}",
        sqli.detail
    );
    assert!(sqli.evidence.len() >= 2, "injection + probe evidence");

    // Marker-matched check on the escaped echo endpoint, with metadata overrides.
    let marker = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 9000001 && f.url.path() == "/echo")
        .unwrap_or_else(|| panic!("missing dsl marker finding: {summary:?}"));
    assert_eq!(marker.parameter.as_deref(), Some("token"));
    assert_eq!(marker.confidence, Confidence::Firm);
    assert_eq!(marker.name, "Reflected marker (declarative)");
    assert_eq!(marker.severity, Severity::Medium);
    assert_eq!(
        marker.remediation,
        "Escape or reject reflected marker input."
    );
    assert!(marker.cwe.contains("CWE-74"));
    assert!(
        marker.detail.contains("vaneDsl"),
        "detail: {}",
        marker.detail
    );
    assert!(marker.evidence.len() >= 2);

    // A3 check is loaded but gated off under the light config.
    assert!(
        !output.findings.iter().any(|f| f.issue_def_id == 5243136),
        "A3 DSL check must not run under light tier: {summary:?}"
    );

    // OAST callback check.
    let oast = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 3146256 && f.url.path() == "/proxy")
        .unwrap_or_else(|| panic!("missing dsl oast finding: {summary:?}"));
    assert_eq!(oast.parameter.as_deref(), Some("endpoint"));
    assert_eq!(oast.confidence, Confidence::Certain);
    assert!(
        oast.detail
            .contains("Callback received for parameter 'endpoint'"),
        "oast detail: {}",
        oast.detail
    );
    assert!(!oast.oast.is_empty(), "oast interactions attached");
    assert!(oast.evidence.len() >= 2);
}
