//! End-to-end Nuclei HTTP template compatibility tests: variables/payloads,
//! raw requests + helpers, matchers (status/word/regex/dsl/part), regex
//! extractors feeding later requests, interactsh OAST callbacks, phase gating,
//! and coexistence with Vane's native YAML DSL checks.

use std::collections::HashMap;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_scan_with_checks;
use vane_core::active::ActiveCheck;
use vane_core::ScanConfig;
use vane_dsl::nuclei::{load_nuclei_templates, NUCLEI_ISSUE_ID_BASE};

fn resp(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
                let first = lines.next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/").to_string();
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
                let param = |name: &str| -> String {
                    query
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| percent_decode(v))
                        .unwrap_or_default()
                };
                let out = match path.as_str() {
                    "/" => resp(200, "OK", "<html><body>nuclei fixture</body></html>"),
                    "/search" => {
                        let q = param("q");
                        if q.contains('\'') {
                            resp(200, "OK", "<html>VANE_SQL_SIGNATURE: syntax error</html>")
                        } else {
                            resp(200, "OK", "<html>ok</html>")
                        }
                    }
                    "/echo" => {
                        let hdr = headers.get("x-vane-test").map(String::as_str).unwrap_or("");
                        let body = if hdr.eq_ignore_ascii_case("YES") {
                            "hdr=YES"
                        } else {
                            "hdr=no"
                        };
                        resp(200, "OK", body)
                    }
                    "/token" => resp(200, "OK", "token=abc123\n"),
                    "/submit" => {
                        let token = param("token");
                        if token == "abc123" {
                            resp(200, "OK", "accepted")
                        } else {
                            resp(200, "OK", "denied")
                        }
                    }
                    "/phase" => resp(200, "OK", "phase-matched"),
                    "/reflect" => {
                        let q = param("q");
                        resp(200, "OK", &format!("<html><p>{q}</p></html>"))
                    }
                    "/proxy" => {
                        let endpoint = param("endpoint");
                        if endpoint.starts_with("http://127.0.0.1:") {
                            fetch(&endpoint).await;
                            resp(200, "OK", "fetched")
                        } else {
                            resp(200, "OK", "no-fetch")
                        }
                    }
                    _ => resp(404, "Not Found", ""),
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
    cfg
}

async fn run_template(yaml: &str, target: &str, cfg: ScanConfig) -> Vec<vane_core::Finding> {
    let checks = load_nuclei_templates(yaml).unwrap();
    let extra: Vec<Box<dyn ActiveCheck>> = checks.into_iter().map(|c| Box::new(c) as _).collect();
    run_scan_with_checks(
        target.parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
        extra,
    )
    .await
    .unwrap()
    .findings
}

const SQLI_TEMPLATE: &str = r#"
id: basic-sqli-signature
info:
  name: Basic SQL signature check
  severity: high
  description: Matches the synthetic SQL error marker.
  classification:
    cwe-id: CWE-89
variables:
  marker: VANE_SQL_SIGNATURE
http:
  - method: GET
    path:
      - "{{BaseURL}}/search?q={{payload}}"
    payloads:
      payload:
        - hello
        - "'"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words:
          - "{{marker}}"
        part: body
"#;

#[tokio::test]
async fn nuclei_template_variables_payloads_and_matchers_work_end_to_end() {
    let base = fixture().await;
    let findings = run_template(SQLI_TEMPLATE, &format!("{base}/"), fast_config()).await;
    let matching: Vec<_> = findings
        .iter()
        .filter(|f| f.name == "Basic SQL signature check")
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "expected one Nuclei finding: {matching:?}"
    );
    let f = matching[0];
    assert!(f.issue_def_id >= NUCLEI_ISSUE_ID_BASE);
    assert_eq!(f.severity, vane_core::Severity::High);
    assert!(f.detail.contains("Nuclei template 'basic-sqli-signature'"));
    assert!(f.detail.contains("Matches the synthetic SQL error marker"));
    assert!(f.cwe.contains("CWE-89"));
    assert_eq!(f.evidence.len(), 1);
    let ex = &f.evidence[0];
    assert!(ex
        .response
        .as_ref()
        .unwrap()
        .body_contains(b"VANE_SQL_SIGNATURE"));
    let raw_req = String::from_utf8_lossy(ex.request.raw());
    assert!(raw_req.contains("/search?q="), "{raw_req}");
    assert!(f.url.path().starts_with("/search"), "{}", f.url);
}

#[tokio::test]
async fn raw_requests_helpers_extractors_and_multiblock_chain() {
    let base = fixture().await;
    let raw_template = r#"
id: raw-header-check
info:
  name: Raw header check
  severity: medium
http:
  - raw:
      - |
        GET /echo?token={{word}} HTTP/1.1
        Host: {{Hostname}}
        X-Vane-Test: {{to_upper('yes')}}
    payloads:
      word: [hello]
    matchers:
      - type: word
        words: ["hdr=YES"]
"#;
    let findings = run_template(raw_template, &format!("{base}/"), fast_config()).await;
    let f = findings
        .iter()
        .find(|f| f.name == "Raw header check")
        .unwrap_or_else(|| panic!("missing raw template finding"));
    assert_eq!(f.severity, vane_core::Severity::Medium);
    let raw_req = String::from_utf8_lossy(f.evidence[0].request.raw());
    assert!(raw_req.contains("X-Vane-Test: YES"), "{raw_req}");

    let extractor_template = r#"
id: extractor-chain
info:
  name: Extractor chain
  severity: low
http:
  - path:
      - "{{BaseURL}}/token"
    extractors:
      - type: regex
        name: csrf
        part: body
        group: 1
        regex:
          - "token=([a-z0-9]+)"
  - path:
      - "{{BaseURL}}/submit?token={{csrf}}"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["accepted"]
"#;
    let findings = run_template(extractor_template, &format!("{base}/"), fast_config()).await;
    let f = findings
        .iter()
        .find(|f| f.name == "Extractor chain")
        .unwrap_or_else(|| panic!("missing extractor chain finding"));
    assert_eq!(f.url.path(), "/submit");
    assert!(f.url.query().unwrap_or("").contains("token=abc123"));
    assert_eq!(f.confidence, vane_core::issue::Confidence::Firm);
}

#[tokio::test]
async fn interactsh_oast_template_and_phase_gating() {
    let base = fixture().await;
    let oast_template = r#"
id: oast-proxy
info:
  name: OAST proxy fetch
  severity: high
http:
  - path:
      - "{{BaseURL}}/proxy?endpoint={{interactsh-url}}"
    matchers:
      - type: dsl
        dsl:
          - "contains(interactsh_protocol, 'http')"
"#;
    let mut cfg = fast_config();
    cfg.oast.enabled = true;
    cfg.oast.wait_ms = 400;
    let findings = run_template(oast_template, &format!("{base}/"), cfg).await;
    let f = findings
        .iter()
        .find(|f| f.name == "OAST proxy fetch")
        .unwrap_or_else(|| panic!("missing OAST finding"));
    assert!(!f.oast.is_empty(), "OAST finding must carry interaction");
    assert!(f.oast.iter().any(|i| i.protocol == "http"), "{:?}", f.oast);

    let phase_template = r#"
id: gated-phase-template
info:
  name: Phase gated template
  severity: high
x-vane-phase: A3
http:
  - path:
      - "{{BaseURL}}/phase"
    matchers:
      - type: word
        words: ["phase-matched"]
"#;
    let light = run_template(phase_template, &format!("{base}/"), fast_config()).await;
    assert!(
        !light.iter().any(|f| f.name == "Phase gated template"),
        "A3 template must not run under light tier"
    );
    let mut medium = fast_config();
    medium.selection.medium_active = true;
    let findings = run_template(phase_template, &format!("{base}/"), medium).await;
    assert!(findings.iter().any(|f| f.name == "Phase gated template"));
}

#[tokio::test]
async fn native_yaml_dsl_and_nuclei_templates_coexist() {
    let base = fixture().await;
    let native = vane_dsl::load_checks(
        r#"
id: dsl.marker-echo
issue_def_id: 9000001
phase: A2
insertion_kinds: [param_url]
skip_parameters: [endpoint]
probes:
  - payload: "{marker}"
    match:
      body_contains_marker: true
"#,
    )
    .unwrap();
    let nuclei = load_nuclei_templates(SQLI_TEMPLATE).unwrap();
    let mut extra: Vec<Box<dyn ActiveCheck>> = Vec::new();
    for check in native {
        extra.push(Box::new(check));
    }
    for check in nuclei {
        extra.push(Box::new(check));
    }
    let output = run_scan_with_checks(
        format!("{base}/reflect?q=hello").parse().unwrap(),
        fast_config(),
        CancellationToken::new(),
        |_| {},
        extra,
    )
    .await
    .unwrap();
    assert!(
        output.findings.iter().any(|f| f.issue_def_id == 9000001),
        "native Vane DSL finding must still run: {:?}",
        output
            .findings
            .iter()
            .map(|f| f.name.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        output
            .findings
            .iter()
            .any(|f| f.name == "Basic SQL signature check"),
        "Nuclei finding missing"
    );
    // Ensure test fixture URL/headers are not affected by the OAST wait timeout.
    let _ = Duration::from_millis(1);
}
