//! CLI coverage for Nuclei HTTP template compatibility: directory loading with
//! lenient skip reporting, phase gating via `x-vane-phase`/`--nuclei-phase`,
//! coexistence with native `--checks` YAML, and strict errors for explicit
//! unsupported/invalid templates.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn resp(body: &str) -> String {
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

/// Single-page fixture with a linked query parameter and Nuclei marker paths.
fn fixture() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 8192];
            let mut total = 0;
            while let Ok(n) = stream.read(&mut buf[total..]) {
                total += n;
                if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf[..total]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or("/");
            let path = target.split('?').next().unwrap_or("/");
            let q = target
                .split_once('?')
                .map(|(_, query)| query)
                .unwrap_or("")
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == "q")
                .map(|(_, v)| percent_decode(v))
                .unwrap_or_default();
            let out = match path {
                "/" => resp("<html><a href='/vuln?q=hello'>vuln</a></html>"),
                "/vuln" => resp(&format!("<html>VANE_NUCLEI_HIT <p>{q}</p></html>")),
                "/cli-marker" => resp("<html>CLI_NUCLEI_OK</html>"),
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            };
            let _ = stream.write_all(out.as_bytes());
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-nuclei-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn synthetic_id(template_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in template_id.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    0x4e00_0000 | (hash & 0x00ff_ffff)
}

const PHASE_TEMPLATE: &str = r#"
id: cli-phase-template
info:
  name: CLI Nuclei marker
  severity: high
  description: Matches the CLI fixture marker.
  classification:
    cwe-id: CWE-200
x-vane-phase: A3
http:
  - method: GET
    path:
      - "{{BaseURL}}/cli-marker"
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["CLI_NUCLEI_OK"]
    matchers-condition: and
"#;

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn nuclei_templates_run_with_phase_override_and_skip_unsupported() {
    let base = fixture();
    let dir = temp_dir("phase");
    let templates = dir.join("templates");
    std::fs::create_dir_all(&templates).unwrap();
    std::fs::write(templates.join("phase.yaml"), PHASE_TEMPLATE).unwrap();
    std::fs::write(
        templates.join("dns-unsupported.yaml"),
        "id: dns-unsupported\ninfo:\n  name: dns\ndns:\n  - name: \"{{FQDN}}\"\n",
    )
    .unwrap();

    // Default light tier: A3 template is loaded but gated off, DNS template is skipped.
    let out = dir.join("report-default");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--out",
            out.to_str().unwrap(),
            "--nuclei-templates",
            templates.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "scan failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("skipped Nuclei template") && stderr.contains("dns-unsupported.yaml"),
        "missing skip notice: {stderr}"
    );
    assert!(
        stderr.contains("loaded 1 Nuclei template(s)"),
        "missing load count: {stderr}"
    );
    let report = read_json(&PathBuf::from(format!("{}.json", out.display())));
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["name"] == "CLI Nuclei marker"),
        "A3 template must not run under default light tier: {report}"
    );

    // Override phase to A2: finding appears with synthetic id and metadata.
    let out = dir.join("report-phase");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--out",
            out.to_str().unwrap(),
            "--nuclei-templates",
            templates.to_str().unwrap(),
            "--nuclei-phase",
            "A2",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "scan failed\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("loaded 1 Nuclei template(s)"),
        "missing load count: {stderr}"
    );
    let report = read_json(&PathBuf::from(format!("{}.json", out.display())));
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "CLI Nuclei marker")
        .unwrap_or_else(|| panic!("Nuclei finding missing from JSON report: {report}"));
    assert_eq!(finding["id"], synthetic_id("cli-phase-template"));
    assert_eq!(finding["severity"], "high");
    assert_eq!(finding["confidence"], "firm");
    assert!(finding["url"].as_str().unwrap().ends_with("/cli-marker"));
    assert_eq!(finding["cwe"], serde_json::json!(["CWE-200"]));
    assert_eq!(finding["evidence_count"], 1);
    assert!(finding["detail"]
        .as_str()
        .unwrap()
        .contains("Nuclei template 'cli-phase-template'"));
    let sarif_path = format!("{}.sarif", out.display());
    let sarif: Value = read_json(Path::new(&sarif_path));
    let expected_rule_id = synthetic_id("cli-phase-template").to_string();
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == expected_rule_id));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn native_checks_and_nuclei_templates_coexist() {
    let base = fixture();
    let dir = temp_dir("coexist");
    let checks_path = dir.join("checks.yaml");
    std::fs::write(
        &checks_path,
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
    let nuclei_path = dir.join("marker.yaml");
    std::fs::write(
        &nuclei_path,
        PHASE_TEMPLATE.replace("x-vane-phase: A3", "x-vane-phase: A2"),
    )
    .unwrap();

    let out = dir.join("report");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--out",
            out.to_str().unwrap(),
            "--checks",
            checks_path.to_str().unwrap(),
            "--nuclei-templates",
            nuclei_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "scan failed\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("loaded 1 declarative check")
            && stderr.contains("loaded 1 Nuclei template"),
        "missing loader messages: {stderr}"
    );
    let report = read_json(&PathBuf::from(format!("{}.json", out.display())));
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["id"] == 9000001 && f["parameter"] == "q"),
        "native DSL finding missing: {report}"
    );
    assert!(
        findings.iter().any(|f| f["name"] == "CLI Nuclei marker"),
        "Nuclei finding missing: {report}"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn explicit_invalid_nuclei_template_and_phase_fail() {
    let base = fixture();
    let dir = temp_dir("invalid");
    let bad = dir.join("dns.yaml");
    std::fs::write(
        &bad,
        "id: dns-unsupported\ninfo:\n  name: dns\ndns:\n  - name: \"{{FQDN}}\"\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["scan", &base, "--nuclei-templates", bad.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(0));
    assert!(
        stderr.contains("unsupported Nuclei template feature 'dns'"),
        "missing explicit template error: {stderr}"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["scan", &base, "--nuclei-phase", "P9"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(0));
    assert!(
        stderr.contains("invalid Nuclei phase"),
        "missing phase error: {stderr}"
    );

    let _ = std::fs::remove_dir_all(dir);
}
