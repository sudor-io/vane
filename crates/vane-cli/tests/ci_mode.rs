//! CLI CI mode: SARIF report output and `--fail-on` exit code 2.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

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

/// Tiny single-page reflected-XSS fixture served from a background thread.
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
                "/vuln" => resp(&format!("<html><p>{q}</p></html>")),
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
            };
            let _ = stream.write_all(out.as_bytes());
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

fn temp_out(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("report")
}

#[test]
fn fail_on_exits_2_and_writes_sarif() {
    let base = fixture();
    let out = temp_out("ci");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--out",
            out.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected policy exit 2\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("policy: failing"),
        "missing policy message: {stderr}"
    );
    assert!(
        stdout.contains(".sarif"),
        "reports line missing sarif: {stdout}"
    );

    let sarif_path = format!("{}.sarif", out.display());
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "vane");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|r| r["ruleId"] == "2097920" && r["level"] == "error"),
        "SARIF missing reflected-XSS result: {sarif}"
    );
    assert!(std::path::Path::new(&format!("{}.html", out.display())).exists());
    assert!(std::path::Path::new(&format!("{}.json", out.display())).exists());

    // Without --fail-on the same target exits 0.
    let out2 = temp_out("ci-ok");
    let clean = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["scan", &base, "--out", out2.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        clean.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    assert!(std::path::Path::new(&format!("{}.sarif", out2.display())).exists());

    let _ = std::fs::remove_dir_all(out.parent().unwrap());
    let _ = std::fs::remove_dir_all(out2.parent().unwrap());
}

#[test]
fn checks_flag_loads_declarative_yaml() {
    let base = fixture();
    let out = temp_out("dsl");
    let checks_path = out.parent().unwrap().join("checks.yaml");
    std::fs::write(
        &checks_path,
        r#"
id: dsl.traversal-marker
issue_def_id: 1049344
phase: A2
insertion_kinds: [param_url]
probes:
  - payload: "{marker}"
    match:
      body_contains_marker: true
"#,
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--out",
            out.to_str().unwrap(),
            "--checks",
            checks_path.to_str().unwrap(),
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
        stderr.contains("loaded 1 declarative check"),
        "missing load message: {stderr}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{}.json", out.display())).unwrap())
            .unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["id"] == 1049344 && f["parameter"] == "q"),
        "DSL finding missing from JSON report: {report}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn invalid_fail_on_is_rejected() {
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["scan", "http://127.0.0.1:1/", "--fail-on", "bogus"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(0));
    assert!(
        stderr.contains("invalid severity for --fail-on"),
        "unexpected stderr: {stderr}"
    );
}
