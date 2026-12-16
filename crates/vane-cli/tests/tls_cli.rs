//! CLI TLS option plumbing: flags reach the stack and surface clear errors.

use std::process::Command;

fn request_file(contents: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-cli-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("request.txt");
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn send_reports_missing_ca_bundle() {
    let file = request_file("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    let missing = "/tmp/vane-cli-does-not-exist-ca.pem";
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            "https://127.0.0.1:1/",
            "--ca-file",
            missing,
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "missing CA must fail: {stderr}");
    assert!(
        stderr.contains("CA bundle PEM file") && stderr.contains(missing),
        "expected CA bundle error naming the path: {stderr}"
    );
}

#[test]
fn send_rejects_invalid_tls_bounds_and_versions() {
    let file = request_file("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            "https://127.0.0.1:1/",
            "--tls-min",
            "1.3",
            "--tls-max",
            "1.2",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "min > max must fail before any request: {stderr}"
    );
    assert!(stderr.contains("above"), "expected bounds error: {stderr}");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            "https://127.0.0.1:1/",
            "--tls-min",
            "1.0",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "unsupported TLS version must fail: {stderr}"
    );
    assert!(
        stderr.contains("unsupported TLS min_version"),
        "expected version error: {stderr}"
    );
}

#[test]
fn scan_applies_tls_flags_before_network() {
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            "http://127.0.0.1:1/",
            "--out",
            "/tmp/vane-cli-tls-unused",
            "--tls-min",
            "1.3",
            "--tls-max",
            "1.2",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "invalid TLS bounds must fail the scan: {stderr}"
    );
    assert!(
        stderr.contains("above"),
        "expected TLS configuration error from scan: {stderr}"
    );
}

#[test]
fn fuzz_accepts_tls_flags() {
    let file = request_file("GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n");
    // Listing positions does not touch the network, but clap must accept the
    // flattened TLS flags on the fuzz subcommand.
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            file.to_str().unwrap(),
            "--url",
            "https://example.test/",
            "--list-positions",
            "--tls-min",
            "1.3",
            "--insecure",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "fuzz --list-positions should accept TLS flags: {stderr}"
    );
    assert!(
        stdout.contains("param_url") && stdout.contains("q"),
        "missing positions: {stdout}"
    );
}
