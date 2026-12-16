//! CLI HTTP/2 option plumbing: flags parse, conflicts are rejected, and
//! config validation fails before network work.

use std::process::Command;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-cli-http2-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn request_file(dir: &std::path::Path, contents: &str) -> std::path::PathBuf {
    let path = dir.join("request.txt");
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn send_rejects_conflicting_http1_and_h2c() {
    let dir = temp_dir("conflict");
    let file = request_file(&dir, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            "http://127.0.0.1:1/",
            "--http1",
            "--h2c",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "conflicting HTTP flags must fail: {stderr}"
    );
    assert!(
        stderr.contains("--http1") && stderr.contains("--h2c"),
        "expected clap conflict mentioning both flags: {stderr}"
    );
}

#[test]
fn scan_rejects_h2c_when_preset_disables_http2() {
    let dir = temp_dir("preset");
    let preset = dir.join("no-h2.toml");
    std::fs::write(&preset, "[http]\nhttp2 = false\n").unwrap();
    let out = dir.join("report");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            "http://127.0.0.1:1/",
            "--preset",
            preset.to_str().unwrap(),
            "--h2c",
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "h2c with http2 disabled must fail before crawling: {stderr}"
    );
    assert!(
        stderr.contains("http.h2c requires http.http2 = true"),
        "expected HTTP config error: {stderr}"
    );
}

#[test]
fn fuzz_accepts_http_flags_with_list_positions() {
    let dir = temp_dir("fuzz");
    let file = request_file(
        &dir,
        "GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n",
    );

    for flag in ["--http1", "--h2c"] {
        let output = Command::new(env!("CARGO_BIN_EXE_vane"))
            .args([
                "fuzz",
                file.to_str().unwrap(),
                "--url",
                "http://example.test/",
                "--list-positions",
                flag,
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "fuzz --list-positions {flag} should be accepted: {stderr}"
        );
        assert!(
            stdout.contains("param_url") && stdout.contains("q"),
            "missing positions for {flag}: {stdout}"
        );
    }
}
