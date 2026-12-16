//! CLI rewrite-rule plumbing: `--rewrite` loads TOML rule files, applies them
//! through the shared HTTP stack, and rejects malformed files before network
//! work.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-cli-rewrite-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(dir: &std::path::Path, name: &str, contents: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

/// One-shot local TCP responder that captures a full HTTP request (head +
/// Content-Length body) and returns `response` verbatim.
fn one_shot_responder(
    response: &'static [u8],
) -> (u16, Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let shared = captured.clone();
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = 'read: loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break 'read buf.len(),
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break 'read pos + 4;
                    }
                }
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]);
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
            let Ok(n) = stream.read(&mut chunk) else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        *shared.lock().unwrap() = buf;
        let _ = stream.write_all(response);
        let _ = stream.flush();
    });
    (port, captured, handle)
}

#[test]
fn send_applies_request_and_response_rewrite_rules() {
    let dir = temp_dir("send");
    let response =
        b"HTTP/1.1 200 OK\r\nX-Server: old\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw";
    let (port, captured, handle) = one_shot_responder(response);
    let request = write_file(
        &dir,
        "request.txt",
        "POST /old HTTP/1.1\r\nHost: example.test\r\nX-Rewrite: original\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    let rules = write_file(
        &dir,
        "rules.toml",
        r#"
[[rules]]
direction = "request"
part = "headers"
pattern = "(?mi)^x-rewrite: original"
replacement = "x-rewrite: replaced"

[[rules]]
direction = "request"
part = "body"
pattern = "hello"
replacement = "rewritten request body"
regex = false

[[rules]]
direction = "response"
part = "headers"
pattern = "(?mi)^x-server: old"
replacement = "x-server: rewritten"

[[rules]]
direction = "response"
part = "body"
pattern = "raw"
replacement = "rewritten-response"
regex = false
"#,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            request.to_str().unwrap(),
            "--url",
            &format!("http://127.0.0.1:{port}/old"),
            "--rewrite",
            rules.to_str().unwrap(),
            "--no-redirect",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "rewritten send failed: {stderr}");
    assert!(
        stdout.contains("x-server: rewritten") && stdout.contains("rewritten-response"),
        "response rewrite must be visible in send output: {stdout}"
    );
    assert!(
        stdout.contains(&format!("content-length: {}", "rewritten-response".len())),
        "response content-length must be normalized: {stdout}"
    );
    handle.join().unwrap();
    let seen = String::from_utf8_lossy(&captured.lock().unwrap()).to_string();
    assert!(
        seen.starts_with("POST /old HTTP/1.1\r\n"),
        "request target preserved: {seen}"
    );
    assert!(
        seen.to_ascii_lowercase().contains("x-rewrite: replaced"),
        "request header rewrite must reach the origin: {seen}"
    );
    let (head, body) = seen.split_once("\r\n\r\n").unwrap();
    assert!(
        body.starts_with("rewritten request body"),
        "request body rewrite must reach the origin: {seen}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("content-length: {}", body.len())),
        "request body rewrite must get fresh framing: {seen}"
    );
}

#[test]
fn send_rejects_missing_malformed_and_invalid_rewrite_files_before_network() {
    let dir = temp_dir("invalid-send");
    let request = write_file(
        &dir,
        "request.txt",
        "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
    );
    let bad_toml = write_file(&dir, "bad.toml", "[[rules]\npattern = \"x\"\n");
    let empty = write_file(&dir, "empty.toml", "");
    let bad_regex = write_file(
        &dir,
        "bad-regex.toml",
        "[[rules]]\npattern = \"(\"\nreplacement = \"x\"\n",
    );

    for (path, needle) in [
        (
            "/tmp/vane-cli-rewrite-does-not-exist.toml",
            "reading rewrite rules",
        ),
        (bad_toml.to_str().unwrap(), "parsing rewrite rules"),
        (empty.to_str().unwrap(), "defines no rules"),
        (bad_regex.to_str().unwrap(), "invalid rewrite configuration"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vane"))
            .args([
                "send",
                request.to_str().unwrap(),
                "--url",
                "http://127.0.0.1:1/",
                "--rewrite",
                path,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "invalid rewrite file {path} must fail: {stderr}"
        );
        assert!(
            stderr.contains(needle),
            "expected {needle:?} for {path}: {stderr}"
        );
    }
}

#[test]
fn scan_rejects_invalid_rewrite_regex_before_crawling() {
    let dir = temp_dir("invalid-scan");
    let bad_regex = write_file(
        &dir,
        "bad-regex.toml",
        "[[rules]]\ndirection = \"response\"\npattern = \"(\"\nreplacement = \"x\"\n",
    );
    let out = dir.join("report");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            "http://127.0.0.1:1/",
            "--out",
            out.to_str().unwrap(),
            "--rewrite",
            bad_regex.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "invalid rewrite regex must fail the scan: {stderr}"
    );
    assert!(
        stderr.contains("invalid rewrite configuration") && stderr.contains("invalid regex"),
        "expected rewrite configuration error from scan: {stderr}"
    );
    assert!(
        !out.with_extension("html").exists(),
        "scan must fail before writing reports"
    );
}

#[test]
fn fuzz_accepts_rewrite_flags_with_list_positions() {
    let dir = temp_dir("fuzz");
    let request = write_file(
        &dir,
        "request.txt",
        "GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n",
    );
    let rules = write_file(
        &dir,
        "rules.toml",
        "[[rules]]\npattern = \"hello\"\nreplacement = \"world\"\nregex = false\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            request.to_str().unwrap(),
            "--url",
            "http://example.test/",
            "--list-positions",
            "--rewrite",
            rules.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "fuzz --list-positions should accept rewrite flags: {stderr}"
    );
    assert!(
        stdout.contains("param_url") && stdout.contains("q"),
        "missing positions: {stdout}"
    );

    // A malformed rule file is rejected even on the no-network path.
    let empty = write_file(&dir, "empty.toml", "");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            request.to_str().unwrap(),
            "--url",
            "http://example.test/",
            "--list-positions",
            "--rewrite",
            empty.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("defines no rules"),
        "invalid rewrite file must fail fuzz even with --list-positions: {stderr}"
    );
}
