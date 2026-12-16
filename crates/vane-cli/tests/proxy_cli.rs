//! CLI proxy option plumbing: flags reach the stack, validation fails before
//! network work, and `no_proxy` bypasses the configured proxy.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-cli-proxy-{tag}-{}-{}",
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

/// One-shot local TCP responder; returns captured request headers and the
/// bound port. Used both as a mock forward proxy and a direct origin.
fn one_shot_responder(
    body: &'static [u8],
) -> (u16, Arc<Mutex<String>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(String::new()));
    let shared = captured.clone();
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        *shared.lock().unwrap() = String::from_utf8_lossy(&buf).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    });
    (port, captured, handle)
}

#[test]
fn send_rejects_invalid_proxy_without_leaking_userinfo() {
    let dir = temp_dir("invalid-send");
    let file = request_file(&dir, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            "http://127.0.0.1:1/",
            "--proxy",
            "socks5://user:supersecret@127.0.0.1:1080",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "invalid proxy must fail: {stderr}"
    );
    assert!(
        stderr.contains("invalid proxy configuration") && stderr.contains("only http://"),
        "expected proxy configuration error: {stderr}"
    );
    assert!(
        !stderr.contains("supersecret"),
        "proxy credentials leaked into error: {stderr}"
    );
}

#[test]
fn scan_rejects_malformed_proxy_before_crawling() {
    let dir = temp_dir("invalid-scan");
    let out = dir.join("report");
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            "http://127.0.0.1:1/",
            "--out",
            out.to_str().unwrap(),
            "--proxy",
            "http://127.0.0.1:8080/not-allowed",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "malformed proxy URL must fail the scan: {stderr}"
    );
    assert!(
        stderr.contains("invalid proxy configuration") && stderr.contains("without path"),
        "expected proxy configuration error from scan: {stderr}"
    );
}

#[test]
fn fuzz_accepts_proxy_flags_with_list_positions() {
    let dir = temp_dir("fuzz");
    let file = request_file(
        &dir,
        "GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            file.to_str().unwrap(),
            "--url",
            "http://example.test/",
            "--list-positions",
            "--proxy",
            "http://127.0.0.1:8080",
            "--no-proxy",
            "localhost,.internal.test",
            "--no-proxy",
            "10.0.0.0/8",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "fuzz --list-positions should accept proxy flags: {stderr}"
    );
    assert!(
        stdout.contains("param_url") && stdout.contains("q"),
        "missing positions: {stdout}"
    );
}

#[test]
fn send_routes_through_proxy_with_absolute_form_and_auth() {
    let dir = temp_dir("forward");
    let (proxy_port, captured, handle) = one_shot_responder(b"proxied");
    let file = request_file(
        &dir,
        "GET /proxied?x=1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            "http://example.test/proxied?x=1",
            "--proxy",
            &format!("http://proxyuser:proxypass@127.0.0.1:{proxy_port}"),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "proxied send failed: {stderr}");
    assert!(
        stdout.contains("200 OK") && stdout.contains("proxied"),
        "unexpected response output: {stdout}"
    );
    handle.join().unwrap();
    let request = captured.lock().unwrap().clone();
    assert!(
        request.starts_with("GET http://example.test/proxied?x=1 HTTP/1.1\r\n"),
        "forward proxy must receive absolute-form target: {request}"
    );
    let has_auth = request.lines().any(|line| {
        line.to_ascii_lowercase()
            .starts_with("proxy-authorization:")
            && line.contains("Basic cHJveHl1c2VyOnByb3h5cGFzcw==")
    });
    assert!(has_auth, "missing Proxy-Authorization header: {request}");
}

#[test]
fn send_no_proxy_bypasses_configured_proxy() {
    let dir = temp_dir("no-proxy");
    let (origin_port, captured, handle) = one_shot_responder(b"direct-cli");
    // A dead proxy: if no_proxy were ignored the send would fail.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);

    let file = request_file(
        &dir,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "send",
            file.to_str().unwrap(),
            "--url",
            &format!("http://127.0.0.1:{origin_port}/"),
            "--proxy",
            &format!("http://127.0.0.1:{dead_port}"),
            "--no-proxy",
            "localhost,127.0.0.1",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "no_proxy send failed: {stderr}");
    assert!(
        stdout.contains("200 OK") && stdout.contains("direct-cli"),
        "unexpected response output: {stdout}"
    );
    handle.join().unwrap();
    let request = captured.lock().unwrap().clone();
    assert!(
        request.starts_with("GET / HTTP/1.1\r\n"),
        "direct origin must receive origin-form target: {request}"
    );
}
