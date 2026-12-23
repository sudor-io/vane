//! CLI coverage for `vane fuzz`: position discovery/selection, payload files,
//! attack parsing, matchers, JSON/table outputs, redirects, and validation
//! errors.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

use serde_json::Value;

fn resp(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(body);
    out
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

fn fixture() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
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
                    "/search" => {
                        let q = param("q");
                        if q.contains('\'') {
                            resp(
                                500,
                                "Internal Server Error",
                                &[],
                                "VANE_SQL_ERROR: unclosed quotation",
                            )
                        } else {
                            resp(200, "OK", &[], &format!("results for {q}"))
                        }
                    }
                    "/both" => {
                        let a = param("a");
                        let b = param("b");
                        if a == "hit" && b == "hit" {
                            resp(500, "Internal Server Error", &[], "BOTH_HIT")
                        } else {
                            resp(200, "OK", &[], &format!("a={a} b={b}"))
                        }
                    }
                    "/redirect" => resp(302, "Found", &[("Location", "/search?q=hello")], ""),
                    _ => resp(404, "Not Found", &[], ""),
                };
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-fuzz-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn request_file(dir: &std::path::Path, name: &str, target: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!("GET {target} HTTP/1.1\r\nHost: example.test\r\n\r\n"),
    )
    .unwrap();
    path
}

#[test]
fn list_positions_table_and_json() {
    let dir = temp_dir("positions");
    let request = request_file(&dir, "req.txt", "/search?q=hello&lang=en");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["fuzz", request.to_str().unwrap(), "--list-positions"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("KIND") && stdout.contains("NAME"),
        "{stdout}"
    );
    assert!(
        stdout.contains("param_url") && stdout.contains("q"),
        "{stdout}"
    );
    assert!(stdout.contains("lang"), "{stdout}");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            request.to_str().unwrap(),
            "--list-positions",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    // Query values, the filename, and the commonly processed headers the
    // request does not carry yet (User-Agent, Referer) are all positions.
    assert_eq!(parsed["count"], 5, "{parsed}");
    assert_eq!(parsed["positions"][0]["kind"], "param_url");
    assert_eq!(parsed["positions"][0]["name"], "q");
    assert_eq!(parsed["positions"][1]["name"], "lang");
    assert_eq!(parsed["positions"][2]["kind"], "url_path_filename");
    assert_eq!(parsed["positions"][3]["name"], "User-Agent");
    assert_eq!(parsed["positions"][4]["name"], "Referer");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sniper_table_and_json_with_payload_file_and_matchers() {
    let base = fixture();
    let dir = temp_dir("sniper");
    let request = request_file(&dir, "req.txt", "/search?q=hello&lang=en");
    let payload_file = dir.join("payloads.txt");
    std::fs::write(&payload_file, "hello\n\n'\nadmin\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            request.to_str().unwrap(),
            "--url",
            &base,
            "--preset",
            "ci",
            "--position",
            "q",
            "--payload-file",
            payload_file.to_str().unwrap(),
            "--match-status",
            "500",
            "--match-body",
            "VANE_SQL_ERROR",
            "--json",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["target"], base);
    assert_eq!(parsed["attack"], "sniper");
    assert_eq!(parsed["request_count"], 3);
    assert_eq!(parsed["matched_count"], 1);
    assert_eq!(parsed["cancelled"], false);
    assert_eq!(parsed["positions"][0]["kind"], "param_url");
    assert_eq!(parsed["positions"][0]["name"], "q");
    assert!(parsed.get("session").is_none());
    let results = parsed["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["index"], 1);
    assert_eq!(results[0]["status"], 200);
    assert_eq!(results[0]["matched"], false);
    assert_eq!(results[0]["assignments"][0]["payload"], "hello");
    assert_eq!(results[0]["assignments"][0]["position"], "q");
    assert_eq!(results[0]["assignments"][0]["kind"], "param_url");
    assert_eq!(results[1]["index"], 2);
    assert_eq!(results[1]["status"], 500);
    assert_eq!(results[1]["matched"], true);
    assert_eq!(results[1]["body_len"], 34);
    assert_eq!(results[1]["assignments"][0]["payload"], "'");
    assert!(results[1]["elapsed_ms"].as_f64().is_some());
    assert_eq!(results[2]["status"], 200);
    assert_eq!(results[2]["matched"], false);

    // Table output with inline payloads and a regex matcher.
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            request.to_str().unwrap(),
            "--url",
            &base,
            "--preset",
            "ci",
            "--position",
            "q",
            "-p",
            "hello",
            "-p",
            "'",
            "--match-regex",
            "VANE_.*ERROR",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("POSITION") && stdout.contains("MATCH"),
        "{stdout}"
    );
    assert!(stdout.contains("param_url:q"), "{stdout}");
    assert!(
        stdout.contains("fuzz: 1/2 matched (attack=sniper, positions=1)"),
        "{stdout}"
    );

    // Payload processors run in order before planning.
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            request.to_str().unwrap(),
            "--url",
            &base,
            "--preset",
            "ci",
            "--position",
            "q",
            "-p",
            "a b",
            "--processor",
            "url-encode",
            "--processor",
            "prefix=x",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["results"][0]["assignments"][0]["payload"], "xa%20b");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn battering_ram_and_redirects_and_validation_errors() {
    let base = fixture();
    let dir = temp_dir("attacks");
    let both = request_file(&dir, "both.txt", "/both?a=1&b=2");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "fuzz",
            both.to_str().unwrap(),
            "--url",
            &base,
            "--preset",
            "ci",
            "--attack",
            "battering-ram",
            "--position",
            "a",
            "--position",
            "b",
            "-p",
            "hit",
            "-p",
            "miss",
            "--match-status",
            "500",
            "--match-body",
            "BOTH_HIT",
            "--json",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["attack"], "battering-ram");
    assert_eq!(parsed["request_count"], 2);
    assert_eq!(parsed["matched_count"], 1);
    let first = &parsed["results"][0];
    assert_eq!(first["matched"], true);
    assert_eq!(first["status"], 500);
    assert_eq!(first["assignments"].as_array().unwrap().len(), 2);
    assert_eq!(first["assignments"][0]["payload"], "hit");
    assert_eq!(first["assignments"][1]["payload"], "hit");
    assert_eq!(parsed["results"][1]["status"], 200);
    assert_eq!(parsed["results"][1]["matched"], false);

    // Redirects are not followed by default; --follow-redirects follows them.
    let redirect = request_file(&dir, "redirect.txt", "/redirect?x=1");
    for (extra, expected_status) in [(None, 302), (Some("--follow-redirects"), 200)] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vane"));
        cmd.args([
            "fuzz",
            redirect.to_str().unwrap(),
            "--url",
            &base,
            "--preset",
            "ci",
            "--position",
            "x",
            "-p",
            "go",
            "--json",
        ]);
        if let Some(flag) = extra {
            cmd.arg(flag);
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success());
        let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            parsed["results"][0]["status"], expected_status,
            "extra={extra:?}: {parsed}"
        );
    }

    let expect_fail = |args: &[&str], needle: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_vane"))
            .arg("fuzz")
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "expected failure for {args:?}; stderr: {stderr}"
        );
        assert!(
            stderr.contains(needle),
            "expected {needle:?} in stderr for {args:?}, got: {stderr}"
        );
    };
    let both_s = both.to_str().unwrap();
    let base_s = base.as_str();
    expect_fail(
        &[both_s, "--url", base_s, "-p", "x"],
        "no positions selected",
    );
    expect_fail(
        &[both_s, "--url", base_s, "--position", "nope", "-p", "x"],
        "no insertion points match",
    );
    expect_fail(
        &[
            both_s,
            "--url",
            base_s,
            "--position",
            "a",
            "--attack",
            "bogus",
            "-p",
            "x",
        ],
        "invalid attack 'bogus'",
    );
    expect_fail(
        &[both_s, "--url", base_s, "--kind", "nope", "-p", "x"],
        "unknown insertion kind 'nope'",
    );
    expect_fail(
        &[
            both_s,
            "--url",
            base_s,
            "--all-positions",
            "--position",
            "a",
            "-p",
            "x",
        ],
        "cannot be combined",
    );
    expect_fail(
        &[
            both_s,
            "--url",
            base_s,
            "--position",
            "a",
            "-p",
            "x",
            "--match-regex",
            "(",
        ],
        "invalid match regex",
    );
    expect_fail(
        &[
            both_s,
            "--url",
            base_s,
            "--position",
            "a",
            "-p",
            "x",
            "--match-header",
            "bad",
        ],
        "invalid --match-header",
    );
    expect_fail(
        &[both_s, "--url", base_s, "--position", "a"],
        "no payloads provided",
    );
    expect_fail(
        &[
            both_s,
            "--url",
            base_s,
            "--position",
            "a",
            "-p",
            "x",
            "--processor",
            "bogus",
        ],
        "unknown payload processor",
    );
    let _ = std::fs::remove_dir_all(dir);
}
