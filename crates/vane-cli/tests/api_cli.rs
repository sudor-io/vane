//! CLI OpenAPI seeding: `--openapi` and `[api]` presets turn spec operations
//! into scan seed requests; invalid specs fail before network work.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-cli-api-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn spec_yaml() -> &'static str {
    r#"
openapi: 3.0.3
info: {title: demo, version: "1.0"}
servers:
  - url: /api/v1
paths:
  /users:
    get:
      parameters:
        - name: search
          in: query
          schema: {type: string, example: ada}
      responses:
        "200": {description: ok}
"#
}

fn response(status: u16, reason: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Tiny API fixture: `/` has no links; `/api/v1/users?search=...` produces a
/// MySQL error signature on quote-bearing input.
fn api_fixture() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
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
                let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                let out = match path {
                    "/" => response(200, "OK", "text/html", "<html>front door</html>"),
                    "/robots.txt" => response(404, "Not Found", "text/plain", ""),
                    "/api/v1/users"
                        if query.contains("%27")
                            || query.contains("%22")
                            || query.to_ascii_uppercase().contains("OR") =>
                    {
                        response(
                            500,
                            "Internal Server Error",
                            "application/json",
                            r#"{"error":"you have an error in your sql syntax near '1'"}"#,
                        )
                    }
                    "/api/v1/users" => response(200, "OK", "application/json", r#"{"users":[]}"#),
                    _ => response(
                        404,
                        "Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#,
                    ),
                };
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

#[test]
fn scan_openapi_flag_seeds_api_endpoint_and_fails_on_high() {
    let dir = temp_dir("flag");
    let spec = dir.join("openapi.yaml");
    std::fs::write(&spec, spec_yaml()).unwrap();
    let out = dir.join("report");
    let base = api_fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--openapi",
            spec.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected policy exit 2\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("api: imported 1 operation(s)"),
        "missing API import progress: {stderr}"
    );
    assert!(
        stderr.contains("policy: failing"),
        "missing policy message: {stderr}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{}.json", out.display())).unwrap())
            .unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == 1049088 && f["url"].as_str().unwrap().contains("/api/v1/users"))
        .unwrap_or_else(|| panic!("missing API SQLi finding: {report}"));
    assert_eq!(finding["parameter"], "search");
    assert!(finding["evidence_count"].as_u64().unwrap() >= 2);
}

#[test]
fn scan_reads_openapi_from_preset_config() {
    let dir = temp_dir("preset");
    let spec = dir.join("openapi.yaml");
    std::fs::write(&spec, spec_yaml()).unwrap();
    let preset = dir.join("preset.toml");
    std::fs::write(
        &preset,
        format!("[api]\nopenapi = {:?}\n", spec.to_string_lossy()),
    )
    .unwrap();
    let out = dir.join("report");
    let base = api_fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--preset",
            preset.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "preset [api] openapi must drive the scan: {stderr}"
    );
    assert!(
        stderr.contains("api: imported 1 operation(s)"),
        "missing API import progress from preset: {stderr}"
    );
}

#[test]
fn scan_rejects_missing_and_invalid_openapi_before_network() {
    let dir = temp_dir("invalid");
    let missing = dir.join("does-not-exist.yaml");
    let malformed = dir.join("malformed.yaml");
    std::fs::write(&malformed, "openapi: [not valid").unwrap();
    let empty = dir.join("empty.yaml");
    std::fs::write(&empty, "openapi: 3.0.0\npaths: {}\n").unwrap();

    for (path, needles) in [
        (
            missing.as_path(),
            vec!["loading API spec", "reading OpenAPI spec"],
        ),
        (
            malformed.as_path(),
            vec!["loading API spec", "parsing OpenAPI spec"],
        ),
        (
            empty.as_path(),
            vec!["loading API spec", "no accepted operations"],
        ),
    ] {
        let out = dir.join(format!(
            "report-{}",
            path.file_stem().unwrap().to_string_lossy()
        ));
        let output = Command::new(env!("CARGO_BIN_EXE_vane"))
            .args([
                "scan",
                "http://127.0.0.1:1/",
                "--openapi",
                path.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "invalid OpenAPI spec {path:?} must fail: {stderr}"
        );
        for needle in needles {
            assert!(
                stderr.contains(needle),
                "expected {needle:?} for {path:?}: {stderr}"
            );
        }
        assert!(
            stderr.contains(path.to_str().unwrap()),
            "error must name the spec path: {stderr}"
        );
        assert!(
            !out.with_extension("html").exists(),
            "scan must fail before writing reports"
        );
    }
}
