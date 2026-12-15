//! CLI coverage for the named preset registry: `vane presets` listing/JSON,
//! named `--preset` resolution in `phases`/`scan`/`mcp`, custom path fallback,
//! and behavior differences between named presets.

use std::io::{Read, Write};
use std::net::TcpListener;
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

/// Tiny reflected-XSS fixture served from a background thread.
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

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vane-presets-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn presets_lists_table_and_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .arg("presets")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(stdout.contains("ID") && stdout.contains("UUID"), "{stdout}");
    for id in ["passive", "light", "medium", "intrusive", "ci", "deep"] {
        assert!(stdout.contains(id), "missing preset id {id}: {stdout}");
    }
    for text in [
        "Light active",
        "CI optimized",
        "Deep crawl and audit",
        "Passive checks only",
        "default,featured",
        "395c64ee-85da-49da-8df9-6d974bb7cb12",
        "end-to-end,ci,fast",
    ] {
        assert!(stdout.contains(text), "missing {text}: {stdout}");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["presets", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["count"], 6);
    let presets = parsed["presets"].as_array().unwrap();
    let ids: Vec<&str> = presets.iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        ["passive", "light", "medium", "intrusive", "ci", "deep"]
    );
    let defaults: Vec<&str> = presets
        .iter()
        .filter(|p| p["default"] == true)
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(defaults, ["light"]);
    let light = &presets[1];
    assert_eq!(light["name"], "Light active");
    assert_eq!(light["featured"], true);
    assert_eq!(light["uuid"], "395c64ee-85da-49da-8df9-6d974bb7cb12");
    assert_eq!(
        light["phases"],
        serde_json::json!(["P1", "P2", "S1", "A1", "A2"])
    );
    let ci = presets.iter().find(|p| p["id"] == "ci").unwrap();
    assert_eq!(ci["order"], 50);
    assert_eq!(ci["tags"], serde_json::json!(["end-to-end", "ci", "fast"]));
    assert!(ci["description"].as_str().unwrap().contains("pipelines"));
    let deep = presets.iter().find(|p| p["id"] == "deep").unwrap();
    assert!(deep["phases"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("A5")));
}

#[test]
fn phases_resolves_builtin_ids_and_custom_paths() {
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["phases", "medium"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains("preset: medium"), "{stdout}");
    assert!(stdout.contains("A3") && stdout.contains("A4"), "{stdout}");
    assert!(!stdout.contains("  A5"), "{stdout}");
    assert!(stdout.contains("oast: enabled=true"), "{stdout}");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["phases", "ci"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains("preset: ci"), "{stdout}");
    assert!(stdout.contains("A2"), "{stdout}");
    assert!(!stdout.contains("  A3"), "{stdout}");
    assert!(stdout.contains("oast: enabled=false"), "{stdout}");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .arg("phases")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains("preset: light"), "{stdout}");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["phases", "nope"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("unknown preset 'nope'"), "{stderr}");
    assert!(
        stderr.contains("passive, light, medium, intrusive, ci, deep"),
        "{stderr}"
    );

    let dir = temp_dir("phases");
    let custom = dir.join("custom.toml");
    std::fs::write(
        &custom,
        "[selection]\npassive = true\nlight_active = true\nmedium_active = true\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["phases", custom.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains(&format!("preset: {}", custom.display())));
    assert!(stdout.contains("A3"), "{stdout}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn scan_uses_named_preset_semantics() {
    let base = fixture();
    let dir = temp_dir("scan");
    let passive_out = dir.join("passive");
    let ci_out = dir.join("ci");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--preset",
            "passive",
            "--out",
            passive_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    let report: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}.json", passive_out.display())).unwrap(),
    )
    .unwrap();
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == 2097920),
        "passive preset must not run active XSS: {report}"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args([
            "scan",
            &base,
            "--preset",
            "ci",
            "--out",
            ci_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    let report: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}.json", ci_out.display())).unwrap(),
    )
    .unwrap();
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == 2097920 && f["parameter"] == "q"),
        "ci preset must run light active XSS: {report}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn invalid_named_preset_fails_fast_for_scan_and_mcp() {
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["scan", "http://127.0.0.1:1/", "--preset", "nope"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("unknown preset 'nope'"), "{stderr}");

    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["mcp", "--preset", "nope"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("unknown preset 'nope'"), "{stderr}");
}
