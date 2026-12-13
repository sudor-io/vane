//! End-to-end template / expression-language injection: a fixture that
//! evaluates `{{a*b}}`, `${a*b}`, `*{a*b}`, `#{a*b}` and `[[${a*b}]]`, plus a
//! reflecting endpoint that must not produce injection findings.

use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

fn resp_ok(ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// Minimal template evaluator: computes `a*b` inside the four probe syntaxes.
/// This is the planted bug, not a real engine.
fn render(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        let opener = ["{{", "${", "*{", "#{"]
            .iter()
            .find(|o| rest.starts_with(*o));
        if let Some(op) = opener {
            let after = &rest[op.len()..];
            let close = if *op == "{{" { "}}" } else { "}" };
            if let Some(end) = after.find(close) {
                if let Some((a, b)) = after[..end].split_once('*') {
                    if let (Ok(a), Ok(b)) = (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
                        out.push_str(&(a * b).to_string());
                        i += op.len() + end + close.len();
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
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
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    total += n;
                    if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();
                let params: HashMap<String, String> = target
                    .split_once('?')
                    .map(|(_, q)| q)
                    .unwrap_or("")
                    .split('&')
                    .filter_map(|kv| {
                        kv.split_once('=')
                            .map(|(k, v)| (k.to_string(), percent_decode(v)))
                    })
                    .collect();

                let out = match path.as_str() {
                    "/" => resp_ok(
                        "text/html",
                        "<html><a href='/tpl?name=hello'>tpl</a><a href='/reflect?text=hello'>reflect</a></html>",
                    ),
                    "/tpl" => {
                        let name = params.get("name").cloned().unwrap_or_default();
                        resp_ok("text/html", &format!("<html><p>{}</p></html>", render(&name)))
                    }
                    "/reflect" => {
                        let text = params.get("text").cloned().unwrap_or_default();
                        resp_ok("text/html", &format!("<html><p>{text}</p></html>"))
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

#[tokio::test]
async fn injection_checks_find_evaluated_expressions_but_not_reflections() {
    let base = fixture().await;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    assert!(ids.contains(&1052800), "SSTI missing: {ids:?}");
    assert!(ids.contains(&1052448), "EL injection missing: {ids:?}");

    for id in [1052800u32, 1052448] {
        let f = output
            .findings
            .iter()
            .find(|f| f.issue_def_id == id)
            .unwrap();
        assert_eq!(f.url.path(), "/tpl", "injection reported on wrong path");
        assert_eq!(f.parameter.as_deref(), Some("name"));
        assert!(f.evidence.len() >= 2, "finding needs probe evidence");
    }

    // The reflecting endpoint echoes payloads; evaluation proof must not fire.
    assert!(
        output
            .findings
            .iter()
            .filter(|f| f.issue_def_id == 1052800 || f.issue_def_id == 1052448)
            .all(|f| f.url.path() == "/tpl"),
        "reflection must not be reported as evaluation: {:?}",
        output
            .findings
            .iter()
            .map(|f| (f.issue_def_id, f.url.path()))
            .collect::<Vec<_>>()
    );
}
