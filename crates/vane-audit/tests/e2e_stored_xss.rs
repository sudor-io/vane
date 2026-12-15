//! End-to-end stored (second-order) XSS: a fixture that persists a query
//! parameter and renders it raw on another page. The stored check injects
//! markers, the runner's revisit pass finds them detonating, and the finding
//! is anchored at the injection URL. A second endpoint stores an
//! HTML-escaped value and must not be reported; a third only reflects.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn fixture() -> String {
    let raw_store: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let safe_store: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let raw_store = raw_store.clone();
            let safe_store = safe_store.clone();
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
                    "/" => {
                        let mut body = String::from(
                            "<html><a href='/save?comment=seed'>save</a>\
                             <a href='/safe?comment=seed'>safe</a>\
                             <a href='/echo?text=seed'>echo</a><ul>",
                        );
                        for c in raw_store.lock().unwrap().iter() {
                            body.push_str(&format!("<li>{c}</li>"));
                        }
                        for c in safe_store.lock().unwrap().iter() {
                            body.push_str(&format!("<li>{c}</li>"));
                        }
                        body.push_str("</ul></html>");
                        resp_ok("text/html", &body)
                    }
                    "/save" => {
                        let comment = params.get("comment").cloned().unwrap_or_default();
                        raw_store.lock().unwrap().push(comment);
                        resp_ok("text/html", "<html><p>saved</p></html>")
                    }
                    "/safe" => {
                        let comment = params.get("comment").cloned().unwrap_or_default();
                        safe_store.lock().unwrap().push(html_escape(&comment));
                        resp_ok("text/html", "<html><p>saved</p></html>")
                    }
                    "/echo" => {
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
async fn stored_xss_detonates_on_revisit_but_not_when_sanitized_or_reflected() {
    let base = fixture().await;
    let mut cfg = ScanConfig::default();
    // Second-order detection rides the S2 phase, enabled at medium and up.
    cfg.selection.medium_active = true;

    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    let stored: Vec<_> = output
        .findings
        .iter()
        .filter(|f| f.issue_def_id == 2097936)
        .collect();

    assert_eq!(
        stored.len(),
        1,
        "expected exactly one stored XSS: {:?}",
        output
            .findings
            .iter()
            .map(|f| (f.issue_def_id, f.url.path(), f.parameter.clone()))
            .collect::<Vec<_>>()
    );
    let f = stored[0];
    assert_eq!(
        f.url.path(),
        "/save",
        "finding must anchor at the injection URL"
    );
    assert_eq!(f.parameter.as_deref(), Some("comment"));
    assert!(
        f.evidence.len() >= 2,
        "stored finding needs injection + detonation evidence"
    );
    assert_eq!(f.confidence, vane_core::issue::Confidence::Certain);

    // The sanitized store and the reflect-only endpoint must not be reported.
    assert!(
        stored.iter().all(|f| f.url.path() == "/save"),
        "sanitized/reflected endpoints produced a stored finding"
    );
}

#[tokio::test]
async fn stored_xss_is_off_below_medium() {
    let base = fixture().await;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        ScanConfig::default(), // light: S2 disabled
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    assert!(
        !output.findings.iter().any(|f| f.issue_def_id == 2097936),
        "S2 stored check must not run under the light preset"
    );
}
