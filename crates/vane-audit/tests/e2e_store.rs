//! End-to-end delta scans: the same target is scanned twice while a planted
//! reflected-XSS sink is fixed and another is introduced. Recording both runs
//! in a store yields new, persisting, and resolved findings, with evidence
//! exchanges archived as content-addressed blobs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;
use vane_store::{Delta, StoredFinding};

const XSS_REFLECTED: u32 = 2097920;

fn resp_ok(body: &str) -> String {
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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Fixture with three query-reflecting endpoints. `fixed == false`: `/stable`
/// and `/flaky` reflect raw. `fixed == true`: `/flaky` escapes, `/fresh`
/// starts reflecting raw.
async fn fixture() -> (String, Arc<AtomicBool>) {
    let fixed = Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let fixed_srv = fixed.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let fixed = fixed_srv.clone();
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
                let is_fixed = fixed.load(Ordering::SeqCst);
                let out = match path {
                    "/" => resp_ok(
                        "<html><a href='/stable?q=hello'>stable</a>\
                         <a href='/flaky?q=hello'>flaky</a>\
                         <a href='/fresh?q=hello'>fresh</a></html>",
                    ),
                    "/stable" => resp_ok(&format!("<html><p>{q}</p></html>")),
                    "/flaky" => {
                        let body = if is_fixed { html_escape(&q) } else { q };
                        resp_ok(&format!("<html><p>{body}</p></html>"))
                    }
                    "/fresh" => {
                        let body = if is_fixed { q } else { html_escape(&q) };
                        resp_ok(&format!("<html><p>{body}</p></html>"))
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{}:{}", addr.ip(), addr.port()), fixed)
}

fn xss_paths(findings: &[StoredFinding]) -> Vec<String> {
    let mut paths: Vec<String> = findings
        .iter()
        .filter(|f| f.issue_def_id == XSS_REFLECTED)
        .map(|f| {
            url::Url::parse(&f.url)
                .map(|u| u.path().to_string())
                .unwrap_or_else(|_| f.url.clone())
        })
        .collect();
    paths.sort();
    paths
}

fn delta_xss(delta: &Delta) -> (Vec<String>, Vec<String>, Vec<String>) {
    (
        xss_paths(&delta.new),
        xss_paths(&delta.persisting),
        xss_paths(&delta.resolved),
    )
}

#[tokio::test]
async fn delta_reports_new_persisting_and_resolved_findings() {
    let (base, fixed) = fixture().await;
    let store = vane_store::Store::open_in_memory().unwrap();

    let first = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    let rec1 = store
        .record_scan(&first.target, first.sitemap.pages.len(), &first.findings)
        .unwrap();
    assert_eq!(rec1.delta.previous_run, None);
    assert_eq!(
        delta_xss(&rec1.delta),
        (
            vec!["/flaky".to_string(), "/stable".to_string()],
            vec![],
            vec![]
        )
    );

    fixed.store(true, Ordering::SeqCst);
    let second = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    let rec2 = store
        .record_scan(&second.target, second.sitemap.pages.len(), &second.findings)
        .unwrap();
    assert_eq!(rec2.delta.previous_run, Some(rec1.run.id));
    assert_eq!(
        delta_xss(&rec2.delta),
        (
            vec!["/fresh".to_string()],
            vec!["/stable".to_string()],
            vec!["/flaky".to_string()]
        )
    );

    // Evidence exchanges for the new finding resolve through the blob store.
    let fresh = rec2
        .delta
        .new
        .iter()
        .find(|f| f.url.contains("/fresh"))
        .expect("new /fresh finding");
    let evidence = store
        .evidence_blobs(rec2.run.id, &fresh.fingerprint)
        .unwrap();
    assert!(!evidence.is_empty(), "evidence blobs missing");
    assert!(String::from_utf8_lossy(&evidence[0].request).contains("/fresh?q="));
    assert!(evidence[0].response.is_some(), "response evidence missing");

    let meta = store.run(rec2.run.id).unwrap().unwrap();
    assert_eq!(meta.pages, second.sitemap.pages.len());
    assert_eq!(meta.findings_count, second.findings.len());
}
