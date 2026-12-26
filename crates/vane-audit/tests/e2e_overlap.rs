//! An application that answers one request at a time and fails when two
//! overlap: what the probes do is still seen.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

const SQL_ERROR: &str = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";
const PAGES: [&str; 4] = ["/orders", "/items", "/users", "/notes"];

async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let busy: Arc<[AtomicU32; 4]> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let busy = busy.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut chunk = [0u8; 8192];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&got).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                let quotes = target.matches("%27").count() + target.matches('\'').count();
                let path = target.split('?').next().unwrap_or("/");
                let (status, text) = match PAGES.iter().position(|p| *p == path) {
                    Some(i) => {
                        let others = busy[i].fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(3)).await;
                        busy[i].fetch_sub(1, Ordering::SeqCst);
                        match (others, quotes % 2) {
                            (0, 1) => (200, SQL_ERROR.to_string()),
                            (0, _) => (200, "Nothing found".into()),
                            _ => (500, "Internal error".into()),
                        }
                    }
                    None if path == "/" => {
                        let links = PAGES.map(|p| format!("<a href='{p}?id=a'>{p}</a>"));
                        (200, links.concat())
                    }
                    None => (404, "none".into()),
                };
                let body = format!("<html><p>{text}</p></html>");
                let out = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(out.as_bytes()).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn pages_that_fail_under_parallel_requests_are_tested_one_at_a_time() {
    let base = start().await;
    let notes = Mutex::new(Vec::new());
    let output = run_passive_scan(
        base.parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |m| notes.lock().unwrap().push(m),
    )
    .await
    .unwrap();
    let notes = notes.into_inner().unwrap().join("\n");
    assert!(notes.contains("fail when requests overlap"), "{notes}");
    let mut found: Vec<&str> = output
        .findings
        .iter()
        .filter(|f| f.name == "SQL injection")
        .map(|f| f.url.path())
        .collect();
    found.sort();
    assert_eq!(found, ["/items", "/notes", "/orders", "/users"], "{notes}");
}
