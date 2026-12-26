//! A server that drops requests it answers when asked again, as one does that
//! is busy: what the lost tests would have found is still found.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

const SQL_ERROR: &str = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";

/// How often each address with a quote in it goes unanswered.
const DROPPED: u32 = 8;

async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let seen: Arc<Mutex<HashMap<String, u32>>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = seen.clone();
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
                if quotes > 0 {
                    let mut seen = seen.lock().unwrap();
                    let times = seen.entry(target.clone()).or_insert(0);
                    *times += 1;
                    if *times <= DROPPED {
                        return;
                    }
                }
                let text = match target.split('?').next().unwrap_or("/") {
                    "/" => "<a href='/item?id=1'>item</a>",
                    "/item" if quotes % 2 == 1 => SQL_ERROR,
                    _ => "A chair",
                };
                let body = format!("<html><p>{text}</p></html>");
                let out = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(out.as_bytes()).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn tests_without_an_answer_are_repeated() {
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
    assert!(notes.contains("active audit: repeating "), "{notes}");
    let found = output
        .findings
        .iter()
        .any(|f| f.name == "SQL injection" && f.parameter.as_deref() == Some("id"));
    assert!(found, "{notes}");
}
