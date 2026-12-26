//! A form with a field the server converts to a number, which nothing in the
//! page says: the other fields are still tested.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

const FORM: &str = "<form method=post action=/review>\
    <input name=text><input name=stars><input type=submit></form>";
const SQL_ERROR: &str = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";

fn answer(head: &str, body: &str) -> (u16, String) {
    if !head.starts_with("POST /review") {
        return (200, FORM.into());
    }
    let field = |name: &str| {
        url::form_urlencoded::parse(body.as_bytes())
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    if field("stars").parse::<u32>().is_err() {
        return (400, "Bad Request".into());
    }
    match field("text").matches('\'').count() % 2 {
        1 => (200, SQL_ERROR.into()),
        _ => (200, "Thank you".into()),
    }
}

async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut chunk = [0u8; 8192];
                let (head, body) = loop {
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                    let text = String::from_utf8_lossy(&got).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= length {
                        break (head.to_string(), body.to_string());
                    }
                };
                let (status, text) = answer(&head, &body);
                let page = format!("<html><body>{text}</body></html>");
                let out = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = stream.write_all(out.as_bytes()).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn a_number_field_nobody_mentions_does_not_hide_the_others() {
    let base = start().await;
    let output = run_passive_scan(
        base.parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    let found = output
        .findings
        .iter()
        .any(|f| f.name == "SQL injection" && f.parameter.as_deref() == Some("text"));
    let all: Vec<_> = output
        .findings
        .iter()
        .map(|f| (&f.name, &f.parameter))
        .collect();
    assert!(found, "{all:?}");
}
