//! Cookies the site sets, and headers it shows, as inputs: a flaw behind a
//! plain cookie, behind a base64 cookie, and behind `User-Agent` on a page
//! that comes late in the crawl. Each has a harmless twin.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use base64::Engine;
use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

const SQL_ERROR: &str = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";

/// What the database says about `'<value>'`.
fn query(value: &str) -> &'static str {
    if value.matches('\'').count() % 2 == 1 {
        SQL_ERROR
    } else {
        "Welcome back"
    }
}

fn answer(head: &str) -> String {
    let path = head.split(' ').nth(1).unwrap_or("/");
    let header = |name: &str| {
        head.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v.trim())
            .to_string()
    };
    let cookies = header("cookie");
    let cookie = |name: &str| {
        let mut all = cookies.split("; ").filter_map(|c| c.split_once('='));
        let value = all.find(|(n, _)| *n == name).map_or("", |(_, v)| v);
        let query = format!("v={}", value.replace('+', "%2B"));
        let mut pairs = url::form_urlencoded::parse(query.as_bytes());
        pairs.next().unwrap().1.into_owned()
    };
    let text = match path {
        "/" => {
            let more = (0..12).map(|n| format!("<a href='/page{n}/'>{n}</a>"));
            let names = ["plain", "encoded", "safe", "agent", "agent-safe"];
            let links = names.map(|n| format!("<a href='/{n}/'>{n}</a>"));
            format!("{}{}", more.collect::<String>(), links.concat())
        }
        "/plain/" => format!("Your shop. {}", query(&cookie("shop"))),
        "/encoded/" => {
            let engine = base64::engine::general_purpose::STANDARD;
            match engine.decode(cookie("who")) {
                Ok(name) => query(&String::from_utf8_lossy(&name)).into(),
                Err(_) => "No such user".into(),
            }
        }
        "/safe/" => format!("Shop number {}", cookie("shop").len()),
        "/agent/" => format!("Your User Agent is noted. {}", query(&header("user-agent"))),
        "/agent-safe/" => "Your User Agent is noted.".into(),
        path => format!("Page {path}"),
    };
    let body = format!("<html><p>{text}</p></html>");
    // The session of a tampered request must not take over the bad value.
    let shop = match cookie("shop") {
        value if value.is_empty() => "north".to_string(),
        value => value.replace(['\r', '\n', ';'], ""),
    };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: shop={shop}; Path=/\r\nSet-Cookie: who=YWRtaW4%3D; Path=/\r\nSet-Cookie: PHPSESSID=1; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut chunk = [0u8; 8192];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let out = answer(&String::from_utf8_lossy(&got));
                let _ = stream.write_all(out.as_bytes()).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn cookies_and_headers_are_tested_as_inputs() {
    let base = start().await;
    let cfg = ScanConfig::default();
    let notes = std::sync::Mutex::new(Vec::new());
    let output = run_passive_scan(base.parse().unwrap(), cfg, CancellationToken::new(), |m| {
        notes.lock().unwrap().push(m)
    })
    .await
    .unwrap();
    let mut found: Vec<(String, String)> = output
        .findings
        .iter()
        .filter(|f| f.name == "SQL injection")
        .map(|f| {
            let name = f.parameter.clone().unwrap_or_default();
            (f.url.path().to_string(), name)
        })
        .collect();
    found.sort();
    let expected = [
        ("/agent/", "User-Agent"),
        ("/encoded/", "who@base64"),
        ("/plain/", "shop"),
    ];
    assert_eq!(found, expected.map(|(a, b)| (a.to_string(), b.to_string())));
    let notes = notes.into_inner().unwrap();
    let line = "active audit: also testing cookie(s) shop, who";
    assert!(notes.iter().any(|n| n == line), "{notes:?}");
}
