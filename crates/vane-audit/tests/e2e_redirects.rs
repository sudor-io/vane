//! End-to-end: pages reached through a redirect are tested at the address that
//! answers, and the entries of a menu made of a drop-down list are opened.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

fn page(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn redirect(to: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn value(query: &str, name: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

const MENU: &str = "<html><form action='/menu' method='post'><select name='exercise'>\
    <option value='0'>Intro</option><option value='1'>One</option><option value='2'>Two</option>\
    <option value='3'>Three</option><option value='4'>Four</option></select>\
    <button name='go' value='1'>Go</button></form></html>";

async fn fixture() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut total = 0;
                let (head, body) = loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    total += n;
                    let text = String::from_utf8_lossy(&buf[..total]).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= length {
                            break (head.to_string(), body.to_string());
                        }
                    }
                    if n == 0 {
                        return;
                    }
                };
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let out = match path {
                    "/" => {
                        page("<html><a href='/item?id=1'>item</a> <a href='/menu'>menu</a></html>")
                    }
                    // The folder's slash is missing in the link above.
                    "/item" => redirect(&format!("/item/?{query}")),
                    "/item/" => page(&format!(
                        "<html><p>{}</p><a href='more?q=1'>more</a></html>",
                        value(query, "id")
                    )),
                    "/item/more" => page(&format!("<html><p>{}</p></html>", value(query, "q"))),
                    "/menu" if head.starts_with("POST") => {
                        redirect(&format!("/exercise-{}?x=1", value(&body, "exercise")))
                    }
                    "/menu" => page(MENU),
                    "/exercise-4" => page(&format!("<html><p>{}</p></html>", value(query, "x"))),
                    p if p.starts_with("/exercise-") => page("<html><p>nothing here</p></html>"),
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
async fn redirected_pages_and_menu_entries_are_tested() {
    let base = fixture().await;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    let xss: Vec<(String, String)> = output
        .findings
        .iter()
        .filter(|f| f.issue_def_id == 2097920)
        .map(|f| {
            (
                f.url.path().to_string(),
                f.parameter.clone().unwrap_or_default(),
            )
        })
        .collect();
    for (path, parameter, why) in [
        ("/item/", "id", "a page behind a redirect"),
        ("/item/more", "q", "a link relative to the final address"),
        ("/exercise-4", "x", "the last entry of the menu"),
    ] {
        assert!(
            xss.contains(&(path.to_string(), parameter.to_string())),
            "missing {why}: {xss:?}"
        );
    }
    let menu_posts = output
        .sitemap
        .pages
        .iter()
        .filter(|p| p.exchange.request.raw().starts_with(b"POST /menu"))
        .count();
    assert_eq!(menu_posts, 1, "the menu itself is one page");
}
