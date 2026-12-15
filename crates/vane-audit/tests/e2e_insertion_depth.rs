//! End-to-end deeper insertion points: a forwarded URL hides an injectable
//! query parameter inside another parameter, and a page reads a value only from
//! a cookie. With nested derivation and location swapping (the medium tier's
//! settings) both sinks are reached; without them the scan sees nothing.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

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

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn cookie_value(head: &str, name: &str) -> Option<String> {
    for pair in header(head, "cookie")?.split(';') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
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
                let path = target.split('?').next().unwrap_or("/");
                let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");

                let out = match path {
                    "/" => resp_ok(
                        "<html><a href='/proxy?next=%2Fsearch%3Fq%3Dhello'>proxy</a>\
                         <a href='/profile?tenant=guest'>profile</a></html>",
                    ),
                    // Forwards `next` as a same-origin path and renders the
                    // forwarded query's `q` value — a nested sink.
                    "/proxy" => {
                        let next = query
                            .split('&')
                            .filter_map(|kv| kv.split_once('='))
                            .find(|(k, _)| *k == "next")
                            .map(|(_, v)| percent_decode(v))
                            .unwrap_or_default();
                        match next.split_once("/search?q=") {
                            Some((_, q)) => {
                                resp_ok(&format!("<html><p>{}</p></html>", percent_decode(q)))
                            }
                            None => resp_ok("<html><p>ok</p></html>"),
                        }
                    }
                    // Reads `tenant` only from a cookie: the query value is
                    // ignored, so only location swapping reaches the sink.
                    "/profile" => match cookie_value(&head, "tenant") {
                        Some(v) => resp_ok(&format!("<html><p>{v}</p></html>")),
                        None => resp_ok("<html><p>ok</p></html>"),
                    },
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

fn depth_config() -> ScanConfig {
    let mut cfg = ScanConfig::default();
    // The medium tier's insertion-point settings (presets/tiers/medium.toml).
    cfg.insertion_points.use_nested = true;
    cfg.insertion_points.use_location_swapping = true;
    cfg
}

#[tokio::test]
async fn nested_and_swapped_points_reach_hidden_sinks() {
    let base = fixture().await;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        depth_config(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    let xss: Vec<_> = output
        .findings
        .iter()
        .filter(|f| f.issue_def_id == 2097920)
        .collect();
    let summary = output
        .findings
        .iter()
        .map(|f| (f.issue_def_id, f.url.path(), f.parameter.clone()))
        .collect::<Vec<_>>();

    let nested = xss
        .iter()
        .find(|f| f.url.path() == "/proxy" && f.parameter.as_deref() == Some("next.q"))
        .unwrap_or_else(|| panic!("missing nested-query finding: {summary:?}"));
    assert_eq!(nested.confidence, vane_core::issue::Confidence::Certain);

    let swapped = xss
        .iter()
        .find(|f| {
            f.url.path() == "/profile"
                && f.parameter
                    .as_deref()
                    .is_some_and(|p| p == "tenant@param_cookie")
        })
        .unwrap_or_else(|| panic!("missing cookie-swap finding: {summary:?}"));
    assert_eq!(swapped.confidence, vane_core::issue::Confidence::Certain);

    assert_eq!(xss.len(), 2, "unexpected extra XSS findings: {summary:?}");
}

#[tokio::test]
async fn flat_derivation_does_not_reach_hidden_sinks() {
    let base = fixture().await;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    assert!(
        !output.findings.iter().any(|f| f.issue_def_id == 2097920),
        "flat derivation must not find the nested or cookie-only sink: {:?}",
        output
            .findings
            .iter()
            .map(|f| (f.issue_def_id, f.url.path(), f.parameter.clone()))
            .collect::<Vec<_>>()
    );
}
