//! End-to-end JNDI / OGNL / SpEL gadget-chain checks: fixture endpoints emulate
//! evaluating Java expression expressions and perform real DNS or HTTP
//! callbacks against a self-hosted OAST listener. Proves A3 gating and no
//! cross-family reporting.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use vane_audit::run_scan_with_oast;
use vane_core::{OastConfig, ScanConfig};
use vane_oast::OastServer;

fn resp_ok(ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

async fn fetch(url: &str) {
    let Some(rest) = url.strip_prefix("http://") else {
        return;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (authority, 80),
    };
    let Ok(mut stream) = TcpStream::connect((host, port)).await else {
        return;
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes()).await;
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf).await;
}

async fn dns_lookup(name: &str, dns: SocketAddr) {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let query = vane_oast::build_dns_query(name, 0x4242);
    if sock.send_to(&query, dns).await.is_err() {
        return;
    }
    let mut buf = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(1), sock.recv(&mut buf)).await;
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

fn query_param(head: &str, name: &str) -> String {
    let target = head.split_whitespace().nth(1).unwrap_or("/");
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| percent_decode(v))
        .unwrap_or_default()
}

fn quoted_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let start = text.find(marker)? + marker.len();
    text[start..].split('\'').next()
}

fn http_url(text: &str) -> Option<String> {
    let start = text.find("http://")?;
    Some(
        text[start..]
            .chars()
            .take_while(|c| !matches!(c, '\'' | '"' | ')' | ';' | '`' | ' ' | '}' | ']'))
            .collect(),
    )
}

/// Fixture that emulates vulnerable servers evaluating OGNL, SpEL, and JNDI
/// payloads by performing real DNS/HTTP callbacks. Each endpoint only acts on
/// its own expression language, so cross-family probes stay silent.
async fn fixture(oast_dns: SocketAddr) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();
                let out = match path.as_str() {
                    "/" => resp_ok(
                        "text/html",
                        "<html>\
                         <a href='/ognl?expr=hello'>ognl</a>\
                         <a href='/spel?expr=hello'>spel</a>\
                         <a href='/log?msg=hello'>log</a>\
                         <a href='/safe?expr=hello'>safe</a>\
                         </html>",
                    ),
                    "/ognl" => {
                        let expr = query_param(&head, "expr");
                        if expr.contains("@java.net.InetAddress@getByName") {
                            if let Some(host) = quoted_after(&expr, "getByName('") {
                                dns_lookup(host, oast_dns).await;
                            }
                        }
                        if expr.contains("@java.lang.Runtime@getRuntime")
                            || expr.contains("@java.net.URL@")
                        {
                            if let Some(url) = http_url(&expr) {
                                fetch(&url).await;
                            }
                        }
                        resp_ok("text/plain", "evaluated")
                    }
                    "/spel" => {
                        let expr = query_param(&head, "expr");
                        if expr.contains("T(java.net.InetAddress).getByName") {
                            if let Some(host) = quoted_after(&expr, "getByName('") {
                                dns_lookup(host, oast_dns).await;
                            }
                        }
                        if expr.contains("T(java.lang.Runtime).getRuntime")
                            || expr.contains("new java.net.URL")
                        {
                            if let Some(url) = http_url(&expr) {
                                fetch(&url).await;
                            }
                        }
                        resp_ok("text/plain", "evaluated")
                    }
                    "/log" => {
                        let msg = query_param(&head, "msg");
                        let mentions_jndi = msg.contains("jndi") || msg.contains("ndi:");
                        if mentions_jndi {
                            if let Some((_, after)) = msg.split_once("://") {
                                let host: String = after
                                    .chars()
                                    .take_while(|c| !matches!(c, '/' | '}' | ' '))
                                    .collect();
                                if !host.is_empty() {
                                    dns_lookup(&host, oast_dns).await;
                                }
                            }
                        }
                        resp_ok("text/plain", "logged")
                    }
                    "/safe" => resp_ok("text/plain", "safe"),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

fn oast_cfg() -> OastConfig {
    OastConfig {
        enabled: true,
        zone: "oast.vane.test".into(),
        wait_ms: 150,
        ..Default::default()
    }
}

#[tokio::test]
async fn gadget_checks_confirm_jndi_ognl_and_spel_callbacks() {
    let oast = OastServer::start(&oast_cfg()).await.unwrap();
    let base = fixture(oast.dns_addr()).await;
    let mut cfg = ScanConfig::default();
    cfg.selection.medium_active = true; // enables A3 gadget / JNDI checks
    cfg.oast = oast_cfg();
    cfg.execution.max_requests_per_second = None;

    let output = run_scan_with_oast(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
        Some(oast.clone()),
    )
    .await
    .unwrap();

    let el: Vec<_> = output
        .findings
        .iter()
        .filter(|f| f.issue_def_id == 1052448)
        .collect();
    let ognl = el
        .iter()
        .find(|f| f.url.path() == "/ognl")
        .unwrap_or_else(|| panic!("missing OGNL finding: {:?}", output.findings.len()));
    assert_eq!(ognl.parameter.as_deref(), Some("expr"));
    assert!(!ognl.oast.is_empty(), "OGNL needs callback evidence");
    assert!(
        ognl.oast
            .iter()
            .all(|i| matches!(i.protocol.as_str(), "dns" | "http")),
        "unexpected OGNL protocols: {:?}",
        ognl.oast
    );
    assert!(
        ognl.detail.contains("OGNL") || ognl.detail.contains("ognl"),
        "detail should name OGNL: {}",
        ognl.detail
    );

    let spel = el
        .iter()
        .find(|f| f.url.path() == "/spel")
        .unwrap_or_else(|| panic!("missing SpEL finding"));
    assert_eq!(spel.parameter.as_deref(), Some("expr"));
    assert!(!spel.oast.is_empty(), "SpEL needs callback evidence");
    assert!(
        spel.detail.contains("SpEL") || spel.detail.contains("spel"),
        "detail should name SpEL: {}",
        spel.detail
    );

    let jndi: Vec<_> = output
        .findings
        .iter()
        .filter(|f| f.issue_def_id == 3146240)
        .collect();
    let log = jndi
        .iter()
        .find(|f| f.url.path() == "/log")
        .unwrap_or_else(|| panic!("missing JNDI finding"));
    assert_eq!(log.parameter.as_deref(), Some("msg"));
    assert!(
        log.oast.iter().any(|i| i.protocol == "dns"),
        "JNDI must be proven by DNS callback: {:?}",
        log.oast
    );

    // No cross-family callbacks and no finding on the inert control page.
    for f in &output.findings {
        if matches!(f.issue_def_id, 1052448 | 3146240) {
            assert_ne!(f.url.path(), "/safe", "inert page must stay clean");
        }
        if f.issue_def_id == 3146240 {
            assert_eq!(f.url.path(), "/log", "JNDI fired on wrong endpoint");
        }
    }
    let ognl_count = el.iter().filter(|f| f.url.path() == "/ognl").count();
    let spel_count = el.iter().filter(|f| f.url.path() == "/spel").count();
    assert_eq!(
        (ognl_count, spel_count),
        (1, 1),
        "expected one merged finding per endpoint"
    );
}

#[tokio::test]
async fn gadget_checks_require_medium_or_higher() {
    let oast = OastServer::start(&oast_cfg()).await.unwrap();
    let base = fixture(oast.dns_addr()).await;
    let mut cfg = ScanConfig {
        oast: oast_cfg(),
        ..Default::default() // light: A1/A2 only
    };
    cfg.execution.max_requests_per_second = None;

    let output = run_scan_with_oast(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
        Some(oast.clone()),
    )
    .await
    .unwrap();
    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();
    assert!(
        !ids.contains(&1052448),
        "light tier must not run A3 OGNL/SpEL gadget checks: {ids:?}"
    );
    assert!(
        !ids.contains(&3146240),
        "light tier must not run A3 JNDI checks: {ids:?}"
    );
}
