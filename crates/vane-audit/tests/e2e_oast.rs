//! End-to-end OAST: a fixture target with planted blind vulnerabilities
//! (SSRF, blind command injection, Log4Shell-style JNDI) calls back to a
//! self-hosted listener. Blind XXE is exercised directly because the crawler
//! only issues GETs.
//!
//! Every callback here crosses a real socket: the fixture performs an actual
//! HTTP GET or DNS query against the listener started by the test.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use vane_audit::run_scan_with_oast;
use vane_core::active::ActiveCheckContext;
use vane_core::http::{HttpExchange, Request};
use vane_core::{OastConfig, ScanConfig};
use vane_oast::OastServer;

const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

fn resp_ok(ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Minimal HTTP GET used by the fixture to emulate a server-side fetch.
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

/// Emulate a vulnerable resolver: send a real DNS query to the OAST listener.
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

async fn read_request(stream: &mut TcpStream) -> (String, String) {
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
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let Ok(n) = stream.read(&mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    (head, String::from_utf8_lossy(&body).to_string())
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

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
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

/// Fixture target. Vulnerable endpoints call back to `oast_http` / `oast_dns`.
async fn vuln_server(_oast_http: SocketAddr, oast_dns: SocketAddr) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let (head, body) = read_request(&mut stream).await;
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();

                let out = match path.as_str() {
                    "/" => resp_ok(
                        "text/html",
                        "<html>\
                         <a href='/ssrf?url=http://example.com/'>ssrf</a>\
                         <a href='/cmd?c=ping'>cmd</a>\
                         <a href='/log?msg=hello'>log</a>\
                         <a href='/book'>book</a>\
                         </html>",
                    ),
                    "/ssrf" => {
                        let url = query_param(&head, "url");
                        if url.starts_with("http://") {
                            fetch(&url).await;
                            resp_ok("text/plain", "fetched")
                        } else {
                            resp_ok("text/plain", "no fetch")
                        }
                    }
                    "/cmd" => {
                        let c = query_param(&head, "c");
                        if let Some(idx) = c.find("curl ") {
                            let rest = &c[idx + 5..];
                            let url: String = rest
                                .chars()
                                .take_while(|ch| !matches!(ch, ';' | '|' | '&' | ' '))
                                .collect();
                            fetch(&url).await;
                            resp_ok("text/plain", "ran")
                        } else {
                            resp_ok("text/plain", "ok")
                        }
                    }
                    "/log" => {
                        let msg = query_param(&head, "msg");
                        let needle = "jndi:ldap://";
                        if let Some(idx) = msg.find(needle) {
                            let rest = &msg[idx + needle.len()..];
                            let host: String = rest
                                .chars()
                                .take_while(|ch| *ch != '/' && *ch != '}')
                                .collect();
                            dns_lookup(&host, oast_dns).await;
                        }
                        resp_ok("text/plain", "logged")
                    }
                    "/xml" => {
                        if let Some(idx) = body.find("SYSTEM \"http://") {
                            let rest = &body[idx + "SYSTEM \"".len()..];
                            let url: String = rest.chars().take_while(|ch| *ch != '"').collect();
                            fetch(&url).await;
                        }
                        resp_ok("text/plain", "parsed")
                    }
                    // Only takes POST, and refuses general external entities.
                    "/book" if head.starts_with("GET") => {
                        "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    "/book" => {
                        let entity = body.split("<!ENTITY % ").nth(1).unwrap_or("");
                        let url = entity.split('"').nth(1).unwrap_or("");
                        if url.starts_with("http://") {
                            fetch(url).await;
                        }
                        resp_ok("application/json", "{\"content\":null}")
                    }
                    _ => NOT_FOUND.to_string(),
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
        wait_ms: 800,
        ..Default::default()
    }
}

fn scan_cfg() -> ScanConfig {
    let mut cfg = ScanConfig::default();
    cfg.selection.light_active = true;
    cfg.selection.medium_active = true; // enables A3 (cmdi, log4shell)
    cfg.oast = oast_cfg();
    cfg.execution.max_requests_per_second = None;
    cfg
}

#[tokio::test]
async fn oast_finds_planted_blind_vulnerabilities() {
    let oast = OastServer::start(&oast_cfg()).await.unwrap();
    let base = vuln_server(oast.http_addr(), oast.dns_addr()).await;
    let cancel = CancellationToken::new();
    let progress: std::sync::Mutex<Vec<String>> = Default::default();

    let output = run_scan_with_oast(
        format!("{base}/").parse().unwrap(),
        scan_cfg(),
        cancel,
        |m| progress.lock().unwrap().push(m),
        Some(oast.clone()),
    )
    .await
    .unwrap();

    let by_id = |id: u32| output.findings.iter().find(|f| f.issue_def_id == id);
    let ids: Vec<u32> = output.findings.iter().map(|f| f.issue_def_id).collect();

    let ssrf = by_id(3146256).unwrap_or_else(|| panic!("SSRF finding missing: {ids:?}"));
    assert!(!ssrf.oast.is_empty(), "SSRF needs callback evidence");
    assert!(ssrf.oast.iter().any(|i| i.protocol == "http"));
    assert_eq!(ssrf.parameter.as_deref(), Some("url"));

    let cmdi = by_id(1048832).unwrap_or_else(|| panic!("cmdi finding missing: {ids:?}"));
    assert!(cmdi.oast.iter().any(|i| i.protocol == "http"));

    let log = by_id(3146240).unwrap_or_else(|| panic!("log4shell finding missing: {ids:?}"));
    assert!(
        log.oast.iter().any(|i| i.protocol == "dns"),
        "log4shell must be proven by a DNS callback: {:?}",
        log.oast
    );

    let xxe = by_id(1049600).unwrap_or_else(|| panic!("XXE finding missing: {ids:?}"));
    assert_eq!(xxe.url.path(), "/book");
    assert!(xxe.oast.iter().any(|i| i.protocol == "http"));

    assert!(
        progress.lock().unwrap().iter().any(|m| m.contains("OAST")),
        "progress should mention the listener"
    );
}

#[tokio::test]
async fn blind_xxe_check_proves_entity_resolution() {
    let oast = OastServer::start(&oast_cfg()).await.unwrap();
    let base = vuln_server(oast.http_addr(), oast.dns_addr()).await;

    let cfg = scan_cfg();
    let stack = vane_http::HttpStack::new(&cfg).unwrap();
    let policy = vane_http::SendPolicy::from_config(&cfg);

    let body = "<user>ada</user>";
    let authority = base.strip_prefix("http://").unwrap();
    let raw = format!(
        "POST /xml HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let url: url::Url = format!("{base}/xml").parse().unwrap();
    let request = Request::from_raw(url, bytes::Bytes::from(raw.into_bytes()));
    let response = stack.send(request.clone(), &policy).await.unwrap();
    let exchange = HttpExchange::observed(request, response);

    let ip_cfg = cfg.insertion_points.clone();
    let ips = vane_core::derive_insertion_points(&exchange.request, &ip_cfg);
    assert!(
        ips.iter()
            .any(|ip| ip.kind == vane_core::InsertionKind::EntireBody),
        "XML body should yield an entire_body insertion point"
    );

    let catalog = vane_checks::TomlCatalog::embedded();
    let mut probe_policy = policy.clone();
    probe_policy.redirect = vane_core::RedirectPolicy::AuditOnlyFirst;
    let audit_http = vane_http::StackAuditHttp::new(&stack, probe_policy);
    let check = vane_checks::blind_checks::all_blind_checks()
        .into_iter()
        .find(|c| c.id() == "xxe.oast")
        .expect("xxe check registered");

    let ctx = ActiveCheckContext {
        exchange: &exchange,
        insertion_point: None,
        insertion_points: &ips,
        catalog: &catalog,
        http: &audit_http,
        oast: Some(&oast),
        stored: None,
    };
    let findings = check.run(&ctx).await;
    assert_eq!(findings.len(), 1, "expected one XXE finding");
    assert!(!findings[0].oast.is_empty(), "XXE needs callback evidence");
    assert_eq!(findings[0].issue_def_id, 1049600);
}

#[tokio::test]
async fn blind_checks_do_nothing_without_oast() {
    let base = "http://127.0.0.1:1/".parse::<url::Url>().unwrap();
    let request = Request::get(base.clone());
    let exchange = HttpExchange::unsent(request);
    let catalog = vane_checks::TomlCatalog::embedded();

    struct NoHttp;
    impl vane_core::active::AuditHttp for NoHttp {
        fn send<'b>(
            &'b self,
            _request: Request,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<vane_core::Response>> + Send + 'b>,
        > {
            Box::pin(async { anyhow::bail!("no network in this test") })
        }
    }

    for check in vane_checks::blind_checks::all_blind_checks() {
        let ctx = ActiveCheckContext {
            exchange: &exchange,
            insertion_point: None,
            insertion_points: &[],
            catalog: &catalog,
            http: &NoHttp,
            oast: None,
            stored: None,
        };
        assert!(check.run(&ctx).await.is_empty());
    }
}
