//! End-to-end A5 smuggling/desync checks against a raw TCP fixture that
//! emulates CL.TE and TE.CL parser stalls and a response-early client-side
//! desync. Also asserts Host-scope checks run once per host even when the
//! crawl discovers multiple pages, and that a healthy server stays clean.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::issue::Confidence;
use vane_core::ScanConfig;

fn html_response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn empty_response(status: u16, reason: &str) -> String {
    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

#[derive(Clone, Copy, PartialEq)]
enum Server {
    Healthy,
    Vulnerable,
    /// Stalls only when it is told `Transfer-Encoding: xchunked`.
    FooledByDisguise,
}

/// Raw TCP fixture. In vulnerable mode:
/// - POST with CL=4 + TE:chunked stalls (CL.TE timing probe)
/// - POST with CL=6 + TE:chunked stalls (TE.CL timing probe)
/// - POST whose CL body starts with a GET request gets two responses
///   (response-early client-side desync)
/// - POST CL=0 (control) and all GETs respond normally.
///
/// `probe_count` counts the three malformed probe patterns, not control/GET,
/// nor probes with a disguised `Transfer-Encoding`.
async fn fixture(server: Server) -> (String, Arc<AtomicUsize>) {
    let vulnerable = server == Server::Vulnerable;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_count_bg = Arc::clone(&probe_count);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let probe_count = Arc::clone(&probe_count_bg);
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 2048];
                let head_end = loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if buf.len() > 32 * 1024 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut lines = head.split("\r\n");
                let mut request_line = lines.next().unwrap_or("").split_whitespace();
                let method = request_line.next().unwrap_or("GET").to_string();
                let target = request_line.next().unwrap_or("/").to_string();
                let path = target.split('?').next().unwrap_or("/");
                let mut headers = std::collections::HashMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                    }
                }
                let content_length = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let chunked = headers
                    .get("transfer-encoding")
                    .map(|v| v.to_ascii_lowercase().contains("chunked"))
                    .unwrap_or(false);

                if method == "POST" && path == "/" {
                    let timing_probe = chunked && matches!(content_length, 4 | 6);
                    let plain = head.matches("Transfer-Encoding").count() == 1
                        && head.contains("\r\nTransfer-Encoding: chunked\r\n");
                    if timing_probe && plain {
                        probe_count.fetch_add(1, Ordering::SeqCst);
                    }
                    let fooled =
                        server == Server::FooledByDisguise && head.contains(": xchunked\r\n");
                    if timing_probe && (vulnerable || fooled) {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        return;
                    }
                    // Read the declared body for desync/control classification.
                    let mut body = buf[head_end..].to_vec();
                    while body.len() < content_length {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&chunk[..n]);
                    }
                    body.truncate(content_length);
                    if body.starts_with(b"GET /vane-desync-probe ") {
                        probe_count.fetch_add(1, Ordering::SeqCst);
                        let out = if vulnerable {
                            format!(
                                "{}{}",
                                empty_response(200, "OK"),
                                empty_response(404, "Not Found")
                            )
                        } else {
                            empty_response(200, "OK")
                        };
                        let _ = stream.write_all(out.as_bytes()).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    let _ = stream.write_all(empty_response(200, "OK").as_bytes()).await;
                    let _ = stream.shutdown().await;
                    return;
                }

                let out = match path {
                    "/" => html_response("<html><a href='/other'>other</a></html>"),
                    "/other" => html_response("<html><p>other</p></html>"),
                    _ => empty_response(404, "Not Found"),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (
        format!("http://{}:{}/", addr.ip(), addr.port()),
        probe_count,
    )
}

fn intrusive_cfg() -> ScanConfig {
    let mut cfg = ScanConfig::default();
    cfg.selection.intrusive_active = true;
    cfg.execution.max_requests_per_second = None;
    cfg
}

#[tokio::test]
async fn smuggling_and_desync_probes_report_once_per_host() {
    let (base, probes) = fixture(Server::Vulnerable).await;
    let output = run_passive_scan(
        base.parse().unwrap(),
        intrusive_cfg(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    assert!(
        output.sitemap.pages.len() >= 2,
        "fixture should crawl two pages"
    );
    assert_eq!(
        probes.load(Ordering::SeqCst),
        7,
        "A5 probes should run once for the host, not once per page (CL.TE and TE.CL each confirm over two rounds and are compared once with disguised probes, plus one desync probe)"
    );
    assert!(
        !output.findings.iter().any(|f| f.issue_def_id == 9000203),
        "a stall that needs no disguise is reported once, as CL.TE or TE.CL"
    );

    let finding = |id: u32| {
        output
            .findings
            .iter()
            .find(|f| f.issue_def_id == id)
            .unwrap_or_else(|| panic!("missing finding {id}: {:?}", output.findings.len()))
    };

    let clte = finding(9000200);
    assert_eq!(clte.name, "HTTP request smuggling (CL.TE)");
    assert_eq!(clte.severity, vane_core::Severity::High);
    assert_eq!(clte.confidence, Confidence::Firm);
    assert!(clte.parameter.is_none());
    assert!(clte.detail.contains("CL.TE"), "{}", clte.detail);
    assert!(clte.detail.contains("control request"), "{}", clte.detail);
    assert_eq!(clte.evidence.len(), 3, "base + probe + control evidence");

    let tecl = finding(9000201);
    assert_eq!(tecl.name, "HTTP request smuggling (TE.CL)");
    assert_eq!(tecl.severity, vane_core::Severity::High);
    assert_eq!(tecl.confidence, Confidence::Firm);
    assert!(tecl.detail.contains("TE.CL"), "{}", tecl.detail);
    assert_eq!(tecl.evidence.len(), 3);

    let desync = finding(9000202);
    assert_eq!(desync.name, "Client-side desync");
    assert_eq!(desync.severity, vane_core::Severity::High);
    assert_eq!(desync.confidence, Confidence::Firm);
    assert!(
        desync.detail.contains("client-side desync") && desync.detail.contains("404"),
        "{}",
        desync.detail
    );
    assert_eq!(desync.evidence.len(), 2, "base + raw probe evidence");
    assert!(
        desync.evidence[1]
            .response
            .as_ref()
            .is_some_and(|r| r.raw().windows(9).any(|w| w == b"Not Found")),
        "raw evidence should retain both responses"
    );
}

#[tokio::test]
async fn a5_probes_are_gated_and_healthy_servers_stay_clean() {
    // Light tier: A5 checks never run.
    let (base, probes) = fixture(Server::Vulnerable).await;
    let output = run_passive_scan(
        base.parse().unwrap(),
        ScanConfig::default(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(probes.load(Ordering::SeqCst), 0);
    assert!(
        !output
            .findings
            .iter()
            .any(|f| matches!(f.issue_def_id, 9000200..=9000205)),
        "light tier must not run A5 probes"
    );

    // Healthy intrusive server: probes are sent but produce no findings.
    let (base, probes) = fixture(Server::Healthy).await;
    let output = run_passive_scan(
        base.parse().unwrap(),
        intrusive_cfg(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(probes.load(Ordering::SeqCst), 3);
    assert!(
        !output
            .findings
            .iter()
            .any(|f| matches!(f.issue_def_id, 9000200..=9000205)),
        "healthy server must not produce smuggling findings"
    );
}

#[tokio::test]
async fn stalls_caused_by_a_disguised_header_are_reported_as_such() {
    let (base, _) = fixture(Server::FooledByDisguise).await;
    let output = run_passive_scan(
        base.parse().unwrap(),
        intrusive_cfg(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();
    let mut found: Vec<(u32, &str)> = output
        .findings
        .iter()
        .filter(|f| matches!(f.issue_def_id, 9000200..=9000205))
        .map(|f| (f.issue_def_id, f.detail.as_str()))
        .collect();
    let (id, detail) = found.pop().expect("the disguised stall is found");
    assert_eq!(id, 9000203);
    assert!(detail.contains("an unknown value"), "{detail}");
    assert!(found.is_empty(), "{found:?}");
}

/// A site that gives every visitor a session and records the request heads.
async fn recording_site() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        let mut visitors = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            visitors += 1;
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let head = text.split("\r\n\r\n").next().unwrap().to_string();
                seen.lock().unwrap().push(head + "\r\n");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sessionid={visitors}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (base, heads)
}

#[tokio::test]
async fn every_request_says_who_is_scanning() {
    let (base, heads) = recording_site().await;
    let mut cfg = intrusive_cfg();
    cfg.http.headers.insert("X-Tester".into(), "me".into());
    cfg.http.headers.insert("X-Api-Key".into(), "s3cret".into());
    run_passive_scan(base.parse().unwrap(), cfg, CancellationToken::new(), |_| {})
        .await
        .unwrap();

    let heads = heads.lock().unwrap();
    let missing: Vec<_> = heads
        .iter()
        .filter(|h| !h.contains("\r\nx-tester: me\r\n"))
        .collect();
    assert!(missing.is_empty(), "{missing:#?}");
    // Requests written by hand were among them, without the credential.
    for (what, sign) in [
        ("framing probe", "transfer-encoding: chunked"),
        ("changed Host", "\r\nhost: vane-host-canary.test"),
        (
            "new visitor",
            "accept: text/html,*/*;q=0.8\r\nconnection: close",
        ),
    ] {
        let sent: Vec<_> = heads.iter().filter(|h| h.contains(sign)).collect();
        assert!(!sent.is_empty(), "no {what} was sent");
        assert!(sent.iter().all(|h| !h.contains("s3cret")), "{what}");
    }
}
