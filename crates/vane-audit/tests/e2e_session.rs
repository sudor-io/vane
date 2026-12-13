//! End-to-end authenticated scan: a fixture with a login form and a protected
//! page that only authenticated clients can discover. The protected page
//! reflects a query parameter, so a session-enabled scan produces a reflected
//! XSS finding there; a scan without a session never reaches the page.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use vane_audit::run_passive_scan;
use vane_core::ScanConfig;

async fn read_http(stream: &mut TcpStream) -> (String, String) {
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

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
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

fn html(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn redirect(location: &str, cookie: Option<&str>) -> String {
    let cookie = cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\n{cookie}Content-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

async fn fixture() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let (head, body) = read_http(&mut stream).await;
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/");
                let method = head.split_whitespace().next().unwrap_or("GET");
                let authed = header_value(&head, "cookie")
                    .is_some_and(|c| c.split(';').any(|kv| kv.trim() == "sid=ok"));

                let response = match (method, path) {
                    ("POST", "/login") => {
                        if body.contains("username=ada") && body.contains("password=selene") {
                            redirect("/", Some("sid=ok; Path=/; HttpOnly"))
                        } else {
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        }
                    }
                    ("GET", "/") => {
                        let body = if authed {
                            "<html><body>Welcome, ada\n<a href='/account?q=hello'>account</a></body></html>"
                        } else {
                            "<html><body>Public\n<a href='/login'>login</a></body></html>"
                        };
                        html(body)
                    }
                    ("GET", "/login") => html("<html><body>login form</body></html>"),
                    ("GET", "/account") => {
                        if !authed {
                            redirect("/login", None)
                        } else {
                            let q = query_param(&head, "q");
                            html(&format!(
                                "<html><body><p>You searched for {q}</p></body></html>"
                            ))
                        }
                    }
                    _ => NOT_FOUND.to_string(),
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}", addr.ip(), addr.port())
}

fn scan_cfg() -> ScanConfig {
    let mut cfg = ScanConfig::default();
    cfg.selection.medium_active = true;
    cfg.execution.max_requests_per_second = None;
    cfg
}

#[tokio::test]
async fn authenticated_scan_reaches_protected_page_and_finds_xss() {
    let base = fixture().await;
    let mut cfg = scan_cfg();
    cfg.session.enabled = true;
    cfg.session.login_url = Some(format!("{base}/login"));
    cfg.session.username = Some("ada".into());
    cfg.session.password = Some("selene".into());
    cfg.session.success_indicator = Some("Welcome, ada".into());

    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        cfg,
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    let session = output.session.as_ref().expect("session info recorded");
    assert!(session.authenticated, "{session:?}");
    assert!(
        output
            .sitemap
            .pages
            .iter()
            .any(|p| p.exchange.request.url.path() == "/account"),
        "authenticated crawler should discover /account"
    );
    let xss = output
        .findings
        .iter()
        .find(|f| f.issue_def_id == 2097920)
        .unwrap_or_else(|| {
            let urls: Vec<_> = output.findings.iter().map(|f| f.url.as_str()).collect();
            panic!("reflected XSS on the protected page missing; findings: {urls:?}")
        });
    assert!(xss.url.path() == "/account");
}

#[tokio::test]
async fn unauthenticated_scan_never_sees_the_protected_page() {
    // Same fixture, no session config: the homepage does not link /account,
    // so the protected page stays out of the site map and no XSS is raised.
    let base = fixture().await;
    let output = run_passive_scan(
        format!("{base}/").parse().unwrap(),
        scan_cfg(),
        CancellationToken::new(),
        |_| {},
    )
    .await
    .unwrap();

    assert!(output.session.is_none());
    assert!(
        output
            .sitemap
            .pages
            .iter()
            .all(|p| p.exchange.request.url.path() != "/account"),
        "unauthenticated crawl must not reach /account"
    );
    assert!(
        output.findings.iter().all(|f| f.issue_def_id != 2097920),
        "no reflected XSS without authentication"
    );
}
