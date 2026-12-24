//! End-to-end tests for the additional in-band checks:
//! OS command injection (output and time based), CRLF header injection,
//! Host header injection, NoSQL operator injection, and in-band XXE. Every
//! positive endpoint has a hardened twin that must stay silent.

use std::collections::HashMap;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use vane_checks::active_checks::all_active_checks;
use vane_checks::TomlCatalog;
use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::{HttpExchange, Request};
use vane_core::{derive_insertion_points, InsertionKind, RedirectPolicy, ScanConfig};
use vane_http::{HttpStack, SendPolicy, StackAuditHttp};

const PASSWD: &str =
    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn ok(ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Emulates `sh -c "ping -c1 <host>"`: shell separators run the rest.
fn shell(host: &str) -> String {
    let mut out = format!("PING {host}\n");
    for sep in [";", "|", "$(", "`", "&&", "\n"] {
        if let Some(i) = host.find(sep) {
            let cmd = &host[i + sep.len()..];
            if let Some(j) = cmd.find("echo vc$((") {
                let rest = &cmd[j + 10..];
                let a: u64 = rest.split('*').next().unwrap_or("0").parse().unwrap_or(0);
                let b: u64 = rest
                    .split('*')
                    .nth(1)
                    .unwrap_or("0")
                    .trim_end_matches(|c: char| !c.is_ascii_digit())
                    .split(')')
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                out.push_str(&format!("vc{}vc\n", a * b));
            }
            break;
        }
    }
    out
}

fn sleep_secs(host: &str) -> Option<u64> {
    for sep in [";", "|", "$(", "`", "&&", "\n"] {
        if let Some(i) = host.find(sep) {
            let cmd = &host[i + sep.len()..];
            let j = cmd.find("sleep ")?;
            let digits: String = cmd[j + 6..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            return digits.parse().ok();
        }
    }
    None
}

const USERS: &[&str] = &["admin", "bob"];

fn nosql_lookup(v: &serde_json::Value, operators: bool) -> Result<Vec<&'static str>, ()> {
    match v {
        serde_json::Value::String(s) => Ok(USERS.iter().copied().filter(|u| u == s).collect()),
        serde_json::Value::Object(m) if operators => {
            if let Some(serde_json::Value::String(x)) = m.get("$ne") {
                return Ok(USERS.iter().copied().filter(|u| u != x).collect());
            }
            if let Some(serde_json::Value::String(x)) = m.get("$eq") {
                return Ok(USERS.iter().copied().filter(|u| u == x).collect());
            }
            Ok(vec![])
        }
        _ => Err(()),
    }
}

async fn handle(
    method: &str,
    path: &str,
    query: &str,
    headers: &HashMap<String, String>,
    body: &str,
) -> String {
    let param = |name: &str| -> String {
        query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| percent_decode(v))
            .unwrap_or_default()
    };
    match (method, path) {
        ("GET", "/cmd") => ok("text/plain", &shell(&param("host"))),
        ("GET", "/cmd-safe") => ok("text/html", &format!("<pre>PING {}</pre>", html_escape(&param("host")))),
        // The database error is hidden: `quotes` fails on an unbalanced quote
        // like a SQL string would, `quotes-safe` fails on any quote.
        ("GET", "/quotes") | ("GET", "/quotes-safe") => {
            let q = param("q");
            if (path == "/quotes" && !is_sql_string(&q))
                || (path == "/quotes-safe" && q.contains('\''))
            {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nError".into()
            } else {
                ok("text/plain", "no results")
            }
        }
        // A page that answers with one word, like a login or stock check.
        ("GET", "/exists") | ("GET", "/exists-safe") => {
            let id = param("id");
            let found = match id.split_once(" AND ") {
                Some((id, condition)) if path == "/exists" => {
                    id == "1" && condition.split_once('=').is_some_and(|(a, b)| a == b)
                }
                _ => id == "1",
            };
            ok("application/json", &format!("{{ \"isPresent\": {found}}}"))
        }
        // The record is looked up by query, then the raw value is compared
        // again: with any condition the page is not the normal one. The word
        // search finds one more page for every known word.
        ("GET", "/page-by-id") => {
            let id = param("id");
            let holds = |c: &str| {
                let at = c.find(['=', '<', '>']).unwrap_or(c.len());
                let (a, b) = (&c[..at], c.get(at + 1..).unwrap_or(""));
                match c.as_bytes().get(at) {
                    Some(b'=') => a == b,
                    Some(b'<') => a < b,
                    Some(b'>') => a > b,
                    _ => false,
                }
            };
            let body = match id.split_once(" AND ") {
                None if id == "1" => "<h1>Welcome</h1><p>All about the first page</p>",
                Some(("1", c)) if holds(c) => "<h1></h1><p></p>",
                _ => "<h1>Nothing here</h1><p>That page does not exist</p>",
            };
            ok("text/html", body)
        }
        // The database error becomes a sentence on a normal page. The other
        // one refuses every quote, which is no injection.
        ("GET", "/user-search") | ("GET", "/user-search-safe") => {
            let failed = match path {
                "/user-search" => !is_sql_string(&param("id")),
                _ => param("id").contains('\''),
            };
            let message = if failed { "Internal problem" } else { "User not found" };
            // The page repeats what was searched for, as it stood in the URL.
            ok("text/html", &format!("<h1>Search</h1><p>{message}</p>{query}"))
        }
        // A command line instead of a statement, with the value bare or
        // between quotes: an open quote is an error here as well.
        ("GET", "/ping") | ("GET", "/ping-quoted") => {
            let line = match path {
                "/ping" => param("id"),
                _ => format!("'{}'", param("id")),
            };
            // Like a command that accepts nothing but the right value.
            let message = match shell_word(&line).as_deref() {
                Some("ann") => "Host found",
                _ => "Internal problem",
            };
            ok("text/html", &format!("<h1>Ping</h1><p>{message}</p>{line}"))
        }
        // The right password is what makes this one fail.
        ("GET", "/confirm") => {
            let password = param("id");
            match password == "secret" || !is_sql_string(&password) {
                true => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                false => ok("text/html", "<p>wrong password</p>"),
            }
        }
        ("GET", "/word-search") => {
            let mut words: Vec<String> = param("id")
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| !w.is_empty())
                .map(|w| format!("<li>entry about {w}</li>"))
                .collect();
            words.sort();
            words.dedup();
            let rows = "<li>found another match here</li>".repeat(words.len());
            ok("text/html", &format!("<ul>{rows}</ul>"))
        }
        // `files` reads from an archive: `..` is followed, but no system file
        // can be reached. `files-stripped` removes `../`, `files-base` keeps
        // only the last part of the name.
        ("GET", "/files") | ("GET", "/files-stripped") | ("GET", "/files-base") => {
            let name = param("doc");
            let name = match path {
                "/files" => {
                    let mut parts: Vec<&str> = Vec::new();
                    for part in name.split('/') {
                        if part == ".." {
                            parts.pop();
                        } else {
                            parts.push(part);
                        }
                    }
                    parts.join("/")
                }
                "/files-stripped" => name.replace("../", ""),
                _ => name.rsplit('/').next().unwrap_or("").to_string(),
            };
            ok("text/plain", if name == "info.json" { "the quarterly numbers" } else { "" })
        }
        // Filters in front of a file read, each with one way through.
        ("GET", "/filter-prefix") => {
            let name = param("doc");
            let through = name.starts_with("docs/en/") && name.ends_with("../etc/passwd");
            ok("text/plain", if through { PASSWD } else { "no such file" })
        }
        ("GET", "/filter-name") => {
            let name = param("doc");
            let through = !query.contains("..")
                && !query.to_ascii_lowercase().contains("%2f")
                && name.contains("info.json")
                && name.split('\0').next().is_some_and(|n| n.ends_with("../etc/passwd"));
            ok("text/plain", if through { PASSWD } else { "no such file" })
        }
        ("GET", p) if p.starts_with("/level/") => ok("text/html", "<h1>Level changed</h1>"),
        ("GET", "/cmd-time") => {
            if let Some(s) = sleep_secs(&param("host")) {
                tokio::time::sleep(Duration::from_secs(s)).await;
            }
            ok("text/plain", "PING done")
        }
        ("GET", "/crlf") => {
            let lang = param("lang");
            let body = "ok";
            format!(
                "HTTP/1.1 200 OK\r\nContent-Language: {lang}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        ("GET", "/crlf-safe") => {
            let lang: String = param("lang").chars().filter(|c| *c != '\r' && *c != '\n').collect();
            let body = "ok";
            format!(
                "HTTP/1.1 200 OK\r\nContent-Language: {lang}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        ("GET", "/host") => {
            let host = headers
                .get("x-forwarded-host")
                .or_else(|| headers.get("host"))
                .cloned()
                .unwrap_or_default();
            format!("HTTP/1.1 302 Found\r\nLocation: http://{host}/home\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        }
        ("GET", "/host-safe") => {
            "HTTP/1.1 302 Found\r\nLocation: /home\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        }
        ("POST", "/nosql") | ("POST", "/nosql-safe") => {
            let operators = path == "/nosql";
            let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            match nosql_lookup(&v["user"], operators) {
                Ok(found) if found.is_empty() => ok("application/json", r#"{"users":[],"message":"no match"}"#),
                Ok(found) => ok(
                    "application/json",
                    &format!(r#"{{"users":{},"message":"profile listing for matched accounts"}}"#, serde_json::to_string(&found).unwrap()),
                ),
                Err(()) => "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"error\":\"type\"}\n".to_string(),
            }
        }
        ("POST", "/xxe") | ("POST", "/xxe-safe") => {
            let resolves = path == "/xxe" && body.contains("SYSTEM \"file:///etc/passwd\"");
            let name = body
                .split("<name>")
                .nth(1)
                .and_then(|r| r.split("</name>").next())
                .unwrap_or("");
            let shown = if resolves && name == "&vanexxe;" {
                PASSWD.to_string()
            } else {
                html_escape(name)
            };
            ok("application/xml", &format!("<result><hello>{shown}</hello></result>"))
        }
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    }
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
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let mut lines = head.split("\r\n");
                let mut rl = lines.next().unwrap_or("").split_whitespace();
                let method = rl.next().unwrap_or("GET").to_string();
                let target = rl.next().unwrap_or("/").to_string();
                let (path, query) = match target.split_once('?') {
                    Some((p, q)) => (p.to_string(), q.to_string()),
                    None => (target.clone(), String::new()),
                };
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((n, v)) = line.split_once(':') {
                        headers.insert(n.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let len = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0usize);
                let mut body = buf[head_end..].to_vec();
                while body.len() < len {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&body).to_string();
                let out = handle(&method, &path, &query, &headers, &body).await;
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn cfg() -> ScanConfig {
    let mut c = ScanConfig::default();
    c.execution.max_requests_per_second = None;
    c.execution.redirect = RedirectPolicy::Never;
    c
}

async fn exchange(stack: &HttpStack, policy: &SendPolicy, req: Request) -> HttpExchange {
    let resp = stack.send(req.clone(), policy).await.unwrap();
    HttpExchange::observed(req, resp)
}

fn post(url: &str, ct: &str, body: &str) -> Request {
    let u: url::Url = url.parse().unwrap();
    let raw = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        u.path(),
        u.host_str().unwrap(),
        u.port().unwrap(),
        body.len()
    );
    Request::from_raw(u, Bytes::from(raw))
}

async fn run(
    check_id: &str,
    ex: &HttpExchange,
    http: &StackAuditHttp<'_>,
    point: Option<(InsertionKind, &str)>,
) -> Vec<vane_core::Finding> {
    let catalog = TomlCatalog::embedded();
    let ips = derive_insertion_points(&ex.request, &cfg().insertion_points);
    let ip = point.map(|(kind, name)| {
        ips.iter()
            .find(|ip| ip.kind == kind && ip.name == name)
            .unwrap_or_else(|| panic!("missing {kind:?} {name}: {ips:?}"))
    });
    let check: Box<dyn ActiveCheck> = all_active_checks()
        .into_iter()
        .find(|c| c.id() == check_id)
        .unwrap();
    let ctx = ActiveCheckContext {
        exchange: ex,
        insertion_point: ip,
        insertion_points: &ips,
        catalog: &catalog,
        http,
        oast: None,
        stored: None,
    };
    check.run(&ctx).await
}

/// Whether `'value'` is one complete SQL string.
fn is_sql_string(value: &str) -> bool {
    !value.replace("''", "").contains('\'')
}

/// The word a shell makes of `line`, or `None` for a syntax error.
fn shell_word(line: &str) -> Option<String> {
    let (mut word, mut quoted, mut chars) = (String::new(), false, line.chars().peekable());
    while let Some(c) = chars.next() {
        match c {
            '\'' => quoted = !quoted,
            _ if quoted => word.push(c),
            ')' => return None,
            // No variable is set.
            '$' => while chars.next_if(char::is_ascii_alphanumeric).is_some() {},
            '\\' => word.extend(chars.next()),
            _ => word.push(c),
        }
    }
    (!quoted).then_some(word)
}

#[tokio::test]
async fn command_injection_output_and_time() {
    let base = fixture().await;
    let c = cfg();
    let stack = HttpStack::new(&c).unwrap();
    let policy = SendPolicy::from_config(&c);
    let http = StackAuditHttp::new(&stack, policy.clone());
    let q = Some((InsertionKind::ParamUrl, "host"));

    let ex = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/cmd?host=example.org").parse().unwrap()),
    )
    .await;
    let f = run("cmdi.echo", &ex, &http, q).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].issue_def_id, 1048832);

    let safe = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/cmd-safe?host=example.org").parse().unwrap()),
    )
    .await;
    assert!(
        run("cmdi.echo", &safe, &http, q).await.is_empty(),
        "reflection is not execution"
    );

    let timed = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/cmd-time?host=example.org").parse().unwrap()),
    )
    .await;
    let f = run("cmdi.time", &timed, &http, q).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].evidence.len(), 4);
}

#[tokio::test]
async fn crlf_and_host_header_injection() {
    let base = fixture().await;
    let c = cfg();
    let stack = HttpStack::new(&c).unwrap();
    let policy = SendPolicy::from_config(&c);
    let http = StackAuditHttp::new(&stack, policy.clone());
    let lang = Some((InsertionKind::ParamUrl, "lang"));

    let ex = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/crlf?lang=en").parse().unwrap()),
    )
    .await;
    let f = run("crlf.header_injection", &ex, &http, lang).await;
    assert_eq!(f.len(), 1, "{f:?}");
    let safe = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/crlf-safe?lang=en").parse().unwrap()),
    )
    .await;
    assert!(run("crlf.header_injection", &safe, &http, lang)
        .await
        .is_empty());

    let ex = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/host").parse().unwrap()),
    )
    .await;
    let f = run("host.header_injection", &ex, &http, None).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("X-Forwarded-Host"), "{}", f[0].detail);
    let safe = exchange(
        &stack,
        &policy,
        Request::get(format!("{base}/host-safe").parse().unwrap()),
    )
    .await;
    assert!(run("host.header_injection", &safe, &http, None)
        .await
        .is_empty());
}

#[tokio::test]
async fn nosql_operator_injection_and_xxe() {
    let base = fixture().await;
    let c = cfg();
    let stack = HttpStack::new(&c).unwrap();
    let policy = SendPolicy::from_config(&c);
    let http = StackAuditHttp::new(&stack, policy.clone());
    let user = Some((InsertionKind::ParamJson, "user"));

    let ex = exchange(
        &stack,
        &policy,
        post(
            &format!("{base}/nosql"),
            "application/json",
            r#"{"user":"bob"}"#,
        ),
    )
    .await;
    let f = run("nosqli.operator", &ex, &http, user).await;
    assert_eq!(f.len(), 1, "{f:?}");
    let safe = exchange(
        &stack,
        &policy,
        post(
            &format!("{base}/nosql-safe"),
            "application/json",
            r#"{"user":"bob"}"#,
        ),
    )
    .await;
    assert!(run("nosqli.operator", &safe, &http, user).await.is_empty());

    let xml = r#"<?xml version="1.0"?><hello><name>world</name></hello>"#;
    let ex = exchange(
        &stack,
        &policy,
        post(&format!("{base}/xxe"), "application/xml", xml),
    )
    .await;
    let f = run("xxe.inband", &ex, &http, None).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("/etc/passwd"));
    let safe = exchange(
        &stack,
        &policy,
        post(&format!("{base}/xxe-safe"), "application/xml", xml),
    )
    .await;
    assert!(run("xxe.inband", &safe, &http, None).await.is_empty());
}

#[tokio::test]
async fn hidden_sql_errors_are_found_by_quote_parity() {
    let base = fixture().await;
    let c = cfg();
    let stack = HttpStack::new(&c).unwrap();
    let policy = SendPolicy::from_config(&c);
    let http = StackAuditHttp::new(&stack, policy.clone());
    let q = Some((InsertionKind::ParamUrl, "q"));
    for (path, expected) in [("quotes", 1), ("quotes-safe", 0)] {
        let url = format!("{base}/{path}?q=apple").parse().unwrap();
        let ex = exchange(&stack, &policy, Request::get(url)).await;
        let f = run("sqli.error", &ex, &http, q).await;
        assert_eq!(f.len(), expected, "{path}: {f:?}");
    }
}

/// Findings of `check` for the page `path`, tested at query parameter `name`.
async fn findings(
    base: &str,
    check: &str,
    path: &str,
    name: Option<&str>,
) -> Vec<vane_core::Finding> {
    let c = cfg();
    let stack = HttpStack::new(&c).unwrap();
    let policy = SendPolicy::from_config(&c);
    let http = StackAuditHttp::new(&stack, policy.clone());
    let url = format!("{base}{path}").parse().unwrap();
    let ex = exchange(&stack, &policy, Request::get(url)).await;
    run(
        check,
        &ex,
        &http,
        name.map(|n| (InsertionKind::ParamUrl, n)),
    )
    .await
}

#[tokio::test]
async fn blind_sql_injection_is_found_when_one_word_changes() {
    let base = fixture().await;
    let f = findings(&base, "sqli.boolean", "/exists?id=1", Some("id")).await;
    assert_eq!(f.len(), 1, "{f:?}");
    let f = findings(&base, "sqli.boolean", "/exists-safe?id=1", Some("id")).await;
    assert!(f.is_empty(), "{f:?}");
}

#[tokio::test]
async fn blind_sql_injection_is_found_when_no_condition_gives_the_normal_page() {
    let base = fixture().await;
    let f = findings(&base, "sqli.boolean", "/page-by-id?id=1", Some("id")).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("a page of its own"), "{}", f[0].detail);
    let f = findings(&base, "sqli.boolean", "/word-search?id=1", Some("id")).await;
    assert!(f.is_empty(), "{f:?}");
}

#[tokio::test]
async fn a_database_error_in_other_words_shows_by_counting_quotes() {
    let base = fixture().await;
    let f = findings(&base, "sqli.error", "/user-search?id=ann", Some("id")).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(
        f[0].detail.contains("led to the same page"),
        "{}",
        f[0].detail
    );
    let f = findings(&base, "sqli.error", "/confirm?id=secret", Some("id")).await;
    assert_eq!(f.len(), 1, "{f:?}");
    for page in [
        "/user-search-safe?id=ann",
        "/word-search?id=ann",
        "/ping?id=ann",
        "/ping-quoted?id=ann",
    ] {
        let f = findings(&base, "sqli.error", page, Some("id")).await;
        assert!(f.is_empty(), "{page}: {f:?}");
    }
}

#[tokio::test]
async fn followed_dot_segments_are_reported_without_a_system_file() {
    let base = fixture().await;
    let f = findings(&base, "traversal.file", "/files?doc=info.json", Some("doc")).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].severity, vane_core::Severity::Medium);
    for path in ["/files-stripped", "/files-base"] {
        let page = format!("{path}?doc=info.json");
        let f = findings(&base, "traversal.file", &page, Some("doc")).await;
        assert!(f.is_empty(), "{path}: {f:?}");
    }
}

#[tokio::test]
async fn traversal_gets_past_prefix_and_name_filters() {
    let base = fixture().await;
    for page in [
        "/filter-prefix?doc=docs/en/a.txt",
        "/filter-name?doc=info.json",
    ] {
        let f = findings(&base, "traversal.file", page, Some("doc")).await;
        assert_eq!(f.len(), 1, "{page}: {f:?}");
        assert!(f[0].detail.contains("/etc/passwd"), "{}", f[0].detail);
    }
}

#[tokio::test]
async fn routes_that_take_any_text_have_no_backup_files() {
    let base = fixture().await;
    let f = findings(&base, "disclosure.backup", "/level/easy", None).await;
    assert!(f.is_empty(), "{f:?}");
}
