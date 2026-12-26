//! Forms whose token is valid once or for one session, and two accounts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use vane_core::issue::{Confidence, Finding};
use vane_core::ScanConfig;

const REFLECTED_XSS: u32 = 2097920;
const ACCESS: u32 = 9000429;

struct Req {
    method: String,
    path: String,
    params: HashMap<String, String>,
    cookies: HashMap<String, String>,
}

fn page(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn serve(answer: impl Fn(Req) -> String + Send + Sync + 'static) -> url::Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let header = |name: &str| {
                            head.lines()
                                .filter_map(|l| l.split_once(':'))
                                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                                .map_or(String::new(), |(_, v)| v.trim().to_string())
                        };
                        if body.len() >= header("content-length").parse().unwrap_or(0) {
                            let mut line = head.split(' ');
                            let method = line.next().unwrap_or("").to_string();
                            let target = line.next().unwrap_or("/");
                            let (path, query) = target.split_once('?').unwrap_or((target, ""));
                            let params = [query, body]
                                .iter()
                                .flat_map(|s| {
                                    url::form_urlencoded::parse(s.as_bytes()).into_owned()
                                })
                                .collect();
                            let cookies = header("cookie")
                                .split("; ")
                                .filter_map(|c| c.split_once('='))
                                .map(|(n, v)| (n.to_string(), v.to_string()))
                                .collect();
                            let reply = answer(Req {
                                method,
                                path: path.to_string(),
                                params,
                                cookies,
                            });
                            let _ = stream.write_all(reply.as_bytes()).await;
                            let _ = stream.shutdown().await;
                            return;
                        }
                    }
                    if n == 0 {
                        return;
                    }
                }
            });
        }
    });
    base.parse().unwrap()
}

async fn scan(target: url::Url, cfg: ScanConfig) -> (Vec<Finding>, String) {
    let messages = Mutex::new(Vec::new());
    let output = vane_audit::run_passive_scan(target, cfg, CancellationToken::new(), |m| {
        messages.lock().unwrap().push(m)
    })
    .await
    .unwrap();
    let messages = messages.into_inner().unwrap().join("\n");
    (output.findings, messages)
}

#[derive(Default)]
struct Tokens {
    next: u64,
    /// Valid token of each session.
    valid: HashMap<String, String>,
}

/// `/once` takes a token once and replaces it whenever the form is shown;
/// `/session` keeps one token per session.
async fn token_site() -> url::Url {
    let state = Mutex::new(Tokens::default());
    serve(move |r| {
        let mut s = state.lock().unwrap();
        s.next += 1;
        let fresh = format!("{:016x}", s.next.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let (sid, set) = match r.cookies.get("sid") {
            Some(sid) => (sid.clone(), String::new()),
            None => (fresh.clone(), format!("Set-Cookie: sid={fresh}; Path=/\r\n")),
        };
        let key = format!("{} {sid}", r.path);
        let once = r.path == "/once";
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/") => page("200 OK", &set, "<a href=/once>1</a><a href=/session>2</a>"),
            ("GET", "/once" | "/session") => {
                if once || !s.valid.contains_key(&key) {
                    s.valid.insert(key.clone(), fresh);
                }
                let form = format!(
                    "<form method=post><input type=hidden name=csrf value={}><input name=note value=hello></form>",
                    s.valid[&key]
                );
                page("200 OK", &set, &form)
            }
            ("POST", "/once" | "/session") => {
                let valid = s.valid.get(&key).cloned();
                if valid.is_none() || r.params.get("csrf") != valid.as_ref() {
                    return page("403 Forbidden", &set, "invalid token");
                }
                if once {
                    s.valid.remove(&key);
                }
                let note = r.params.get("note").cloned().unwrap_or_default();
                page("200 OK", &set, &format!("<p>Saved: {note}</p>"))
            }
            _ => page("404 Not Found", "", "none"),
        }
    })
    .await
}

#[tokio::test]
async fn probes_carry_a_current_form_token() {
    let (findings, messages) = scan(token_site().await, ScanConfig::default()).await;
    let mut hit: Vec<&str> = findings
        .iter()
        .filter(|f| f.issue_def_id == REFLECTED_XSS && f.parameter.as_deref() == Some("note"))
        .map(|f| f.url.path())
        .collect();
    hit.sort();
    assert_eq!(hit, ["/once", "/session"], "{messages}");
}

#[tokio::test]
async fn a_form_page_that_stops_answering_does_not_hold_up_every_probe() {
    // How often the form was asked for, and how often it was sent.
    let asked = Arc::new(Mutex::new((0, 0)));
    let count = asked.clone();
    let site = serve(move |r| {
        let mut n = count.lock().unwrap();
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/") => page("200 OK", "", "<a href=/edit>1</a>"),
            ("GET", "/edit") => {
                n.0 += 1;
                match n.0 {
                    1 => page("200 OK", "", "<form method=post action=/save><input type=hidden name=csrf value=9f86d081884c7d659a2feaa0c55ad015><input name=note value=hello></form>"),
                    _ => page("200 OK", "", "busy"),
                }
            }
            ("POST", "/save") => {
                n.1 += 1;
                let note = r.params.get("note").cloned().unwrap_or_default();
                page("200 OK", "", &format!("<p>Saved: {note}</p>"))
            }
            _ => page("404 Not Found", "", "none"),
        }
    })
    .await;
    let (findings, messages) = scan(site, ScanConfig::default()).await;
    let hit = |f: &&Finding| f.issue_def_id == REFLECTED_XSS && f.url.path() == "/save";
    assert!(findings.iter().any(|f| hit(&f)), "{messages}");
    let (read, sent) = *asked.lock().unwrap();
    assert!(read < sent, "form read {read} times for {sent} submissions");
}

/// A token that did not change is not read again after each rejected probe.
#[tokio::test]
async fn rejected_probes_do_not_ask_for_the_same_token_again() {
    // How often each form was asked for: `/strict` rejects many probes,
    // `/lenient` none.
    let asked = Arc::new(Mutex::new(HashMap::<String, i32>::new()));
    let count = asked.clone();
    let site = serve(move |r| {
        let form = |name: &str| {
            format!("<form method=post action=/{name}/save><input type=hidden name=csrf value=9f86d081884c7d659a2feaa0c55ad015><input name=note value=hello></form>")
        };
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/") => page("200 OK", "", "<a href=/strict>1</a><a href=/lenient>2</a>"),
            ("GET", "/strict" | "/lenient") => {
                *count.lock().unwrap().entry(r.path.clone()).or_default() += 1;
                page("200 OK", "", &form(&r.path[1..]))
            }
            ("POST", "/strict/save" | "/lenient/save") => {
                let note = r.params.get("note").cloned().unwrap_or_default();
                let bad = note.contains(['.', '\'', '|', ';']);
                match bad && r.path.starts_with("/strict") {
                    true => page("403 Forbidden", "", "not allowed"),
                    false => page("200 OK", "", &format!("<p>Saved: {note}</p>")),
                }
            }
            _ => page("404 Not Found", "", "none"),
        }
    })
    .await;
    let (findings, messages) = scan(site, ScanConfig::default()).await;
    let hit = |f: &&Finding| f.issue_def_id == REFLECTED_XSS && f.url.path() == "/strict/save";
    assert!(findings.iter().any(|f| hit(&f)), "{messages}");
    let asked = asked.lock().unwrap();
    let extra = asked["/strict"] - asked["/lenient"];
    assert!(extra <= 5, "{asked:?}");
}

/// Two customers and their orders. `/order/…` does not check the owner;
/// `/invoice/…` does; `/news` is for everybody but linked for one only.
async fn shop() -> url::Url {
    serve(|r| {
        let user = match r.cookies.get("sid").map(String::as_str) {
            Some("a1") => "adalovelace",
            Some("b1") => "bobbuilder",
            _ => "",
        };
        let mine = if user == "adalovelace" { "11" } else { "22" };
        match r.path.as_str() {
            "/news" => page("200 OK", "", "Opening hours change during winter holidays"),
            _ if user.is_empty() => page("403 Forbidden", "", "Please sign in"),
            "/" => {
                let extra = if mine == "11" { "<a href=/news>n</a>" } else { "" };
                let body = format!(
                    "Hello {user} <a href=/order/{mine}>o</a><a href=/invoice/{mine}>i</a><a href=/profile>p</a>{extra}"
                );
                page("200 OK", "", &body)
            }
            "/profile" => page("200 OK", "", &format!("Profile of {user}")),
            "/order/11" => page("200 OK", "", "Order for adalovelace: telescope, Lavender Street"),
            "/order/22" => page("200 OK", "", "Order for bobbuilder: hammer, Main Street"),
            "/invoice/11" if mine == "11" => page("200 OK", "", "Invoice adalovelace 1815 pounds"),
            "/invoice/22" if mine == "22" => page("200 OK", "", "Invoice bobbuilder 7 pounds"),
            p if p.starts_with("/invoice/") => page("200 OK", "", "This invoice is not yours"),
            _ => page("404 Not Found", "", "none"),
        }
    })
    .await
}

#[tokio::test]
async fn pages_of_one_account_readable_by_another_are_found() {
    let mut cfg = ScanConfig::default();
    cfg.session.username = Some("adalovelace".into());
    cfg.session.cookies.insert("sid".into(), "a1".into());
    cfg.access_control.cookies.insert("sid".into(), "b1".into());
    let (findings, messages) = scan(shop().await, cfg.clone()).await;
    let found: Vec<(&str, Confidence)> = findings
        .iter()
        .filter(|f| f.issue_def_id == ACCESS)
        .map(|f| (f.url.path(), f.confidence))
        .collect();
    assert_eq!(found, [("/order/11", Confidence::Firm)], "{messages}");

    // An account that does not work must not look like a clean result.
    cfg.access_control.cookies.clear();
    cfg.access_control.username = Some("bobbuilder".into());
    let (_, messages) = scan(shop().await, cfg).await;
    assert!(
        messages.contains("access control: not tested"),
        "{messages}"
    );
}
