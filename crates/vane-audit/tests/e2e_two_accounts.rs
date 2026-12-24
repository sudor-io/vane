//! Two accounts on a small notebook application: may the second one change
//! what belongs to the first, and may another site use the login on the
//! application's WebSocket?

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::ScanConfig;

const ACCESS: u32 = 9000429;
const HIJACKING: u32 = 9000436;
const SQLI: u32 = 1049088;

/// Texts of the note, which anyone signed in can save, and of the diary,
/// which checks its owner.
type Texts = Arc<Mutex<[String; 2]>>;

fn reply(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn answer(method: &str, target: &str, user: Option<&str>, body: &str, texts: &Texts) -> String {
    let Some(user) = user else {
        return reply("403 Forbidden", "sign in first");
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut texts = texts.lock().unwrap();
    let page = |place: &str, text: &str| {
        let safe = text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('"', "&quot;");
        reply(
            "200 OK",
            &format!("<h1>{safe}</h1><form method=post action=/{place}/save><input name=title value=\"{safe}\"><button>Save</button></form>"),
        )
    };
    let title = url::form_urlencoded::parse(body.as_bytes())
        .find(|(n, _)| n == "title")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    match (method, path) {
        ("GET", "/") if user == "a1" => reply(
            "200 OK",
            r#"<a href=/note>note</a> <a href=/diary>diary</a>
               <form action=/find><input name=q value=recipes></form>
               <a href="/account?id=80002">account</a><a href="/hints">hints</a><script>
               const s = new WebSocket("ws://" + location.host + "/feed");
               s.onopen = () => s.send(JSON.stringify({q: "news"}));</script>"#,
        ),
        ("GET", "/") => reply(
            "200 OK",
            r#"nothing here yet <form action=/find><input name=q value=recipes></form>
               <a href="/account?id=80004">account</a>"#,
        ),
        // The same form as everybody's, a record of one account, and a text
        // that only the first account's pages link to.
        ("GET", "/find") => reply("200 OK", "pancakes waffles porridge"),
        ("GET", "/account") if query == "id=80002" => reply("200 OK", "balance fortythousand"),
        ("GET", "/account") => reply("200 OK", "balance nothing"),
        ("GET", "/hints") => reply("200 OK", "remember watering plants"),
        ("GET", "/note") => page("note", &texts[0]),
        ("GET", "/diary") => page("diary", &texts[1]),
        ("POST", "/note/save") => {
            texts[0] = title;
            reply("200 OK", "saved")
        }
        ("POST", "/diary/save") if user == "a1" => {
            texts[1] = title;
            reply("200 OK", "saved")
        }
        ("POST", "/diary/save") => reply("403 Forbidden", "not your diary"),
        _ => reply("404 Not Found", "none"),
    }
}

/// Greets, then answers each message; a quote breaks its database query.
async fn feed(mut stream: TcpStream) {
    async fn say(stream: &mut TcpStream, text: &str) -> std::io::Result<()> {
        let mut frame = vec![0x81, text.len() as u8];
        frame.extend_from_slice(text.as_bytes());
        stream.write_all(&frame).await
    }
    let opened =
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    if stream.write_all(opened.as_bytes()).await.is_err()
        || say(&mut stream, "welcome").await.is_err()
    {
        return;
    }
    loop {
        let mut head = [0u8; 6];
        if stream.read_exact(&mut head).await.is_err() || head[0] & 0x0f != 1 {
            return;
        }
        let mut text = vec![0u8; (head[1] & 0x7f) as usize];
        if stream.read_exact(&mut text).await.is_err() {
            return;
        }
        for (i, b) in text.iter_mut().enumerate() {
            *b ^= head[2 + i % 4];
        }
        let said = match text.contains(&b'\'') {
            true => "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
            false => "nothing new",
        };
        if say(&mut stream, said).await.is_err() {
            return;
        }
    }
}

async fn notebook() -> url::Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let texts: Texts = Arc::new(Mutex::new(["groceries".into(), "secrets".into()]));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let texts = texts.clone();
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
                                .map(|(_, v)| v.trim().to_string())
                        };
                        let length = header("content-length").and_then(|v| v.parse().ok());
                        if n > 0 && body.len() < length.unwrap_or(0) {
                            continue;
                        }
                        let cookie = header("cookie").unwrap_or_default();
                        let user = ["a1", "b1"]
                            .into_iter()
                            .find(|u| cookie.contains(&format!("sid={u}")));
                        let mut line = head.lines().next().unwrap_or("").split(' ');
                        let method = line.next().unwrap_or("");
                        let target = line.next().unwrap_or("/");
                        let path = target.split('?').next().unwrap_or("/");
                        if path == "/feed" && user.is_some() && header("upgrade").is_some() {
                            return feed(stream).await;
                        }
                        let out = answer(method, target, user, body, &texts);
                        let _ = stream.write_all(out.as_bytes()).await;
                        let _ = stream.shutdown().await;
                        return;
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

async fn scan(test_changes: bool) -> (Vec<Finding>, String) {
    let mut cfg = ScanConfig::default();
    cfg.session.cookies.insert("sid".into(), "a1".into());
    cfg.access_control.cookies.insert("sid".into(), "b1".into());
    cfg.access_control.test_changes = test_changes;
    let messages = Mutex::new(Vec::new());
    let output =
        vane_audit::run_passive_scan(notebook().await, cfg, CancellationToken::new(), |m| {
            messages.lock().unwrap().push(m)
        })
        .await
        .unwrap();
    (output.findings, messages.into_inner().unwrap().join("\n"))
}

#[tokio::test]
async fn records_the_second_account_can_overwrite_are_found_and_restored() {
    let (findings, messages) = scan(true).await;
    let changed: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.issue_def_id == ACCESS && f.parameter.as_deref() == Some("title"))
        .collect();
    assert_eq!(changed.len(), 1, "only the note, not the diary: {messages}");
    let f = changed[0];
    assert_eq!(f.url.path(), "/note/save");
    assert_eq!(f.confidence, Confidence::Certain);
    assert!(
        f.detail.contains("wrote its own value back"),
        "{}",
        f.detail
    );
    assert!(!f.detail.contains("without any login"), "{}", f.detail);

    let read = |path: &str| {
        let mut at = findings
            .iter()
            .filter(|f| f.issue_def_id == ACCESS && f.url.path() == path && f.parameter.is_none());
        at.next().map(|f| f.severity)
    };
    assert_eq!(read("/account"), Some(Severity::High), "{messages}");
    assert_eq!(read("/hints"), Some(Severity::Medium), "{messages}");
    assert_eq!(read("/find"), None, "both accounts have this form");

    let (findings, messages) = scan(false).await;
    assert!(
        !findings
            .iter()
            .any(|f| f.issue_def_id == ACCESS && f.parameter.is_some()),
        "changes are only tested on request: {messages}"
    );
    assert!(!messages.contains("tried to change"), "{messages}");
}

#[tokio::test]
async fn websockets_are_tested_for_foreign_origins_and_injection() {
    let (findings, messages) = scan(false).await;
    let on_feed = |id: u32| {
        findings
            .iter()
            .find(|f| f.issue_def_id == id && f.url.path() == "/feed")
    };
    let hijacking = on_feed(HIJACKING).unwrap_or_else(|| panic!("{messages}"));
    assert_eq!(
        (hijacking.severity, hijacking.confidence),
        (Severity::High, Confidence::Firm)
    );
    let injection = on_feed(SQLI).unwrap_or_else(|| panic!("{messages}"));
    assert_eq!(injection.parameter.as_deref(), Some("q"));
}
