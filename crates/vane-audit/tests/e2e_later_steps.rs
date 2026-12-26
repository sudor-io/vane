//! Flaws that show only when one more step is taken: a login token that the
//! page itself hands out, a value that the next request runs, a file whose
//! address is meant from a folder above, a filter that reads the address
//! before it is decoded. Each has a harmless twin.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use ring::{hmac, signature};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vane_checks::active_checks::all_active_checks;
use vane_checks::TomlCatalog;
use vane_core::active::ActiveCheckContext;
use vane_core::http::{HttpExchange, Request};
use vane_core::issue::{Finding, Severity};
use vane_core::{derive_insertion_points, RedirectPolicy, ScanConfig};
use vane_http::{HttpStack, SendPolicy, StackAuditHttp};

const STRONG: &[u8] = b"8f2c-a-long-secret-nobody-guesses-41d9";
/// The public key at `/.well-known/jwks.json` (n = 0x8001, e = 65537).
const PUBLIC_DER: &[u8] =
    b"\x30\x1e\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x0d\x00\x30\x0a\x02\x03\x00\x80\x01\x02\x03\x01\x00\x01";

fn public_pem() -> String {
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(PUBLIC_DER)
    )
}

fn part(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn token(alg: &str, key: &[u8]) -> String {
    let content = format!(
        "{}.{}",
        part(&json!({ "alg": alg })),
        part(&json!({"sub": "ada"}))
    );
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), content.as_bytes());
    format!("{content}.{}", URL_SAFE_NO_PAD.encode(tag))
}

/// The token a page of this kind hands out.
fn genuine(kind: &str) -> String {
    match kind {
        "weak" => token("HS256", b"secret"),
        "shared" | "shared-safe" => token("RS256", STRONG),
        _ => token("HS256", STRONG),
    }
}

fn accepted(kind: &str, sent: &str) -> bool {
    if sent == genuine(kind) || kind == "open" {
        return true;
    }
    if kind == "empty" && sent == ".." {
        return true;
    }
    let Some((content, tag)) = sent.rsplit_once('.') else {
        return false;
    };
    let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    let header: Value = content
        .split('.')
        .next()
        .and_then(decode)
        .and_then(|h| serde_json::from_slice(&h).ok())
        .unwrap_or_default();
    let alg = header["alg"].as_str().unwrap_or("");
    let hmac_fits = |key: &[u8]| {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        decode(tag).is_some_and(|t| hmac::verify(&key, content.as_bytes(), &t).is_ok())
    };
    match kind {
        "unverified" => !alg.is_empty(),
        // Knows one spelling only and refuses it.
        "none" => alg == "None" && tag.is_empty(),
        "kid" => {
            header["kid"]
                .as_str()
                .is_some_and(|k| k.ends_with("/dev/null"))
                && hmac_fits(b"")
        }
        "shared" => alg == "HS256" && hmac_fits(public_pem().as_bytes()),
        "jwk" => {
            let number = |name: &str| header["jwk"][name].as_str().and_then(decode);
            let (Some(n), Some(e), Some(tag)) = (number("n"), number("e"), decode(tag)) else {
                return false;
            };
            signature::RsaPublicKeyComponents { n, e }
                .verify(
                    &signature::RSA_PKCS1_2048_8192_SHA256,
                    content.as_bytes(),
                    &tag,
                )
                .is_ok()
        }
        _ => hmac_fits(STRONG),
    }
}

/// What a shell makes of `echo <text>`, for the one form of command used here.
fn shell(text: &str) -> String {
    let command = regex::Regex::new(r"\$\(echo vc\$\(\((\d+)\*(\d+)\)\)vc\)").unwrap();
    let run = |c: &regex::Captures<'_>| {
        let number = |i: usize| c[i].parse::<u64>().unwrap();
        format!("vc{}vc", number(1) * number(2))
    };
    command.replace_all(text, run).into_owned()
}

#[derive(Default)]
struct Site {
    /// Uploaded files and stored values, by path.
    kept: Mutex<HashMap<String, String>>,
}

type Answer = (u16, Vec<(&'static str, String)>, String);

fn html(text: impl Into<String>) -> Answer {
    (200, vec![("Content-Type", "text/html".into())], text.into())
}

fn document(text: String) -> Answer {
    (
        200,
        vec![("Content-Type", "application/pdf".into())],
        format!("%PDF {text}"),
    )
}

impl Site {
    async fn answer(&self, target: &str, head: &str, body: &str) -> Answer {
        let url: url::Url = format!("http://t{target}").parse().unwrap();
        let mut sent: HashMap<String, String> = url.query_pairs().into_owned().collect();
        sent.extend(url::form_urlencoded::parse(body.as_bytes()).into_owned());
        let sent = |name: &str| sent.get(name).cloned().unwrap_or_default();
        let header = |name: &str| {
            head.lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_string())
        };
        let refused = || (401, vec![], "This is not a valid token.".to_string());
        let path = url.path();
        if let Some(kind) = path.strip_prefix("/token/") {
            let cookie = header("cookie").unwrap_or_default();
            let held = cookie.split("; ").find_map(|c| c.strip_prefix("JWT="));
            let held = held.filter(|_| url.query() != Some("fetch=true"));
            return match held {
                Some(held) if accepted(kind, held) => html("Welcome back, your account is open"),
                Some(_) => refused(),
                None => {
                    let mut answer = html("Here is a new token for you");
                    let line = format!("JWT={}; HttpOnly", genuine(kind));
                    answer.1.push(("Set-Cookie", line));
                    answer
                }
            };
        }
        if let Some(kind) = path.strip_prefix("/api/") {
            let held = header("authorization").unwrap_or_default();
            return match accepted(kind, held.trim_start_matches("Bearer ")) {
                true => html("Welcome back, your account is open"),
                false => refused(),
            };
        }
        match path {
            "/.well-known/jwks.json" => (
                200,
                vec![("Content-Type", "application/json".into())],
                json!({"keys": [{"kty": "RSA", "n": "gAE", "e": "AQAB"}]}).to_string(),
            ),
            // Runs, or only shows, what the form next to it has stored.
            "/two" | "/two-safe" | "/race" | "/race-safe" => {
                let get = || self.kept.lock().unwrap().get(path).cloned();
                if sent("step") == "save" {
                    let name = sent("name");
                    let fine = name.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ');
                    if path == "/race-safe" && !fine {
                        return html("Please use letters only");
                    }
                    self.kept.lock().unwrap().insert(path.into(), name);
                    if path == "/race" && !fine {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        self.kept.lock().unwrap().remove(path);
                        return html("Please use letters only");
                    }
                    return html("Saved");
                }
                match get() {
                    Some(name) if path == "/two-safe" => html(format!("Hello {name}")),
                    Some(name) => html(format!("Hello {}", shell(&name))),
                    None => html("Nothing is stored"),
                }
            }
            // The filter looks at the address as it was sent.
            "/doc" | "/doc-safe" => {
                let doc = sent("doc");
                let seen = if path == "/doc" { target } else { &doc };
                if seen.contains("..") {
                    return (403, vec![], "No".into());
                }
                let mut parts: Vec<&str> = Vec::new();
                for part in doc.split('/') {
                    match part {
                        ".." => drop(parts.pop()),
                        part => parts.push(part),
                    }
                }
                match parts.join("/").as_str() {
                    "info.json" => html("The names of all our offices and their streets"),
                    _ => (404, vec![], "There is no such file".into()),
                }
            }
            "/download" => match sent("pdf_id").parse::<u32>() {
                Ok(n @ (2 | 5 | 6)) => document(format!("letter to customer {n}")),
                _ => html("Pdf not found"),
            },
            "/brochure" => document("our products".into()),
            "/print" => document(format!("page {}", sent("file_id"))),
            _ if path.starts_with("/order/") => {
                let name = path.trim_start_matches("/order/");
                let shown: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
                html(format!("{{\"orderId\":\"{shown}\"}}"))
            }
            "/config/site" => html("The settings of the site are not shown here"),
            "/config/site.bak" => html("host=db1 user=shop"),
            "/app/form/level1" | "/app/form/level2" => {
                let name = body
                    .split("filename=\"")
                    .nth(1)
                    .and_then(|b| b.split('"').next());
                let name = name.unwrap_or("").to_string();
                if path.ends_with('2') && (name.ends_with(".html") || name.ends_with(".svg")) {
                    return html("This kind of file is not allowed");
                }
                let content = body.split("\r\n\r\n").nth(1).unwrap_or("");
                let content = content.split("\r\n--").next().unwrap_or("");
                let mut kept = self.kept.lock().unwrap();
                kept.insert(format!("/app/upload/7_{name}"), content.to_string());
                html(format!("{{\"content\":\"upload\\/7_{name}\"}}"))
            }
            _ => match self.kept.lock().unwrap().get(path) {
                Some(text) => {
                    let page = path.to_ascii_lowercase().ends_with(".html");
                    let kind = if page { "text/html" } else { "text/plain" };
                    (200, vec![("Content-Type", kind.into())], text.clone())
                }
                None => (404, vec![], "none".into()),
            },
        }
    }
}

async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let site = Arc::new(Site::default());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let site = site.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    got.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&got).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length: usize = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .map_or(0, |(_, v)| v.trim().parse().unwrap());
                        if body.len() >= length {
                            let target = head.split(' ').nth(1).unwrap();
                            let (status, headers, body) = site.answer(target, head, body).await;
                            let mut answer =
                                format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
                            for (name, value) in headers {
                                answer += &format!("{name}: {value}\r\n");
                            }
                            answer += &format!("Content-Length: {}\r\n\r\n{body}", body.len());
                            let _ = stream.write_all(answer.as_bytes()).await;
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
    base
}

fn get(url: String) -> Request {
    Request::get(url.parse().unwrap())
}

fn with_header(url: String, line: &str) -> Request {
    let request = get(url);
    let raw =
        String::from_utf8_lossy(request.raw()).replacen("\r\n", &format!("\r\n{line}\r\n"), 1);
    request.with_raw(Bytes::from(raw))
}

fn post(url: String, kind: &str, body: &str) -> Request {
    let url: url::Url = url.parse().unwrap();
    let raw = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
        url.path(),
        url.authority(),
        body.len()
    );
    Request::from_raw(url, Bytes::from(raw))
}

/// What the check `id` finds in `request`, sent with the session's `cookies`.
async fn found_with(id: &str, request: Request, cookies: &[(&str, String)]) -> Vec<Finding> {
    let mut cfg = ScanConfig::default();
    cfg.execution.redirect = RedirectPolicy::Never;
    for (name, value) in cookies {
        cfg.session.cookies.insert(name.to_string(), value.clone());
    }
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let response = stack.send(request.clone(), &policy).await.unwrap();
    let exchange = HttpExchange::observed(request, response);
    let points = derive_insertion_points(&exchange.request, &cfg.insertion_points);
    let http = StackAuditHttp::new(&stack, policy);
    let catalog = TomlCatalog::embedded();
    let checks = all_active_checks();
    let check = checks.iter().find(|c| c.id() == id).expect("check exists");
    let mut inputs: Vec<_> = points
        .iter()
        .filter(|p| p.kind.as_str().starts_with("param_"))
        .map(Some)
        .collect();
    if check.scope() == vane_core::task::CheckScope::Request {
        inputs = vec![None];
    }
    let mut out = Vec::new();
    for insertion_point in inputs {
        let ctx = ActiveCheckContext {
            exchange: &exchange,
            insertion_point,
            insertion_points: &points,
            catalog: &catalog,
            http: &http,
            oast: None,
            stored: None,
        };
        out.extend(check.run(&ctx).await);
    }
    out
}

async fn found(id: &str, request: Request) -> Vec<Finding> {
    found_with(id, request, &[]).await
}

const FORGERIES: [&str; 3] = ["jwt.none", "jwt.unverified", "jwt.sender_key"];

#[tokio::test]
async fn a_token_handed_out_by_the_page_is_forged() {
    let base = start().await;
    for (kind, expected, words) in [
        ("none", "jwt.none", "alg=None"),
        ("unverified", "jwt.unverified", "invalid signature"),
        ("empty", "jwt.unverified", "parts are empty"),
        ("kid", "jwt.sender_key", "/dev/null"),
        ("jwk", "jwt.sender_key", "jwk"),
        ("shared", "jwt.sender_key", "public key"),
    ] {
        for id in FORGERIES {
            // As the browser asks for it: the address that makes a new token.
            let url = format!("{base}/token/{kind}?fetch=true");
            let hit = found(id, get(url)).await;
            assert_eq!(
                hit.len(),
                usize::from(id == expected),
                "{kind} {id}: {hit:?}"
            );
            if let Some(f) = hit.first() {
                assert!(f.detail.contains(words), "{}", f.detail);
                assert_eq!(f.parameter.as_deref(), Some("JWT"));
                assert_eq!(f.evidence.len(), 3);
            }
        }
    }
}

#[tokio::test]
async fn tokens_that_are_checked_or_do_not_matter_are_not_reported() {
    let base = start().await;
    for kind in ["strict", "shared-safe", "open"] {
        for id in FORGERIES {
            let hit = found(id, get(format!("{base}/token/{kind}"))).await;
            assert!(hit.is_empty(), "{kind} {id}: {hit:?}");
        }
    }
}

#[tokio::test]
async fn the_tokens_of_the_session_and_of_a_header_are_forged() {
    let base = start().await;
    let cookies = [("JWT", genuine("none"))];
    let url = format!("{base}/token/none");
    let hit = found_with("jwt.none", get(url), &cookies).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    for scheme in ["Bearer ", ""] {
        let line = format!("Authorization: {scheme}{}", genuine("jwk"));
        let request = with_header(format!("{base}/api/jwk"), &line);
        let hit = found("jwt.sender_key", request).await;
        assert_eq!(hit.len(), 1, "{scheme}: {hit:?}");
    }
}

#[tokio::test]
async fn a_weak_secret_shows_in_a_token_the_page_hands_out() {
    let base = start().await;
    let hit = found("jwt.weak_hmac", get(format!("{base}/token/weak"))).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert!(hit[0].detail.contains("'secret'"), "{}", hit[0].detail);
    let none = found("jwt.weak_hmac", get(format!("{base}/token/strict"))).await;
    assert!(none.is_empty(), "{none:?}");
}

#[tokio::test]
async fn a_stored_command_is_run_by_the_next_request() {
    let base = start().await;
    for (path, words) in [
        ("/two", "right afterwards"),
        ("/race", "at the same moment"),
    ] {
        let url = format!("{base}{path}?name=Ann&step=save");
        let hit = found("cmdi.second_step", get(url)).await;
        assert_eq!(hit.len(), 1, "{path}: {hit:?}");
        assert_eq!(hit[0].parameter.as_deref(), Some("name"));
        assert!(hit[0].detail.contains(words), "{}", hit[0].detail);
    }
    for path in ["/two-safe", "/race-safe"] {
        let url = format!("{base}{path}?name=Ann&step=save");
        let none = found("cmdi.second_step", get(url)).await;
        assert!(none.is_empty(), "{path}: {none:?}");
    }
}

#[tokio::test]
async fn a_filter_for_dots_in_the_address_is_passed_by_encoding_them() {
    let base = start().await;
    let hit = found("traversal.file", get(format!("{base}/doc?doc=info.json"))).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert!(hit[0].detail.contains("%2e%2e"), "{}", hit[0].detail);
    let none = found(
        "traversal.file",
        get(format!("{base}/doc-safe?doc=info.json")),
    )
    .await;
    assert!(none.is_empty(), "{none:?}");
}

#[tokio::test]
async fn files_handed_out_by_number_are_reported() {
    let base = start().await;
    let form = "application/x-www-form-urlencoded";
    let ask = |path: &str, body: &str| post(format!("{base}{path}"), form, body);
    let id = "access.counted_files";
    let hit = found(id, ask("/download", "pdf_id=vane")).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert_eq!(hit[0].severity, Severity::Low, "nobody is logged in");
    let session = [("sid", "1".to_string())];
    let hit = found_with(id, ask("/download", "pdf_id=5"), &session).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert_eq!(hit[0].severity, Severity::Medium);
    // One file for everybody, and a file made for any number.
    for (path, body) in [("/brochure", "file_id=1"), ("/print", "file_id=1")] {
        let none = found(id, ask(path, body)).await;
        assert!(none.is_empty(), "{path}: {none:?}");
    }
}

#[tokio::test]
async fn a_name_shown_without_its_dot_is_no_backup_file() {
    let base = start().await;
    let id = "disclosure.backup";
    let none = found(id, get(format!("{base}/order/1"))).await;
    assert!(none.is_empty(), "{none:?}");
    let hit = found(id, get(format!("{base}/config/site"))).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
}

#[tokio::test]
async fn an_uploaded_file_is_found_in_a_folder_above_the_form() {
    let base = start().await;
    let body = "--vb\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\na\r\n--vb--\r\n";
    // The second refuses the plain spelling of the extension.
    for (level, name) in [("level1", ".html"), ("level2", ".Html")] {
        let url = format!("{base}/app/form/{level}");
        let request = post(url, "multipart/form-data; boundary=vb", body);
        let hit = found("upload.dangerous_file", request).await;
        assert_eq!(hit.len(), 1, "{level}: {hit:?}");
        assert!(hit[0].detail.contains(name), "{}", hit[0].detail);
        assert!(
            hit[0].detail.contains("/app/upload/7_vane"),
            "{}",
            hit[0].detail
        );
    }
}
