//! Flaws that ordinary payloads do not reach: SQL behind escaped quotes, in
//! brackets, or in a sort order; uploads whose stored name is sent next to
//! the file; and stored values that the next request overwrites. Each has a
//! harmless twin.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vane_checks::active_checks::all_active_checks;
use vane_checks::TomlCatalog;
use vane_core::active::ActiveCheckContext;
use vane_core::http::{HttpExchange, Request};
use vane_core::stored::StoredRegistry;
use vane_core::{derive_insertion_points, RedirectPolicy, ScanConfig};
use vane_http::{HttpStack, SendPolicy, StackAuditHttp};

const FORM: &str = "vaneformboundary";

#[derive(Default)]
struct Site {
    /// Uploaded files and stored values, by path.
    kept: Mutex<HashMap<String, String>>,
}

fn decode(text: &str) -> String {
    let query = format!("v={text}");
    let mut pairs = url::form_urlencoded::parse(query.as_bytes());
    pairs.next().map_or(String::new(), |(_, v)| v.into_owned())
}

/// Seconds slept by the first `SLEEP(n)`.
fn sleep(sql: &str) -> u64 {
    let Some((_, rest)) = sql.split_once("SLEEP(") else {
        return 0;
    };
    rest.split(')').next().unwrap().parse().unwrap_or(0)
}

/// Name and content of every part of a form with files.
fn parts(body: &str) -> Vec<(String, String, String)> {
    let quoted = |head: &str, key: &str| {
        let at = head.find(&format!(" {key}=\""))? + key.len() + 3;
        Some(head[at..].split('"').next()?.to_string())
    };
    body.split(&format!("--{FORM}"))
        .filter_map(|part| part.split_once("\r\n\r\n"))
        .map(|(head, content)| {
            (
                quoted(head, "name").unwrap_or_default(),
                quoted(head, "filename").unwrap_or_default(),
                content.trim_end_matches("\r\n").to_string(),
            )
        })
        .collect()
}

/// Where `path` leads without its `..` and `.` parts.
fn resolve(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => drop(out.pop()),
            part => out.push(part),
        }
    }
    format!("/{}", out.join("/"))
}

impl Site {
    async fn answer(&self, target: &str, body: &str) -> (u16, String) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let raw = query.split_once('=').map_or("", |(_, v)| v);
        let value = decode(raw);
        let page = |text: &str| (200, format!("<html><p>{text}</p></html>"));
        let wait = |sql: &str| tokio::time::sleep(Duration::from_secs(sleep(sql)));
        match path {
            // Quotes get a backslash; the database reads GBK.
            "/gbk" if raw.to_uppercase().contains("%DF%27") || raw.contains("%DF'") => {
                page("You have an error in your SQL syntax; check the manual")
            }
            // Complains about any byte that is not text: no injection.
            "/bytes" if raw.to_uppercase().contains("%DF") => {
                page("PostgreSQL query error: invalid byte sequence")
            }
            "/gbk" | "/bytes" => page("A book"),
            // `ORDER BY <value>`: anything after a column name is an error.
            "/sort" => {
                if value.starts_with("NULLIF((SELECT") {
                    wait(&value).await;
                }
                page("A list")
            }
            // `(name = ("<value>"))`, errors hidden.
            "/brackets" => {
                if value.contains("\"-NULLIF((") && value.ends_with("-\"") {
                    wait(&value).await;
                }
                page("Unknown user")
            }
            "/bound" => page("Unknown user"),
            "/profile" => {
                let shown = self.kept.lock().unwrap().get("address").cloned();
                page(&shown.unwrap_or_default())
            }
            "/profile-escaped" => page("&lt;script&gt;"),
            "/profile/save" | "/save" | "/save-escaped" => {
                for (name, value) in url::form_urlencoded::parse(body.as_bytes()) {
                    let mut kept = self.kept.lock().unwrap();
                    if path == "/save" {
                        kept.insert(name.into_owned(), value.into_owned());
                    }
                }
                page("Saved")
            }
            // Refuses script names, but only by what follows the last dot.
            "/named" | "/checked" => {
                let parts = parts(body);
                let content = parts.iter().find(|p| !p.1.is_empty()).unwrap().2.clone();
                let name = &parts.iter().find(|p| p.0 == "save_name").unwrap().2;
                let extension = name.rsplit('.').next().unwrap();
                let refused = extension == "php" || (path == "/checked" && name.contains("php"));
                if !refused {
                    let stored = resolve(&format!("/pics/{name}"));
                    self.kept.lock().unwrap().insert(stored, content);
                }
                page("Done")
            }
            // Stores under the name as sent, in a folder nobody can read.
            "/private" | "/private-safe" => {
                let file = parts(body).into_iter().find(|p| !p.1.is_empty()).unwrap();
                let name = match path {
                    "/private" => file.1,
                    _ => file.1.rsplit('/').next().unwrap().to_string(),
                };
                let stored = resolve(&format!("/hidden/{name}"));
                self.kept.lock().unwrap().insert(stored, file.2);
                page("Done")
            }
            path if path.starts_with("/hidden/") => (403, "no".into()),
            path => match self.kept.lock().unwrap().get(path) {
                // The server runs `.php` files.
                Some(text) if path.ends_with(".php") => (
                    200,
                    text.replace("<?php echo 'vu'.(41231*50777).'vu'; ?>", "vu2093586487vu"),
                ),
                Some(text) => (200, text.clone()),
                None => (404, "none".into()),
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
                    if let Some((head, _)) = text.split_once("\r\n\r\n") {
                        let length: usize = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .map_or(0, |(_, v)| v.trim().parse().unwrap());
                        if got.len() >= head.len() + 4 + length {
                            let target = head.split(' ').nth(1).unwrap().to_string();
                            let body = text[head.len() + 4..].to_string();
                            let (status, answer) = site.answer(&target, &body).await;
                            let answer = format!(
                                "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                                answer.len()
                            );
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

fn post(url: &str, kind: &str, body: &str) -> Request {
    let url: url::Url = url.parse().unwrap();
    let raw = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
        url.path(),
        &url[url::Position::BeforeHost..url::Position::AfterPort],
        body.len()
    );
    Request::from_raw(url, Bytes::from(raw))
}

fn upload(url: &str, save_name: Option<&str>) -> Request {
    let named = save_name.map_or(String::new(), |name| {
        format!("--{FORM}\r\nContent-Disposition: form-data; name=\"save_name\"\r\n\r\n{name}\r\n")
    });
    let body = format!(
        "{named}--{FORM}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"vane.txt\"\r\nContent-Type: text/plain\r\n\r\nvane\r\n--{FORM}--\r\n"
    );
    post(url, &format!("multipart/form-data; boundary={FORM}"), &body)
}

/// Details of what the check `id` finds in `request`. `page` replaces the
/// page the request had led to.
async fn found(id: &str, request: Request, page: Option<&str>) -> Vec<String> {
    let mut cfg = ScanConfig::default();
    cfg.execution.redirect = RedirectPolicy::Never;
    let stack = HttpStack::new(&cfg).unwrap();
    let policy = SendPolicy::from_config(&cfg);
    let response = match page {
        Some(html) => vane_core::http::Response::from_raw(
            Bytes::from(format!("HTTP/1.1 200 OK\r\n\r\n{html}")),
            vane_core::http::ResponseMeta::unmeasured(),
        ),
        None => stack.send(request.clone(), &policy).await.unwrap(),
    };
    let origin = request.url.clone();
    let exchange = HttpExchange::observed(request, response);
    let points = derive_insertion_points(&exchange.request, &cfg.insertion_points);
    let http = StackAuditHttp::new(&stack, policy);
    let catalog = TomlCatalog::embedded();
    let stored = StoredRegistry::with_pages(
        ["/profile", "/profile-escaped"]
            .map(|p| origin.join(p).unwrap())
            .to_vec(),
    );
    let checks = all_active_checks();
    let check = checks.iter().find(|c| c.id() == id).expect("check exists");
    let mut out = Vec::new();
    let mut inputs: Vec<_> = points
        .iter()
        .filter(|p| p.kind.as_str().starts_with("param_url"))
        .map(Some)
        .collect();
    if check.scope() == vane_core::task::CheckScope::Request {
        inputs = vec![None];
    }
    for insertion_point in inputs {
        let ctx = ActiveCheckContext {
            exchange: &exchange,
            insertion_point,
            insertion_points: &points,
            catalog: &catalog,
            http: &http,
            oast: None,
            stored: Some(&stored),
        };
        out.extend(check.run(&ctx).await.into_iter().map(|f| f.detail));
    }
    out
}

fn get(url: String) -> Request {
    Request::get(url.parse().unwrap())
}

#[tokio::test]
async fn a_byte_that_swallows_the_backslash_frees_the_quote() {
    let base = start().await;
    let hit = found("sqli.error", get(format!("{base}/gbk?id=1")), None).await;
    assert_eq!(hit.len(), 1);
    assert!(hit[0].contains(r"1\xdf'"), "{}", hit[0]);
    assert!(hit[0].contains("did not produce the error"), "{}", hit[0]);
}

#[tokio::test]
async fn errors_about_the_byte_itself_are_no_proof() {
    let base = start().await;
    let hit = found("sqli.error", get(format!("{base}/bytes?id=1")), None).await;
    assert!(
        hit.iter().all(|d| !d.contains("did not produce the error")),
        "{hit:?}"
    );
    assert!(hit.is_empty(), "{hit:?}");
}

#[tokio::test]
async fn sql_in_a_sort_order_shows_by_time() {
    let base = start().await;
    let hit = found("sqli.time", get(format!("{base}/sort?by=name")), None).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
}

#[tokio::test]
async fn sql_in_brackets_shows_by_time() {
    let base = start().await;
    let hit = found("sqli.time", get(format!("{base}/brackets?u=jo")), None).await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    let none = found("sqli.time", get(format!("{base}/bound?u=jo")), None).await;
    assert!(none.is_empty(), "{none:?}");
}

#[tokio::test]
async fn a_name_sent_next_to_the_file_decides_where_it_is_stored() {
    let base = start().await;
    let id = "upload.dangerous_file";
    let page = Some("<form></form>");
    let hit = found(
        id,
        upload(&format!("{base}/named"), Some("pics/a.jpg")),
        page,
    )
    .await;
    assert_eq!(hit.len(), 0, "stored in another folder than it says");
    let hit = found(
        id,
        upload(&format!("{base}/named"), Some("../pics/a.jpg")),
        page,
    )
    .await;
    assert_eq!(hit.len(), 1);
    assert!(hit[0].contains("'save_name'"), "{}", hit[0]);
    let none = found(
        id,
        upload(&format!("{base}/checked"), Some("../pics/a.jpg")),
        page,
    )
    .await;
    assert!(none.is_empty(), "{none:?}");
}

#[tokio::test]
async fn dots_in_a_file_name_lead_out_of_an_unreadable_folder() {
    let base = start().await;
    let id = "upload.dangerous_file";
    let page = Some("<link href=/static/a.css>");
    let hit = found(id, upload(&format!("{base}/private"), None), page).await;
    assert_eq!(hit.len(), 1);
    assert!(hit[0].contains("../static/vane"), "{}", hit[0]);
    let none = found(id, upload(&format!("{base}/private-safe"), None), page).await;
    assert!(none.is_empty(), "{none:?}");
}

#[tokio::test]
async fn a_stored_value_is_seen_before_it_is_overwritten() {
    let base = start().await;
    let form = "application/x-www-form-urlencoded";
    let body = "address=Main+St&phone=5";
    let hit = found(
        "xss.stored",
        post(&format!("{base}/save"), form, body),
        None,
    )
    .await;
    assert_eq!(hit.len(), 1, "{hit:?}");
    assert!(hit[0].contains("'address'"), "{}", hit[0]);
    let safe = post(&format!("{base}/save-escaped"), form, body);
    let none = found("xss.stored", safe, None).await;
    // The first form's last value is still shown, but is not this one's.
    assert!(none.is_empty(), "{none:?}");
}
