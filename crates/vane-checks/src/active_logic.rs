//! Active checks for flaws in what an application does, rather than in how
//! it handles one value:
//!
//! | Check | Technique | Proof |
//! |---|---|---|
//! | `upload.dangerous_file` | script and HTML files sent through a file field | the stored file is executed, or served as a page |
//! | `session.weak_id`, `session.weak_id_page` | several new session identifiers | they count up, are clock values, or hashes of those |
//! | `reset.token_exposed` | a password reset is requested | the secret is in the answer |
//! | `cache.poisoning` | headers a cache does not key on | a later request without them gets the injected value |
//! | `cache.deception` | a private page under an address ending in `.css` | the same content is returned without a session |
//! | `access.counted_files` | the numbers next to the one in the request | they return other files, a number out of range does not |
//! | `race.single_use` | an action meant to work once, sent several times at once | more than one succeeds, later ones do not |

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bytes::Bytes;
use regex::Regex;

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::config::InsertionPointConfig;
use vane_core::hashes::{md5_hex, sha1_hex};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::Phase;

use crate::diff::{Baseline, Fingerprint};
use crate::helpers::encode_splice;

pub const UPLOAD_DEF: u32 = 9000430;
pub const WEAK_ID_DEF: u32 = 9000431;
pub const RESET_DEF: u32 = 9000432;
pub const CACHE_POISONING_DEF: u32 = 9000434;
pub const CACHE_DECEPTION_DEF: u32 = 9000435;
pub const RACE_DEF: u32 = 9000437;
pub const COUNTED_FILES_DEF: u32 = 9000438;

pub fn logic_checks() -> Vec<Box<dyn ActiveCheck>> {
    vec![
        Box::new(DangerousUpload),
        Box::new(WeakSessionId {
            fresh_visitor: true,
            tested: Mutex::default(),
        }),
        Box::new(WeakSessionId {
            fresh_visitor: false,
            tested: Mutex::default(),
        }),
        Box::new(ResetTokenExposed),
        Box::new(CachePoisoning),
        Box::new(CacheDeception),
        Box::new(SingleUseRace),
        Box::new(CountedFiles),
    ]
}

type Fut<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>>;

macro_rules! pattern {
    ($name:ident, $re:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($re).expect("static regex"))
        }
    };
}

/// A word no page contains and no other probe uses.
pub(crate) fn unique() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mixed = (now.as_nanos() as u64 ^ (n << 48)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    // Letters only: a run of digits would count as a changing value when
    // pages are compared.
    let mut rest = mixed ^ n;
    (0..10)
        .map(|_| {
            let c = b'a' + (rest % 26) as u8;
            rest /= 26;
            c as char
        })
        .collect()
}

fn target_of(url: &url::Url) -> &str {
    &url[url::Position::BeforePath..url::Position::AfterQuery]
}

fn authority(url: &url::Url) -> &str {
    &url[url::Position::BeforeHost..url::Position::AfterPort]
}

/// `base` sent to another address of the same host, with `extra` headers.
fn variant(base: &Request, url: &url::Url, extra: &[(&str, String)]) -> Request {
    let head = &base.raw()[..base.parsed().head.end.min(base.raw().len())];
    let head = String::from_utf8_lossy(head);
    let mut lines = head.trim_end().split("\r\n");
    lines.next();
    let mut out = format!("{} {} HTTP/1.1\r\n", base.parsed().method, target_of(url));
    for line in lines {
        let name = line.split(':').next().unwrap_or("").trim();
        if !extra.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            out.push_str(&format!("{line}\r\n"));
        }
    }
    for (name, value) in extra {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut raw = out.into_bytes();
    raw.extend_from_slice(base.body());
    Request::from_raw(url.clone(), Bytes::from(raw))
}

fn is_get(request: &Request) -> bool {
    request.parsed().method.eq_ignore_ascii_case("GET")
}

/// Undo `Transfer-Encoding: chunked`, which a raw answer still carries.
fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&body[..end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        let start = end + 2;
        out.extend_from_slice(body.get(start..start.checked_add(size)?)?);
        body = body.get(start + size + 2..)?;
    }
}

fn plain_get(url: &url::Url, headers: &str) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/html,*/*;q=0.8\r\nConnection: close\r\n{headers}\r\n",
        target_of(url),
        authority(url)
    )
}

/// What [`as_stranger`] sends, plus the login of `base`.
fn plain_with_login(base: &Request, url: &url::Url) -> Request {
    let login: String = ["Cookie", "Authorization"]
        .iter()
        .filter_map(|name| Some(format!("{name}: {}\r\n", base.header(name)?)))
        .collect();
    Request::from_raw(url.clone(), Bytes::from(plain_get(url, &login)))
}

/// Fetch `url` as a visitor without any cookie or login.
async fn as_stranger(ctx: &ActiveCheckContext<'_>, url: &url::Url) -> Option<HttpExchange> {
    let raw = plain_get(url, "");
    let outcome = ctx
        .http
        .send_raw(
            url.clone(),
            raw.clone().into_bytes(),
            Duration::from_secs(10),
        )
        .await
        .ok()?;
    if outcome.statuses.is_empty() {
        return None;
    }
    let meta = ResponseMeta {
        elapsed: Some(outcome.elapsed),
        remote_addr: None,
    };
    let mut response = Response::from_raw(Bytes::from(outcome.raw), meta.clone());
    let chunked = response
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if let Some(body) = dechunk(response.body()).filter(|_| chunked) {
        let start = response.parsed().body.start;
        let mut plain = response.raw()[..start].to_vec();
        plain.extend(body);
        response = Response::from_raw(Bytes::from(plain), meta);
    }
    let request = Request::from_raw(url.clone(), Bytes::from(raw));
    Some(HttpExchange::observed(request, response))
}

// -------------------------------------------------------------- file upload

/// Where one uploaded file sits in a multipart request.
struct FilePart {
    filename: std::ops::Range<usize>,
    content_type: Option<std::ops::Range<usize>>,
    content: std::ops::Range<usize>,
}

fn file_parts(request: &Request) -> Vec<FilePart> {
    let cfg = InsertionPointConfig {
        kinds: vec!["param_multipart".into()],
        ..Default::default()
    };
    let points = vane_core::derive_insertion_points(request, &cfg);
    let raw = request.raw();
    points
        .iter()
        .filter_map(|point| {
            let field = point.name.strip_suffix(".filename")?;
            let content = points
                .iter()
                .find(|p| p.name == field && p.range.start > point.range.end)?;
            let between = point.range.end..content.range.start;
            let headers = String::from_utf8_lossy(&raw[between.clone()]).to_ascii_lowercase();
            let content_type = headers.find("content-type:").map(|at| {
                let value = at + "content-type:".len();
                let end = headers[value..]
                    .find("\r\n")
                    .map_or(headers.len(), |e| value + e);
                between.start + value..between.start + end
            });
            Some(FilePart {
                filename: point.range.clone(),
                content_type,
                content: content.range.clone(),
            })
        })
        .collect()
}

fn with_file(request: &Request, part: &FilePart, name: &str, kind: &str, data: &str) -> Request {
    // From the back, so that the earlier positions stay valid.
    let mut out = request.splice(part.content.clone(), data.as_bytes());
    if let Some(range) = &part.content_type {
        out = out.splice(range.clone(), format!(" {kind}").as_bytes());
    }
    out.splice(part.filename.clone(), name.as_bytes())
}

/// Folders uploads usually end up in.
const UPLOAD_FOLDERS: &[&str] = &[
    "uploads/", "upload/", "files/", "images/", "media/", "img/", "static/", "",
];

/// Addresses in `response` that may be the file `name`: those containing its
/// stem, and new ones with its extension (the server may rename files).
fn mentioned(base: &url::Url, response: &Response, before: &[u8], name: &str) -> Vec<url::Url> {
    pattern!(address, r#"[^\s"'<>()\\,;=]+"#);
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    let body = String::from_utf8_lossy(response.body()).replace("\\/", "/");
    let before = String::from_utf8_lossy(before).replace("\\/", "/");
    let location = response.header("location").unwrap_or("").to_string();
    let mut found: Vec<(usize, url::Url)> = Vec::new();
    for word in address()
        .find_iter(&body)
        .map(|m| m.as_str())
        .chain([location.as_str()])
    {
        let renamed = !extension.is_empty()
            && word.ends_with(&format!(".{extension}"))
            && !before.contains(word);
        if !(word.contains(stem) || renamed) {
            continue;
        }
        // `upload/a.png` may be meant from the form's own folder, or from any
        // folder above it: an answer in JSON does not say which.
        let relative = !word.starts_with('/') && !word.contains("://");
        let folders = base.path().matches('/').count().clamp(1, 4);
        for up in 0..if relative { folders } else { 1 } {
            let Ok(url) = base.join(&format!("{}{word}", "../".repeat(up))) else {
                continue;
            };
            if url.origin() == base.origin() && !found.iter().any(|(_, u)| *u == url) {
                found.push((up, url));
            }
        }
    }
    // The nearest folder of every address first.
    found.sort_by_key(|(up, _)| *up);
    found.truncate(12);
    found.into_iter().map(|(_, url)| url).collect()
}

/// The name under which a server may store `name`: many filters check the name
/// as sent and tidy it up afterwards, or remove a forbidden part only once.
fn tidied(name: &str) -> String {
    name.trim_end_matches("::$DATA")
        .trim_end_matches(['.', ' '])
        .replace("pphphp", "php")
}

struct Uploaded {
    at: url::Url,
    sent: HttpExchange,
    fetched: HttpExchange,
}

/// Upload a file and fetch it back. `known` is where an earlier one ended up.
async fn upload(
    ctx: &ActiveCheckContext<'_>,
    part: &FilePart,
    (name, kind, data): (&str, &str, &str),
    marker: &str,
    known: Option<&(url::Url, String)>,
) -> Option<Uploaded> {
    let base = &ctx.exchange.request;
    let request = with_file(base, part, name, kind, data);
    let response = ctx.http.send(request.clone()).await.ok()?;
    if response.status() >= 400 {
        return None;
    }
    let before = ctx.exchange.response.as_ref().map_or(&[][..], |r| r.body());
    let mut names = vec![name.to_string(), tidied(name)];
    names.dedup();
    let mut places: Vec<url::Url> = names
        .iter()
        .flat_map(|n| mentioned(&base.url, &response, before, n))
        .collect();
    match known {
        // The same folder, whether or not the answer says so.
        Some((url, earlier)) => {
            places.extend(
                names
                    .iter()
                    .filter_map(|n| url.as_str().replace(earlier.as_str(), n).parse().ok()),
            );
        }
        None => {
            for folder in UPLOAD_FOLDERS {
                for from in ["", "/"] {
                    places.extend(base.url.join(&format!("{from}{folder}{name}")).ok());
                }
            }
        }
    }
    let (at, fetched) = fetch_back(ctx, places, marker).await?;
    Some(Uploaded {
        at,
        sent: HttpExchange::observed(request, response),
        fetched,
    })
}

/// The first of `places` that answers with `marker`.
async fn fetch_back(
    ctx: &ActiveCheckContext<'_>,
    places: Vec<url::Url>,
    marker: &str,
) -> Option<(url::Url, HttpExchange)> {
    let mut asked = HashSet::new();
    for at in places {
        if !asked.insert(at.clone()) {
            continue;
        }
        let get = Request::get(at.clone());
        let Ok(got) = ctx.http.send(get.clone()).await else {
            continue;
        };
        if got.status() == 200 && got.body_contains(marker.as_bytes()) {
            return Some((at, HttpExchange::observed(get, got)));
        }
    }
    None
}

/// Values for a parameter sent next to a file that decides where the file is
/// stored, given its present `value`, and the folder this leads to. `name` is
/// the name the file should get. Filters look at the extension of the whole
/// value; what is stored ends at a NUL byte, or before `/.`.
fn storage_values(value: &str, name: &str) -> Option<(String, Vec<String>)> {
    if value.len() > 1 && value.ends_with('/') && !value.contains("://") {
        return Some((value.into(), vec![format!("{value}{name}\0")]));
    }
    pattern!(file, r"^((?:[\w.-]+/)*)[\w-]+\.[A-Za-z]{3,4}$");
    let folder = file().captures(value)?[1].to_string();
    let values = ["", "/.", "\0.jpg"].map(|end| format!("{folder}{name}{end}"));
    Some((folder, values.to_vec()))
}

/// Folders the site serves its own scripts and pictures from.
fn asset_folders(page: &Response) -> Vec<String> {
    pattern!(
        asset,
        r#"(?i)(?:src|href)\s*=\s*["']?/([\w-]+)/[^\s"'<>]+\.(?:css|js|png|jpe?g|gif|svg|ico)\b"#
    );
    let body = String::from_utf8_lossy(page.body());
    let mut out: Vec<String> = Vec::new();
    for found in asset().captures_iter(&body) {
        if !out.iter().any(|f| *f == found[1]) {
            out.push(found[1].to_string());
        }
    }
    out.truncate(2);
    out
}

struct DangerousUpload;
impl ActiveCheck for DangerousUpload {
    fn id(&self) -> &str {
        "upload.dangerous_file"
    }
    fn phase(&self) -> Phase {
        // The files stay on the server.
        Phase::A3
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        UPLOAD_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let mut findings = Vec::new();
            for part in file_parts(&ctx.exchange.request).iter().take(3) {
                findings.extend(self.test(ctx, part).await);
            }
            findings
        })
    }
}

impl DangerousUpload {
    async fn test(&self, ctx: &ActiveCheckContext<'_>, part: &FilePart) -> Option<Finding> {
        // A harmless file first: without a way to fetch it, nothing about
        // the others could be shown.
        let mut known = None;
        for (extension, kind) in [("txt", "text/plain"), ("png", "image/png")] {
            let word = unique();
            let name = format!("vane{word}.{extension}");
            let found = upload(ctx, part, (&name, kind, &word), &word, None).await;
            if let Some(found) = found {
                // A server that renames files is asked for the name each time.
                let kept = found.at.path().ends_with(&name);
                known = Some((found.at, if kept { name } else { "\0".into() }));
                break;
            }
        }
        let (a, b) = (41_231u64, 50_777u64);
        let product = format!("vu{}vu", a * b);
        let php = format!("GIF89a<?php echo 'vu'.({a}*{b}).'vu'; ?>");
        if let Some(found) = self.chosen_name(ctx, part, &php, &product).await {
            return Some(found);
        }
        let Some(known) = known else {
            return self.outside_folder(ctx, part).await;
        };
        let tag = format!("vu<%= {a}L*{b}L %>vu");
        for (extension, kind, data, language) in [
            ("php", "application/x-php", &php, "PHP"),
            ("php", "image/gif", &php, "PHP"),
            ("phtml", "image/gif", &php, "PHP"),
            // Spellings that filters for the plain extension let through.
            ("pHp", "image/gif", &php, "PHP"),
            ("php5", "image/gif", &php, "PHP"),
            ("phar", "image/gif", &php, "PHP"),
            ("php.", "image/gif", &php, "PHP"),
            ("php ", "image/gif", &php, "PHP"),
            ("php. .", "image/gif", &php, "PHP"),
            ("php::$DATA", "image/gif", &php, "PHP"),
            ("pphphp", "image/gif", &php, "PHP"),
            ("php.gif", "image/gif", &php, "PHP"),
            ("jsp", "image/gif", &tag, "JSP"),
            ("aspx", "image/gif", &tag, "ASP.NET"),
        ] {
            let name = format!("vane{}.{extension}", unique());
            let ran = upload(ctx, part, (&name, kind, data), &product, Some(&known)).await;
            if let Some(ran) = ran {
                let detail = format!(
                    "An uploaded {language} file is executed by the server. The file '{name}', sent as '{kind}', contains a multiplication; fetching {} returned its result. Whoever can upload here can run any code on the server. The test files stay on the server: delete the files whose names start with 'vane'.",
                    ran.at
                );
                return Some(self.finding(ctx, detail, Severity::High, ran));
            }
        }
        for (extension, kind, media, severity) in [
            ("html", "text/html", "text/html", Severity::Medium),
            ("svg", "image/svg+xml", "image/svg", Severity::Medium),
            // Filters that look for the plain extension, in lower case, or
            // for a picture's extension anywhere in the name.
            ("Html", "text/html", "text/html", Severity::Medium),
            ("xhtml", "image/png", "xhtml", Severity::Medium),
            ("png.html", "image/png", "text/html", Severity::Medium),
        ] {
            let word = unique();
            let script = format!("<script>/*{word}*/</script>");
            let data = match extension {
                "svg" => format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{script}</svg>"),
                "xhtml" => format!("<html xmlns=\"http://www.w3.org/1999/xhtml\">{script}</html>"),
                _ => format!("<html>{script}</html>"),
            };
            let name = format!("vane{}.{extension}", unique());
            let shown = upload(ctx, part, (&name, kind, &data), &script, Some(&known)).await;
            let Some(shown) = shown else { continue };
            let response = shown.fetched.response.as_ref()?;
            let served = |header: &str| response.header(header).unwrap_or("").to_ascii_lowercase();
            if !served("content-type").contains(media)
                || served("content-disposition").contains("attachment")
                || served("content-security-policy").contains("sandbox")
            {
                continue;
            }
            let detail = format!(
                "An uploaded file is served as a page of this site, scripts included: '{name}' came back from {} as '{}'. A user who opens such a file runs the uploader's script in their own session (stored cross-site scripting). The test files stay on the server: delete the files whose names start with 'vane'.",
                shown.at,
                response.header("content-type").unwrap_or("")
            );
            return Some(self.finding(ctx, detail, severity, shown));
        }
        None
    }

    /// The file looks harmless, but another parameter decides under which
    /// name it is stored.
    async fn chosen_name(
        &self,
        ctx: &ActiveCheckContext<'_>,
        part: &FilePart,
        php: &str,
        product: &str,
    ) -> Option<Finding> {
        let base = &ctx.exchange.request;
        let cfg = InsertionPointConfig {
            kinds: vec!["param_url".into(), "param_multipart".into()],
            ..Default::default()
        };
        for point in vane_core::derive_insertion_points(base, &cfg) {
            // The file itself is tested on its own.
            if point.range == part.filename || point.range == part.content {
                continue;
            }
            let name = format!("vane{}.php", unique());
            let Some((folder, values)) = storage_values(&point.original_text(), &name) else {
                continue;
            };
            for value in values {
                let picture = format!("vane{}.jpg", unique());
                let request = with_file(base, part, &picture, "image/jpeg", php);
                // The positions have moved.
                let request = vane_core::derive_insertion_points(&request, &cfg)
                    .iter()
                    .find(|p| p.kind == point.kind && p.name == point.name)
                    .map(|p| p.build_request(&request, &encode_splice(p, &value)))?;
                let Ok(response) = ctx.http.send(request.clone()).await else {
                    continue;
                };
                if response.status() >= 400 {
                    continue;
                }
                let mut places = mentioned(&base.url, &response, &[], &name);
                for folder in [folder.as_str()].iter().chain(UPLOAD_FOLDERS) {
                    for from in ["", "/", "../"] {
                        places.extend(base.url.join(&format!("{from}{folder}{name}")).ok());
                    }
                }
                let Some((at, fetched)) = fetch_back(ctx, places, product).await else {
                    continue;
                };
                let detail = format!(
                    "The parameter '{}' decides under which name an uploaded file is stored. With the value {value:?}, a file sent as the picture '{picture}' became a PHP program: fetching {at} returned the result of its multiplication. Whoever can upload here can run any code on the server. The test files stay on the server: delete the files whose names start with 'vane'.",
                    point.name
                );
                let proof = Uploaded {
                    at,
                    sent: HttpExchange::observed(request, response),
                    fetched,
                };
                return Some(self.finding(ctx, detail, Severity::High, proof));
            }
        }
        None
    }

    /// The upload folder cannot be read, but `../` in the file name may lead
    /// to one that can.
    async fn outside_folder(
        &self,
        ctx: &ActiveCheckContext<'_>,
        part: &FilePart,
    ) -> Option<Finding> {
        let base = &ctx.exchange.request;
        let folders = asset_folders(ctx.exchange.response.as_ref()?);
        for folder in folders {
            for up in ["../", "../../"] {
                let word = unique();
                let file = format!("vane{word}.txt");
                let name = format!("{up}{folder}/{file}");
                let request = with_file(base, part, &name, "text/plain", &word);
                let Ok(response) = ctx.http.send(request.clone()).await else {
                    continue;
                };
                let place = base.url.join(&format!("/{folder}/{file}")).ok()?;
                let Some((at, fetched)) = fetch_back(ctx, vec![place], &word).await else {
                    continue;
                };
                let detail = format!(
                    "The name of an uploaded file may contain '../': the file sent as '{name}' was stored outside the upload folder and could be read at {at}. An attacker can place or overwrite files elsewhere on the server, such as scripts of this site. The test file stays on the server: delete the files whose names start with 'vane'."
                );
                let proof = Uploaded {
                    at,
                    sent: HttpExchange::observed(request, response),
                    fetched,
                };
                return Some(self.finding(ctx, detail, Severity::High, proof));
            }
        }
        None
    }

    fn finding(
        &self,
        ctx: &ActiveCheckContext<'_>,
        detail: String,
        severity: Severity,
        proof: Uploaded,
    ) -> Finding {
        let mut f = ctx.finding(UPLOAD_DEF, detail, Confidence::Certain);
        f.severity = severity;
        f.evidence = vec![proof.sent, proof.fetched];
        f
    }
}

// ------------------------------------------------------ session identifiers

/// New identifiers collected before judging them.
const ID_SAMPLES: usize = 6;

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Why numbers can be guessed.
fn guessable_numbers(numbers: &[u128], now: u64) -> Option<&'static str> {
    let near_now = |n: u128| {
        let n = match n {
            n if n > 100_000_000_000_000 => n / 1_000_000,
            n if n > 100_000_000_000 => n / 1_000,
            n => n,
        };
        n.abs_diff(now as u128) < 86_400
    };
    if numbers.iter().all(|n| near_now(*n)) {
        return Some("each value is the time at which it was made");
    }
    let counts = numbers
        .windows(2)
        .all(|w| w[1] > w[0] && w[1] - w[0] <= 1000);
    counts.then_some("each value is the previous one plus a small number")
}

/// Why the next of these identifiers, listed in the order they were issued,
/// can be guessed. `now` is the time they were issued, in seconds.
pub fn guessable(values: &[String], now: u64) -> Option<String> {
    let distinct: HashSet<&String> = values.iter().collect();
    if values.len() < 4 || distinct.len() < values.len() {
        return None; // too few, or not a new one each time
    }
    let numbers = |radix: u32, texts: &[String]| -> Option<Vec<u128>> {
        texts
            .iter()
            .map(|v| u128::from_str_radix(v, radix).ok())
            .collect()
    };
    if let Some(why) = numbers(10, values).and_then(|n| guessable_numbers(&n, now)) {
        return Some(why.into());
    }
    if values.iter().all(|v| v.len() <= 16) {
        if let Some(why) = numbers(16, values).and_then(|n| guessable_numbers(&n, now)) {
            return Some(format!("{why} (written in hexadecimal)"));
        }
    }
    let decoded: Option<Vec<String>> = values
        .iter()
        .map(|v| {
            let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
            let bytes = engine.decode(v.trim_end_matches('=')).ok()?;
            String::from_utf8(bytes).ok()
        })
        .collect();
    if let Some(why) = decoded
        .and_then(|d| numbers(10, &d))
        .and_then(|n| guessable_numbers(&n, now))
    {
        return Some(format!("{why} (encoded as base64)"));
    }
    for (length, name, hash) in [
        (32, "MD5", md5_hex as fn(&[u8]) -> String),
        (40, "SHA-1", sha1_hex),
    ] {
        if !values
            .iter()
            .all(|v| v.len() == length && v.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            continue;
        }
        let all_in = |candidates: &mut dyn Iterator<Item = u64>| {
            let hashes: HashSet<String> =
                candidates.map(|n| hash(n.to_string().as_bytes())).collect();
            values
                .iter()
                .all(|v| hashes.contains(&v.to_ascii_lowercase()))
        };
        if all_in(&mut (0..=20_000)) {
            return Some(format!("each value is the {name} hash of a small number"));
        }
        if all_in(&mut (now.saturating_sub(300)..=now + 300)) {
            return Some(format!("each value is the {name} hash of the current time"));
        }
    }
    // What varies, taking every character for as random as it can be.
    let shortest = values.iter().map(String::len).min().unwrap_or(0);
    let hexadecimal = values
        .iter()
        .all(|v| v.bytes().all(|b| b.is_ascii_hexdigit()));
    let decimal = values.iter().all(|v| v.bytes().all(|b| b.is_ascii_digit()));
    let per_character = match (decimal, hexadecimal) {
        (true, _) => 3.33,
        (_, true) => 4.0,
        _ => 6.0,
    };
    let varying = (0..shortest)
        .filter(|&i| {
            let first = values[0].as_bytes()[i];
            values.iter().any(|v| v.as_bytes()[i] != first)
        })
        .count();
    let longer = values.iter().map(String::len).max().unwrap_or(0) - shortest;
    let bits = (varying + longer) as f64 * per_character;
    (bits < 40.0).then(|| {
        format!(
            "only {} character(s) differ between values, at most 2^{} possibilities",
            varying + longer,
            bits.ceil() as u32
        )
    })
}

pattern!(
    session_name,
    r"(?i)(sess|sid$|^sid|^id$|auth|token|remember)"
);

/// Session cookies a response sets: name and value.
fn session_cookies(response: &Response) -> Vec<(String, String)> {
    pattern!(not_session, r"(?i)(csrf|xsrf|consent|lang|theme)");
    response
        .headers_all("set-cookie")
        .iter()
        .filter_map(|c| c.split(';').next()?.split_once('='))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .filter(|(n, v)| {
            !v.is_empty()
                && !v.eq_ignore_ascii_case("deleted")
                && session_name().is_match(n)
                && !not_session().is_match(n)
        })
        .collect()
}

struct WeakSessionId {
    /// Ask as new visitors, or repeat a page that hands out identifiers.
    fresh_visitor: bool,
    /// Cookies already judged.
    tested: Mutex<HashSet<String>>,
}

impl ActiveCheck for WeakSessionId {
    fn id(&self) -> &str {
        match self.fresh_visitor {
            true => "session.weak_id",
            false => "session.weak_id_page",
        }
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        match self.fresh_visitor {
            true => CheckScope::Host,
            false => CheckScope::Request,
        }
    }
    fn issue_def_id(&self) -> u32 {
        WEAK_ID_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            if !self.fresh_visitor {
                let Some(first) = ctx.exchange.response.as_ref() else {
                    return vec![];
                };
                let new = {
                    let mut tested = self.tested.lock().unwrap();
                    let names = session_cookies(first).into_iter().map(|(n, _)| n);
                    names.filter(|n| tested.insert(n.clone())).count()
                };
                if new == 0 {
                    return vec![];
                }
            }
            let mut answers = Vec::new();
            for _ in 0..ID_SAMPLES {
                let answer = match self.fresh_visitor {
                    true => as_stranger(ctx, &base.url).await,
                    false => match ctx.http.send(base.clone()).await {
                        Ok(response) => Some(HttpExchange::observed(base.clone(), response)),
                        Err(_) => None,
                    },
                };
                let Some(answer) = answer else { continue };
                // No session for the first visitor: none for the others.
                if answer
                    .response
                    .as_ref()
                    .is_none_or(|r| session_cookies(r).is_empty())
                {
                    break;
                }
                answers.push(answer);
            }
            let issued: Vec<Vec<(String, String)>> = answers
                .iter()
                .filter_map(|a| a.response.as_ref())
                .map(session_cookies)
                .collect();
            let mut findings = Vec::new();
            for (name, _) in issued.first().into_iter().flatten() {
                let values: Vec<String> = issued
                    .iter()
                    .filter_map(|cookies| cookies.iter().find(|(n, _)| n == name))
                    .map(|(_, v)| v.clone())
                    .collect();
                let Some(why) = guessable(&values, now_seconds()) else {
                    continue;
                };
                let mut f = ctx.finding(
                    WEAK_ID_DEF,
                    format!(
                        "The session cookie '{name}' can be guessed: {why}. Values issued one after another: {}. An attacker who guesses the value of another user takes over that session.",
                        values.join(", ")
                    ),
                    Confidence::Firm,
                );
                f.parameter = Some(name.clone());
                f.evidence = answers.iter().take(3).cloned().collect();
                findings.push(f);
            }
            findings
        })
    }
}

// ----------------------------------------------------------- password reset

/// The secret of a password reset in the answer to asking for one.
fn reset_secret(response: &Response) -> Option<String> {
    pattern!(
        link,
        r#"(?i)https?:[\\/]+[^\s"'<>]*(?:reset|recover)[^\s"'<>]*[?&](?:[a-z_-]*(?:token|code|key))=([A-Za-z0-9._~%-]{4,})"#
    );
    pattern!(
        member,
        r#"(?i)"(?:[a-z_-]*(?:reset|recovery)[a-z_-]*(?:token|code|key|pin)|otp|one_?time_?(?:code|password)|(?:new|temp|temporary)_?password|token)"\s*:\s*(?:"([^"\s]{4,})"|(\d{4,}))"#
    );
    let body = String::from_utf8_lossy(response.body());
    if let Some(found) = link().captures(&body) {
        return Some(found[1].to_string());
    }
    let json = body.trim_start().starts_with(['{', '[']);
    let found = member().captures(&body).filter(|_| json)?;
    found
        .get(1)
        .or(found.get(2))
        .map(|m| m.as_str().to_string())
}

/// Whether a request asks for a forgotten password to be reset.
fn asks_for_reset(request: &Request) -> bool {
    pattern!(
        path,
        r"(?i)(forgot|forgotten|lost|recover|reset|request)[-_/.]?(my[-_]?)?(pass|pwd|account)|pass(word)?[-_/.]?(forgot|recover|reset|lost)"
    );
    pattern!(who, r"(?i)(mail|user|login|account|phone)");
    let target = request.url.path().to_string();
    let content = format!(
        "{} {}",
        request.url.query().unwrap_or(""),
        String::from_utf8_lossy(request.body())
    );
    path().is_match(&target) && who().is_match(&content)
}

struct ResetTokenExposed;
impl ActiveCheck for ResetTokenExposed {
    fn id(&self) -> &str {
        "reset.token_exposed"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        RESET_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            if !asks_for_reset(base) {
                return vec![];
            }
            let mut secrets = Vec::new();
            let mut evidence = Vec::new();
            for _ in 0..5 {
                let Ok(response) = ctx.http.send(base.clone()).await else {
                    break;
                };
                let Some(secret) = reset_secret(&response) else {
                    break;
                };
                secrets.push(secret);
                evidence.push(HttpExchange::observed(base.clone(), response));
            }
            // A value that never changes is not made for this request.
            let distinct: HashSet<&String> = secrets.iter().collect();
            if distinct.len() < 2 {
                return vec![];
            }
            let also = match guessable(&secrets, now_seconds()) {
                Some(why) => format!(" It can also be guessed: {why}."),
                None => String::new(),
            };
            let mut f = ctx.finding(
                RESET_DEF,
                format!(
                    "Asking for a password reset returns the secret that should only be sent to the account's owner, a new one each time: {}. Anyone who knows a user's name or address can set a new password for that account.{also}",
                    secrets[..2].join(", ")
                ),
                Confidence::Firm,
            );
            evidence.truncate(2);
            f.evidence = evidence;
            vec![f]
        })
    }
}

// -------------------------------------------------------------------- caches

/// What a cache says about a response: `Some(true)` when it was stored
/// before, `None` when no cache shows itself.
pub fn from_cache(response: &Response) -> Option<bool> {
    let mut seen = None;
    for name in [
        "x-cache",
        "x-cache-status",
        "cf-cache-status",
        "x-proxy-cache",
        "x-drupal-cache",
        "x-cache-hits",
        "cdn-cache",
        "x-nginx-cache",
        "cache-status",
    ] {
        let Some(value) = response.header(name) else {
            continue;
        };
        let value = value.to_ascii_lowercase();
        let hits = name == "x-cache-hits"
            && value
                .split(',')
                .any(|n| n.trim().parse::<u32>().is_ok_and(|n| n > 0));
        seen = Some(seen == Some(true) || value.contains("hit") || hits);
    }
    if let Some(age) = response.header("age").and_then(|a| a.trim().parse().ok()) {
        let age: u64 = age;
        seen = Some(seen == Some(true) || age > 0);
    }
    // Two numbers: this request, and the one that stored the response.
    if let Some(ids) = response.header("x-varnish") {
        seen = Some(seen == Some(true) || ids.split_whitespace().count() > 1);
    }
    seen
}

/// Headers applications build addresses from, and caches rarely key on.
const UNKEYED: &[&str] = &[
    "X-Forwarded-Host",
    "X-Host",
    "X-Forwarded-Server",
    "X-Original-Host",
    "X-HTTP-Host-Override",
    "X-Forwarded-Prefix",
    "X-Original-URL",
];

/// `url` made different from every address in use: with a parameter of its own,
/// or with a longer value of the parameter `by`.
fn own_address(url: &url::Url, by: Option<&str>, value: &str) -> url::Url {
    let mut own = url.clone();
    let Some(by) = by else {
        own.query_pairs_mut().append_pair("vanecb", value);
        return own;
    };
    own.query_pairs_mut()
        .clear()
        .extend_pairs(url.query_pairs().map(|(name, old)| {
            let new = if name == by {
                format!("{old}{value}")
            } else {
                old.into_owned()
            };
            (name.into_owned(), new)
        }));
    own
}

/// The part of the address the cache in front of `base` tells pages apart by,
/// so that probes are stored where no visitor gets them. A cache that ignores
/// it stores the first answer and returns it for the second address.
async fn keyed_part(ctx: &ActiveCheckContext<'_>, base: &Request) -> Option<Option<String>> {
    let mut parts = vec![None];
    for (name, _) in base.url.query_pairs() {
        if !parts.iter().flatten().any(|n| *n == name) && parts.len() < 5 {
            parts.push(Some(name.into_owned()));
        }
    }
    'parts: for part in parts {
        for _ in 0..2 {
            let url = own_address(&base.url, part.as_deref(), &unique());
            let answer = ctx.http.send(variant(base, &url, &[])).await.ok()?;
            if from_cache(&answer) != Some(false) {
                continue 'parts;
            }
        }
        return Some(part);
    }
    None
}

struct CachePoisoning;
impl ActiveCheck for CachePoisoning {
    fn id(&self) -> &str {
        "cache.poisoning"
    }
    fn phase(&self) -> Phase {
        Phase::A3
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        CACHE_POISONING_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            let cached = ctx.exchange.response.as_ref().and_then(from_cache);
            if !is_get(base) || cached.is_none() {
                return vec![];
            }
            // Every request here has an address of its own. If the cache
            // ignored that part of it, real visitors would get the probe.
            let Some(part) = keyed_part(ctx, base).await else {
                return vec![];
            };
            let mut proven: Option<(&str, String, Vec<HttpExchange>)> = None;
            for _ in 0..2 {
                let word = unique();
                let url = own_address(&base.url, part.as_deref(), &unique());
                let values: Vec<(&str, String)> = UNKEYED
                    .iter()
                    .enumerate()
                    .map(|(i, name)| {
                        let host = format!("{word}{}.test", (b'a' + i as u8) as char);
                        match *name {
                            "X-Forwarded-Prefix" | "X-Original-URL" => (*name, format!("/{host}")),
                            _ => (*name, host),
                        }
                    })
                    .collect();
                let probe = variant(base, &url, &values);
                let clean = variant(base, &url, &[]);
                let Ok(poisoned) = ctx.http.send(probe.clone()).await else {
                    return vec![];
                };
                let Ok(after) = ctx.http.send(clean.clone()).await else {
                    return vec![];
                };
                let place = |response: &Response, value: &str| {
                    let value = value.trim_start_matches('/');
                    response.body_contains(value.as_bytes())
                        || response
                            .header("location")
                            .is_some_and(|l| l.contains(value))
                };
                let hit = values
                    .iter()
                    .find(|(_, v)| place(&poisoned, v) && place(&after, v));
                let Some((name, value)) = hit else {
                    return vec![];
                };
                if proven.as_ref().is_some_and(|(earlier, ..)| earlier != name) {
                    return vec![];
                }
                proven = Some((
                    name,
                    value.clone(),
                    vec![
                        HttpExchange::observed(probe, poisoned),
                        HttpExchange::observed(clean, after),
                    ],
                ));
            }
            let Some((name, value, evidence)) = proven else {
                return vec![];
            };
            let mut f = ctx.finding(
                CACHE_POISONING_DEF,
                format!(
                    "The value of the header '{name}' is written into the page, and the page is then stored for everybody: after one request with '{name}: {value}', a second request without the header got the same value. Reproduced twice. The probes used an address of their own (parameter '{}'), so no visitor received them.",
                    part.as_deref().unwrap_or("vanecb")
                ),
                Confidence::Certain,
            );
            f.parameter = Some(name.to_string());
            f.evidence = evidence;
            vec![f]
        })
    }
}

struct CacheDeception;
impl ActiveCheck for CacheDeception {
    fn id(&self) -> &str {
        "cache.deception"
    }
    fn phase(&self) -> Phase {
        Phase::A3
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        CACHE_DECEPTION_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            let Some(page) = ctx.exchange.response.as_ref() else {
                return vec![];
            };
            if !is_get(base) || page.status() != 200 || base.url.path() == "/" {
                return vec![];
            }
            let Ok(again) = ctx.http.send(base.clone()).await else {
                return vec![];
            };
            let samples = [Fingerprint::of(page), Fingerprint::of(&again)];
            let Some(own) = Baseline::from_samples(&samples) else {
                return vec![];
            };
            let same = |response: &Response| {
                own.equivalent(
                    &Fingerprint::of(response),
                    &own.ignore_with(&HashSet::new()),
                )
            };
            for separator in ["/", ";"] {
                let address = |word: &str| {
                    let mut url = base.url.clone();
                    let path = url.path().trim_end_matches('/').to_string();
                    url.set_path(&format!("{path}{separator}{word}.css"));
                    url
                };
                let url = address(&unique());
                let request = variant(base, &url, &[]);
                let Ok(disguised) = ctx.http.send(request.clone()).await else {
                    continue;
                };
                if disguised.status() != 200 || !same(&disguised) {
                    continue;
                }
                // Without a session: the same address, which a cache may have
                // stored, and one that was never requested.
                let Some(stolen) = as_stranger(ctx, &url).await else {
                    continue;
                };
                // A stored page is returned to the letter. A similar one was
                // made for the visitor.
                let stored = |r: &Response| r.body() == disguised.body();
                if !stolen.response.as_ref().is_some_and(stored) {
                    continue;
                }
                let Some(control) = as_stranger(ctx, &address(&unique())).await else {
                    continue;
                };
                if control.response.as_ref().is_none_or(same) {
                    continue; // everybody may read this page
                }
                // The login has to make that difference, not another header
                // of the page's own request.
                let plain = plain_with_login(base, &address(&unique()));
                if !ctx.http.send(plain).await.is_ok_and(|r| same(&r)) {
                    continue;
                }
                let mut f = ctx.finding(
                    CACHE_DECEPTION_DEF,
                    format!(
                        "A private page is stored for everybody when it is opened under an address that looks like a style sheet. After the signed-in user requested {url}, the same address returned the page to a visitor without a session; an address that had not been requested before did not. An attacker sends such a link to a user and then reads their page."
                    ),
                    Confidence::Firm,
                );
                f.evidence = vec![HttpExchange::observed(request, disguised), stolen, control];
                return vec![f];
            }
            vec![]
        })
    }
}

// ---------------------------------------------------------- race conditions

/// Requests sent at the same moment.
const BURST: usize = 10;

/// Whether a request looks like something that may be done only once.
fn single_use(request: &Request) -> bool {
    pattern!(
        words,
        r"(?i)(coupon|voucher|redeem|gift[-_]?card|promo|claim|withdraw|bonus|reward|vote|invite|referral|one[-_]?time)"
    );
    let method = request.parsed().method.to_ascii_uppercase();
    let content = format!(
        "{} {}",
        target_of(&request.url),
        String::from_utf8_lossy(request.body())
    );
    matches!(method.as_str(), "POST" | "PUT" | "PATCH") && words().is_match(&content)
}

struct SingleUseRace;
impl ActiveCheck for SingleUseRace {
    fn id(&self) -> &str {
        "race.single_use"
    }
    fn phase(&self) -> Phase {
        // Performs the action, possibly several times.
        Phase::A5
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        RACE_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            if !single_use(base) {
                return vec![];
            }
            let burst =
                futures::future::join_all((0..BURST).map(|_| ctx.http.send(base.clone()))).await;
            let burst: Vec<Response> = burst.into_iter().flatten().collect();
            let mut later = Vec::new();
            for _ in 0..3 {
                later.extend(ctx.http.send(base.clone()).await.ok());
            }
            // Being asked to slow down is not the same as "already used".
            let limited = |r: &Response| {
                matches!(r.status(), 429 | 503)
                    || r.body_contains(b"too many")
                    || r.body_contains(b"rate limit")
            };
            if later.len() < 3 || later.iter().chain(&burst).any(limited) {
                return vec![];
            }
            let samples: Vec<Fingerprint> = later.iter().map(Fingerprint::of).collect();
            let Some(refused) = Baseline::from_samples(&samples) else {
                return vec![];
            };
            let ignore = refused.ignore_with(&HashSet::new());
            let accepted: Vec<&Response> = burst
                .iter()
                .filter(|r| r.status() < 400 && refused.different(&Fingerprint::of(r), &ignore))
                .collect();
            if accepted.len() < 2 {
                return vec![];
            }
            let mut f = ctx.finding(
                RACE_DEF,
                format!(
                    "This action looks as if it should work only once, but {} of {BURST} identical requests sent at the same moment were accepted, while the {} sent afterwards were all refused. Check whether the limit is meant to be 1: if it is, the check and the update are not done in one step, and an attacker can repeat the action by sending requests in parallel.",
                    accepted.len(),
                    later.len()
                ),
                Confidence::Tentative,
            );
            f.evidence = accepted
                .into_iter()
                .take(2)
                .chain(later.first())
                .map(|r| HttpExchange::observed(base.clone(), r.clone()))
                .collect();
            vec![f]
        })
    }
}

// ------------------------------------------------- files that can be counted

/// A file meant for reading or printing, not a part of the page's design.
fn is_document(response: &Response) -> bool {
    pattern!(
        kind,
        r"(?i)^(application/(pdf|msword|rtf|zip|octet-stream|vnd\.(ms-|openxml|oasis))|text/csv)"
    );
    let kind_fits = kind().is_match(response.header("content-type").unwrap_or("").trim());
    let attached = response
        .header("content-disposition")
        .is_some_and(|d| d.trim().to_ascii_lowercase().starts_with("attachment"));
    response.status() == 200 && !response.body().is_empty() && (kind_fits || attached)
}

/// `value` split around its last number, and the number.
fn numbered(value: &str) -> Option<(&str, u64, &str)> {
    pattern!(number, r"^(.*?)(\d{1,9})(\D*)$");
    let parts = number().captures(value)?;
    let part = |i: usize| parts.get(i).map_or("", |m| m.as_str());
    // `v2.0-beta` or `../a1/b` are not record numbers.
    let plain = |text: &str| text.len() <= 12 && !text.contains(['/', '\\', ':', ' ']);
    (plain(part(1)) && plain(part(3))).then_some((part(1), part(2).parse().ok()?, part(3)))
}

struct CountedFiles;
impl ActiveCheck for CountedFiles {
    fn id(&self) -> &str {
        "access.counted_files"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        COUNTED_FILES_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        use vane_core::InsertionKind as Kind;
        pattern!(
            about_files,
            r"(?i)(pdf|docu?|file|invoice|receipt|download|report|attachment|statement|export|contract|certificate)"
        );
        pattern!(
            record_name,
            r"(?i)(^|[^a-z])(id|no|nr|num|number)$|[a-z](Id|ID|No|Nr)$"
        );
        Box::pin(async move {
            let kinds = [
                Kind::ParamUrl,
                Kind::ParamBody,
                Kind::ParamJson,
                Kind::ParamMultipart,
                Kind::UrlPathFilename,
            ];
            let Some(ip) = ctx.insertion_point.filter(|ip| kinds.contains(&ip.kind)) else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let value = ip.original_text().trim_matches('"').to_string();
            let own = ctx.exchange.response.as_ref().filter(|r| is_document(r));
            let hint = own.is_some()
                || about_files().is_match(&ip.name)
                || about_files().is_match(target_of(&base.url));
            // The form was sent with a guess: a small number is likelier.
            let (before, numbers, after) = match (numbered(&value), own) {
                (Some((before, n, after)), Some(_)) => {
                    let near = [n + 1, n.wrapping_sub(1), n + 2, n.wrapping_sub(2), n + 3];
                    (
                        before,
                        near.into_iter().filter(|n| *n < 1 << 40).collect(),
                        after,
                    )
                }
                (_, None) if record_name().is_match(&ip.name) => ("", (1..=10).collect(), ""),
                _ => ("", Vec::new(), ""),
            };
            if !hint || numbers.is_empty() {
                return vec![];
            }
            let request = |number: u64| {
                let value = format!("{before}{number}{after}");
                ip.build_request(base, &encode_splice(ip, &value))
            };
            let mut files: Vec<(u64, HttpExchange)> = Vec::new();
            if let (Some((_, number, _)), Some(_)) = (numbered(&value), own) {
                files.push((number, ctx.exchange.clone()));
            }
            for number in numbers {
                let probe = request(number);
                let Ok(response) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let known = |(_, file): &(u64, HttpExchange)| {
                    let other = file.response.as_ref();
                    other.is_some_and(|other| other.body() == response.body())
                };
                if is_document(&response) && !files.iter().any(known) {
                    files.push((number, HttpExchange::observed(probe, response)));
                }
                if files.len() == 2 {
                    break;
                }
            }
            if files.len() < 2 {
                return vec![];
            }
            // An application that makes a file for any number shows nothing.
            let control = request(987_654_321);
            let Ok(none) = ctx.http.send(control.clone()).await else {
                return vec![];
            };
            if is_document(&none) {
                return vec![];
            }
            let logged_in = base.header("authorization").is_some()
                || base.header("cookie").is_some()
                || !ctx.http.cookies_for(&base.url).is_empty();
            let listed: Vec<String> = files.iter().map(|(n, _)| n.to_string()).collect();
            let mut f = ctx.finding(
                COUNTED_FILES_DEF,
                format!(
                    "The number in parameter '{}' decides which file is returned. The numbers {} returned different files, and a number out of range returned none, so all files can be collected by counting. Check whether they belong to different people: if so, one person can read the files of all others.",
                    ip.name,
                    listed.join(" and "),
                ),
                Confidence::Tentative,
            );
            // Without a login the files may be meant for everybody.
            f.severity = if logged_in {
                Severity::Medium
            } else {
                Severity::Low
            };
            f.evidence = files.into_iter().map(|(_, e)| e).collect();
            f.evidence.push(HttpExchange::observed(control, none));
            vec![f]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(raw: &str) -> Response {
        Response::from_raw(Bytes::from(raw.to_string()), ResponseMeta::unmeasured())
    }

    fn post(url: &str, headers: &str, body: &str) -> Request {
        let url: url::Url = url.parse().unwrap();
        let raw = format!(
            "POST {} HTTP/1.1\r\nHost: t.test\r\n{headers}\r\n{body}",
            url.path()
        );
        Request::from_raw(url, Bytes::from(raw))
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn parameters_that_name_the_stored_file_are_recognised() {
        let values = |v: &str| storage_values(v, "v.php");
        let (folder, sent) = values("../upload/").unwrap();
        assert_eq!((folder.as_str(), sent.len()), ("../upload/", 1));
        assert_eq!(sent[0], "../upload/v.php\0");
        let (folder, sent) = values("pics/upload-19.jpg").unwrap();
        assert_eq!(folder, "pics/");
        assert_eq!(
            sent,
            ["pics/v.php", "pics/v.php/.", "pics/v.php\0.jpg"].map(String::from)
        );
        for other in [
            "",
            "/",
            "Submit",
            "vane",
            "3.14",
            "http://t.test/",
            "a b.jpg",
        ] {
            assert!(values(other).is_none(), "{other}");
        }
    }

    #[test]
    fn folders_of_scripts_and_pictures_are_read_from_the_page() {
        let page = response(
            "HTTP/1.1 200 OK\r\n\r\n<link href='/static/css/a.css'><script src=/js/b.js></script>\
             <img src='https://cdn.test/x/y.png'><a href='/help/me.html'>",
        );
        assert_eq!(asset_folders(&page), ["static", "js"]);
    }

    #[test]
    fn identifiers_that_can_be_guessed_are_recognised() {
        let now = 1_766_500_000;
        let why = |v: &[String]| guessable(v, now);
        assert!(why(&strings(&["7", "8", "9", "11"]))
            .unwrap()
            .contains("previous"));
        let times: Vec<String> = (0..4).map(|n| (now + n).to_string()).collect();
        assert!(why(&times).unwrap().contains("time"));
        let counted: Vec<String> = (5..9)
            .map(|n: u64| md5_hex(n.to_string().as_bytes()))
            .collect();
        assert!(why(&counted).unwrap().contains("MD5"));
        let clock: Vec<String> = (0..4)
            .map(|n| sha1_hex((now + n).to_string().as_bytes()))
            .collect();
        assert!(why(&clock)
            .unwrap()
            .contains("SHA-1 hash of the current time"));
        assert!(why(&strings(&["MTAw", "MTAx", "MTAy", "MTAz"]))
            .unwrap()
            .contains("base64"));
        assert!(why(&strings(&["user-ab1", "user-xy9", "user-qq3", "user-zz0"])).is_some());

        let strong: Vec<String> = (0..6)
            .map(|n| md5_hex(format!("a secret and {n}").as_bytes()))
            .collect();
        assert_eq!(why(&strong), None);
        assert_eq!(why(&strings(&["en", "en", "en", "en"])), None, "a setting");
    }

    #[test]
    fn names_are_tidied_like_servers_do() {
        for sent in ["a.php.", "a.php ", "a.php. .", "a.php::$DATA", "a.pphphp"] {
            assert_eq!(tidied(sent), "a.php", "{sent}");
        }
        assert_eq!(tidied("a.php.gif"), "a.php.gif");
    }

    #[test]
    fn files_are_replaced_in_multipart_requests() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nold\r\n--B--\r\n";
        let r = post(
            "http://t.test/up",
            "Content-Type: multipart/form-data; boundary=B\r\n",
            body,
        );
        let parts = file_parts(&r);
        assert_eq!(parts.len(), 1);
        let new = with_file(&r, &parts[0], "x.php", "image/gif", "new content");
        let text = String::from_utf8_lossy(new.raw()).into_owned();
        assert!(text
            .contains("filename=\"x.php\"\r\nContent-Type: image/gif\r\n\r\nnew content\r\n--B--"));
        assert!(text.contains("\r\n\r\nhi\r\n"));
    }

    #[test]
    fn uploaded_files_are_found_in_the_answer() {
        let base = "http://t.test/app/up".parse().unwrap();
        let r = response("HTTP/1.1 200 OK\r\n\r\n<pre>../files/vaneq.txt saved</pre> <a href=\"/logo.txt\"> {\"u\":\"\\/f\\/9.txt\"}");
        let urls = mentioned(&base, &r, b"<a href=\"/logo.txt\">", "vaneq.txt");
        let paths: Vec<&str> = urls.iter().map(|u| u.path()).collect();
        assert_eq!(paths, ["/files/vaneq.txt", "/f/9.txt"]);
    }

    #[test]
    fn reset_secrets_are_told_from_other_values() {
        let secret =
            |body: &str| reset_secret(&response(&format!("HTTP/1.1 200 OK\r\n\r\n{body}")));
        assert_eq!(secret(r#"{"resetToken":"abcd1234"}"#).unwrap(), "abcd1234");
        assert_eq!(secret(r#"{"otp":123456}"#).unwrap(), "123456");
        assert_eq!(
            secret("see http://t.test/reset?token=zz99yy").unwrap(),
            "zz99yy"
        );
        assert_eq!(secret(r#"{"message":"mail sent","code":200}"#), None);
        assert_eq!(secret(r#"<input name="token" value="abcdefgh">"#), None);

        assert!(asks_for_reset(&post(
            "http://t.test/forgot-password",
            "",
            "email=a"
        )));
        assert!(!asks_for_reset(&post(
            "http://t.test/profile",
            "",
            "email=a"
        )));
    }

    #[test]
    fn caches_are_recognised_by_their_headers() {
        let state = |h: &str| from_cache(&response(&format!("HTTP/1.1 200 OK\r\n{h}\r\n\r\n")));
        assert_eq!(state("X-Cache: HIT from a"), Some(true));
        assert_eq!(state("CF-Cache-Status: MISS"), Some(false));
        assert_eq!(state("Age: 0"), Some(false));
        assert_eq!(state("X-Varnish: 32770 3"), Some(true));
        assert_eq!(state("Cache-Control: public"), None);
    }

    #[test]
    fn only_actions_that_work_once_are_raced() {
        assert!(single_use(&post("http://t.test/cart/coupon", "", "code=A")));
        assert!(single_use(&post(
            "http://t.test/api",
            "",
            "{\"action\":\"redeem\"}"
        )));
        assert!(!single_use(&post("http://t.test/comment", "", "text=a")));
        let get = Request::get("http://t.test/vote".parse().unwrap());
        assert!(!single_use(&get));
    }

    #[test]
    fn chunked_bodies_are_joined() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert_eq!(dechunk(b"9\r\nabc"), None);
    }

    #[test]
    fn a_variant_keeps_headers_and_changes_the_address() {
        let base = Request::get("http://t.test/a?x=1".parse().unwrap());
        let url = own_address(&base.url, None, "q");
        let r = variant(&base, &url, &[("X-Host", "h.test".into())]);
        assert_eq!(r.parsed().target, "/a?x=1&vanecb=q");
        assert_eq!(r.header("x-host"), Some("h.test"));
        assert_eq!(r.header("host"), Some("t.test"));
        assert_ne!(unique(), unique());
        let url = "http://t.test/a?x=1&y=a%20b".parse().unwrap();
        let own = own_address(&url, Some("y"), "q");
        assert_eq!(own.as_str(), "http://t.test/a?x=1&y=a+bq");
    }
}
