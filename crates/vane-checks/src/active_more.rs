//! Additional in-band active checks:
//!
//! | Check | Technique | Proof |
//! |---|---|---|
//! | `cmdi.echo` | shell arithmetic echoed back (`;echo vc$((a*b))vc`, `set /a`) | computed product present (payload carries only operands) |
//! | `cmdi.time` | `sleep` / `ping` delays | delay scales across short/zero/long probes |
//! | `cmdi.second_step` | the same, run by a later request that reads what this one stored | computed product on the later page |
//! | `crlf.header_injection` | encoded CR/LF + header line | injected header present in the parsed response |
//! | `host.header_injection` | `X-Forwarded-Host` and raw `Host` override | canary host in `Location` or absolute URLs, absent from baseline |
//! | `nosqli.operator` | MongoDB-style operator objects / `name[$ne]` | operator behaves like a query predicate (differential), or a NoSQL error |
//! | `xxe.inband` | external entity in an XML body, or in a form/JSON body resent as XML | local file contents returned |
//! | `xpath.error`, `ldap.error` | characters that break the expression or filter | a parser error of that language, repeatable, absent without the payload |
//! | `csti.angular` | `{{…}}` in a page compiled by AngularJS | the expression is in markup the framework evaluates |

use bytes::Bytes;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::{InsertionKind, InsertionPoint, Phase};

use crate::diff::{encoding_residue, payload_tokens, Baseline, Fingerprint};
use crate::helpers::encode_splice;

pub const CRLF_DEF: u32 = 9000420;
pub const HOST_DEF: u32 = 9000421;
/// Shared with the out-of-band command-injection check.
pub const CMDI_DEF: u32 = 1048832;
pub const NOSQLI_DEF: u32 = 9000423;
/// Shared with the out-of-band XXE check.
pub const XXE_DEF: u32 = 1049600;
pub const XML_ENTITIES_DEF: u32 = 9000424;
pub const CSTI_DEF: u32 = 9000425;
pub const XPATH_DEF: u32 = 9000426;
pub const LDAP_DEF: u32 = 9000427;

pub fn more_active_checks() -> Vec<Box<dyn ActiveCheck>> {
    vec![
        Box::new(CmdiEcho),
        Box::new(CmdiTime),
        Box::new(CmdiSecondStep::default()),
        Box::new(CrlfInjection),
        Box::new(HostHeaderInjection),
        Box::new(NoSqlInjection),
        Box::new(XxeInband),
        Box::new(AngularTemplateInjection),
        Box::new(&XPATH_ERRORS),
        Box::new(&LDAP_ERRORS),
    ]
}

type Fut<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>>;

/// Kinds where a value reaches application code as a plain string.
fn value_kind(ip: &InsertionPoint) -> bool {
    matches!(
        ip.kind,
        InsertionKind::ParamUrl
            | InsertionKind::ParamBody
            | InsertionKind::ParamCookie
            | InsertionKind::ParamJson
            | InsertionKind::ParamXml
            | InsertionKind::ParamXmlAttribute
            | InsertionKind::ParamMultipart
            | InsertionKind::Header
            | InsertionKind::GraphQl
            | InsertionKind::UrlPathFilename
            | InsertionKind::UrlPathFolder
    )
}

/// The original value for a payload that ends one command and starts another;
/// never empty, see [`crate::helpers::keep_argument`].
fn command_argument(ip: &InsertionPoint) -> String {
    let o = original(ip);
    if o.trim().is_empty() {
        "1".into()
    } else {
        o
    }
}

fn original(ip: &InsertionPoint) -> String {
    ip.original_text().trim_matches('"').to_string()
}

/// Deterministic, parameter-specific operands (large product, never on a
/// normal page by accident).
fn operands(ip: &InsertionPoint, salt: u64) -> (u64, u64) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ salt;
    for b in ip.name.bytes().chain(ip.range.start.to_le_bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (40_009 + (h % 9_973), 50_021 + ((h >> 24) % 9_967))
}

// ------------------------------------------------------------- OS commands

struct CmdiEcho;
impl ActiveCheck for CmdiEcho {
    fn id(&self) -> &str {
        "cmdi.echo"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        CMDI_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point.filter(|ip| value_kind(ip)) else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let o = command_argument(ip);
            let (a, b) = operands(ip, 0x636d);
            let product = (a * b).to_string();
            let unix_marker = format!("vc{product}vc");
            if ctx
                .exchange
                .response
                .as_ref()
                .is_some_and(|r| r.body_contains(product.as_bytes()))
            {
                return vec![];
            }
            let sum = (a + b).to_string();
            let echo = format!("echo vc$(({a}*{b}))vc");
            let payloads: Vec<(String, &str)> = vec![
                (format!("{o};{echo}"), "sh"),
                (format!("{o}|{echo}"), "sh"),
                (format!("{o}$({echo})"), "sh"),
                (format!("{o}`{echo}`"), "sh"),
                (format!("{o}\n{echo}\n"), "sh"),
                (format!("{o}';{echo};'"), "sh"),
                (format!("{o}\";{echo};\""), "sh"),
                (format!("{o}&set /a {a}*{b}&"), "cmd"),
                (format!("{o}|set /a {a}*{b}"), "cmd"),
                // The parameter is the command, possibly run without a shell.
                (format!("expr {a} + {b}"), "expr"),
            ];
            for (payload, shell) in payloads {
                let probe = ip.build_request(base, &encode_splice(ip, &payload));
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let body = String::from_utf8_lossy(resp.body());
                // The product never appears in the payload (only its
                // operands do), so its presence proves evaluation even when
                // the application also echoes the command line.
                let result = match shell {
                    "sh" => &unix_marker,
                    "expr" => &sum,
                    _ => &product,
                };
                let executed = body.contains(result)
                    && !ctx
                        .exchange
                        .response
                        .as_ref()
                        .is_some_and(|r| r.body_contains(result.as_bytes()));
                if !executed {
                    continue;
                }
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' executed an injected {} command: the payload '{}' returned the computed result {result}, which only command execution can produce (the payload carries only the operands).",
                        ip.name,
                        if shell == "cmd" { "Windows" } else { "Unix" },
                        payload.escape_debug()
                    ),
                    Confidence::Certain,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

struct CmdiTime;
impl ActiveCheck for CmdiTime {
    fn id(&self) -> &str {
        "cmdi.time"
    }
    fn phase(&self) -> Phase {
        Phase::A4
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        CMDI_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point.filter(|ip| value_kind(ip)) else {
                return vec![];
            };
            let o = command_argument(ip);
            type Build = fn(&str, u32) -> String;
            let templates: [(&str, Build); 9] = [
                ("Unix shell", |o, d| format!("{o};sleep {d};")),
                ("Unix shell", |o, d| format!("{o}|sleep {d}")),
                ("Unix shell", |o, d| format!("{o}$(sleep {d})")),
                ("Unix shell", |o, d| format!("{o}`sleep {d}`")),
                ("Unix shell", |o, d| format!("{o}&&sleep {d}")),
                ("Unix shell", |o, d| format!("{o}\nsleep {d}\n")),
                ("Unix shell", |o, d| format!("{o}';sleep {d};'")),
                ("Unix shell", |o, d| format!("{o}\";sleep {d};\"")),
                ("Windows cmd", |o, d| {
                    // The full path keeps Unix from running its own `ping`,
                    // which reads `-n` differently and never stops.
                    format!("{o}&%SystemRoot%\\System32\\ping -n {} 127.0.0.1&", d + 1)
                }),
            ];
            let found =
                crate::timing::find_delay(ctx, ip, &templates, |(_, build), d| build(&o, d)).await;
            if let Some((index, proof, timing)) = found {
                let shell = templates[index].0;
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' executed an injected {shell} delay command: {}.",
                        ip.name,
                        proof.describe(timing)
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = proof.evidence;
                return vec![f];
            }
            vec![]
        })
    }
}

/// A value is stored by one request, and a command is built from it by
/// another. The application may check the value and remove a bad one, but
/// between storing and removing it a second request can already use it.
#[derive(Default)]
struct CmdiSecondStep {
    races: AtomicU32,
}

/// Parameters for which overlapping requests are tried, in one scan.
const RACES: u32 = 10;
const RACE_ROUNDS: usize = 8;

impl CmdiSecondStep {
    /// Pages that may use what `base` stores: this address without its
    /// parameters, and its neighbours.
    fn later_pages(ctx: &ActiveCheckContext<'_>, base: &Request) -> Vec<Request> {
        let mut plain = base.url.clone();
        plain.set_query(None);
        let mut pages = Vec::new();
        if base.parsed().method.eq_ignore_ascii_case("GET") {
            pages.push(plain);
        }
        let mut near = ctx.stored.map_or(vec![], |s| s.near(&base.url));
        near.sort_by_key(|url| url.query().is_some());
        for url in near {
            if url != base.url && !pages.contains(&url) {
                pages.push(url);
            }
        }
        pages.truncate(3);
        pages.into_iter().map(Request::get).collect()
    }
}

impl ActiveCheck for CmdiSecondStep {
    fn id(&self) -> &str {
        "cmdi.second_step"
    }
    fn phase(&self) -> Phase {
        // What it stores stays there.
        Phase::A3
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        CMDI_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            let stores =
                !base.parsed().method.eq_ignore_ascii_case("GET") || base.query_pairs().len() > 1;
            let kinds = [
                InsertionKind::ParamUrl,
                InsertionKind::ParamBody,
                InsertionKind::ParamJson,
                InsertionKind::ParamMultipart,
            ];
            let Some(ip) = ctx.insertion_point.filter(|ip| kinds.contains(&ip.kind)) else {
                return vec![];
            };
            let o = original(ip);
            if !stores || (!o.is_empty() && o.bytes().all(|b| b.is_ascii_digit())) {
                return vec![];
            }
            // A plain word first: does any other page show it afterwards?
            let word = crate::active_logic::unique();
            let request = |value: &str| ip.build_request(base, &encode_splice(ip, value));
            if ctx.http.send(request(&word)).await.is_err() {
                return vec![];
            }
            let mut later = None;
            for page in Self::later_pages(ctx, base) {
                let shown = ctx.http.send(page.clone()).await;
                if shown.is_ok_and(|r| r.body_contains(word.as_bytes())) {
                    later = Some(page);
                    break;
                }
            }
            let Some(later) = later else {
                return vec![];
            };
            let (a, b) = operands(ip, 0x7374);
            let marker = format!("vc{}vc", a * b);
            let echo = format!("echo vc$(({a}*{b}))vc");
            let found = |payload: &str,
                         overlapping: bool,
                         sent: HttpExchange,
                         seen: HttpExchange| {
                let how = match overlapping {
                    false => "right afterwards",
                    true => "sent at the same moment, before the application had removed the value again",
                };
                let mut f = ctx.finding(
                    CMDI_DEF,
                    format!(
                        "The value of parameter '{}' is stored, and a later request runs it as part of a Unix command: after '{}' was submitted, {} ({how}) showed the computed result {marker}, which only command execution can produce (the payload carries only the operands).",
                        ip.name,
                        payload.escape_debug(),
                        later.url,
                    ),
                    Confidence::Certain,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![sent, seen];
                vec![f]
            };
            let payloads = [
                format!("1$({echo})"),
                format!("1;{echo};"),
                format!("1';{echo};'"),
                format!("1\";{echo};\""),
            ];
            for payload in &payloads {
                let probe = request(payload);
                let Ok(answer) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let Ok(shown) = ctx.http.send(later.clone()).await else {
                    continue;
                };
                if shown.body_contains(marker.as_bytes()) {
                    let sent = HttpExchange::observed(probe, answer);
                    let seen = HttpExchange::observed(later.clone(), shown);
                    return found(payload, false, sent, seen);
                }
            }
            if self.races.fetch_add(1, Ordering::Relaxed) >= RACES {
                return vec![];
            }
            let payload = &payloads[0];
            for _ in 0..RACE_ROUNDS {
                let probe = request(payload);
                let (answer, first, second) = futures::join!(
                    ctx.http.send(probe.clone()),
                    ctx.http.send(later.clone()),
                    ctx.http.send(later.clone()),
                );
                let Ok(answer) = answer else { continue };
                // The result may also be kept, and shown from now on.
                let after = ctx.http.send(later.clone()).await;
                for shown in [first, second, after].into_iter().flatten() {
                    if shown.body_contains(marker.as_bytes()) {
                        let sent = HttpExchange::observed(probe, answer);
                        let seen = HttpExchange::observed(later.clone(), shown);
                        return found(payload, true, sent, seen);
                    }
                }
            }
            vec![]
        })
    }
}

// ----------------------------------------------------- CRLF / header split

struct CrlfInjection;
impl ActiveCheck for CrlfInjection {
    fn id(&self) -> &str {
        "crlf.header_injection"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        CRLF_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point.filter(|ip| {
                matches!(
                    ip.kind,
                    InsertionKind::ParamUrl
                        | InsertionKind::ParamBody
                        | InsertionKind::ParamCookie
                        | InsertionKind::UrlPathFilename
                        | InsertionKind::UrlPathFolder
                )
            }) else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let o = original(ip);
            let token = format!("vcrlf{:x}", operands(ip, 0x6372).0);
            // Pre-encoded line breaks: `%0d%0a`, bare LF, bare CR, and the
            // UTF-8 sequences some stacks fold to CR/LF (U+560A / U+560D).
            for brk in ["%0d%0a", "%0a", "%0d", "%E5%98%8A%E5%98%8D"] {
                let payload = format!("{o}{brk}X-Vane-Crlf:%20{token}");
                let probe = ip.build_request(base, &encode_splice(ip, &payload));
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let injected = resp
                    .headers_all("x-vane-crlf")
                    .iter()
                    // The server may append to the value (`; Path=/; Secure`).
                    .any(|v| v.trim().starts_with(&token));
                if !injected {
                    continue;
                }
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "Parameter '{}' is copied into a response header without neutralising line breaks: the payload '{payload}' created the response header 'X-Vane-Crlf: {token}'. An attacker can set arbitrary headers (cookies, cache directives) or split the response.",
                        ip.name
                    ),
                    Confidence::Certain,
                );
                f.severity = Severity::Medium;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

// ------------------------------------------------------------- Host header

const HOST_CANARY: &str = "vane-host-canary.test";

/// Where the canary host shows up in a response, if anywhere a browser or
/// cache would act on it.
fn host_reflection(status: u16, location: Option<&str>, body: &[u8]) -> Option<&'static str> {
    if (300..400).contains(&status) {
        if let Some(loc) = location {
            let l = loc.trim().to_ascii_lowercase();
            if l.starts_with(&format!("http://{HOST_CANARY}"))
                || l.starts_with(&format!("https://{HOST_CANARY}"))
                || l.starts_with(&format!("//{HOST_CANARY}"))
            {
                return Some("the redirect Location");
            }
        }
    }
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    if text.contains(&format!("//{HOST_CANARY}")) {
        return Some("absolute URLs in the response body");
    }
    None
}

fn with_header(base: &Request, name: &str, value: &str) -> Request {
    let raw = base.raw();
    let head_end = base.parsed().head.end.min(raw.len());
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let body = &raw[head_end..];
    let trimmed = head.strip_suffix("\r\n\r\n").unwrap_or(&head);
    let lower = format!("{}:", name.to_ascii_lowercase());
    let mut lines: Vec<String> = trimmed
        .split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with(&lower))
        .map(str::to_string)
        .collect();
    lines.push(format!("{name}: {value}"));
    let mut out = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
    out.extend_from_slice(body);
    Request::from_raw(base.url.clone(), Bytes::from(out))
}

struct HostHeaderInjection;
impl ActiveCheck for HostHeaderInjection {
    fn id(&self) -> &str {
        "host.header_injection"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        HOST_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            if !base.parsed().method.eq_ignore_ascii_case("GET") {
                return vec![];
            }
            let Some(base_resp) = ctx.exchange.response.as_ref() else {
                return vec![];
            };
            if host_reflection(
                base_resp.status(),
                base_resp.header("location"),
                base_resp.body(),
            )
            .is_some()
            {
                return vec![];
            }
            let finding = |how: &str, via: &str, evidence: HttpExchange| {
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "The application trusts the {via} when building URLs: the injected host '{HOST_CANARY}' appeared in {how}. Attackers can poison caches or password-reset links with a host they control."
                    ),
                    Confidence::Certain,
                );
                f.severity = Severity::Medium;
                f.parameter = None;
                f.evidence = vec![ctx.exchange.clone(), evidence];
                vec![f]
            };
            // 1. Forwarding headers.
            for header in ["X-Forwarded-Host", "X-Host", "Forwarded"] {
                let value = if header == "Forwarded" {
                    format!("host={HOST_CANARY}")
                } else {
                    HOST_CANARY.to_string()
                };
                let probe = with_header(base, header, &value);
                if let Ok(resp) = ctx.http.send(probe.clone()).await {
                    if let Some(how) =
                        host_reflection(resp.status(), resp.header("location"), resp.body())
                    {
                        return finding(
                            how,
                            &format!("{header} header"),
                            HttpExchange::observed(probe, resp),
                        );
                    }
                }
            }
            // 2. The Host header itself, over a raw connection (the HTTP
            //    client always derives Host from the URL).
            let target = base.parsed().target.clone();
            let raw = format!(
                "GET {target} HTTP/1.1\r\nHost: {HOST_CANARY}\r\nUser-Agent: Mozilla/5.0 (compatible; vane)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            );
            let timeout = std::time::Duration::from_secs(10);
            if let Ok(out) = ctx
                .http
                .send_raw(base.url.clone(), raw.clone().into_bytes(), timeout)
                .await
            {
                if !out.raw.is_empty() {
                    let resp = Response::from_raw(
                        Bytes::from(out.raw.clone()),
                        ResponseMeta::unmeasured(),
                    );
                    if let Some(how) =
                        host_reflection(resp.status(), resp.header("location"), resp.body())
                    {
                        let req = Request::from_raw(base.url.clone(), Bytes::from(raw));
                        return finding(how, "Host header", HttpExchange::observed(req, resp));
                    }
                }
            }
            vec![]
        })
    }
}

// ------------------------------------------------------------------ NoSQL

const NOSQL_ERRORS: &[&str] = &[
    "mongoservererror",
    "mongoerror",
    "bsontypeerror",
    "unknown operator: $",
    "$where",
    "cannot apply $",
    "mongo.errors",
    "com.mongodb.",
];

fn nosql_error(body: &[u8], baseline: &[u8]) -> Option<&'static str> {
    let b = String::from_utf8_lossy(body).to_ascii_lowercase();
    let base = String::from_utf8_lossy(baseline).to_ascii_lowercase();
    NOSQL_ERRORS
        .iter()
        .find(|sig| b.contains(*sig) && !base.contains(*sig))
        .copied()
}

/// Build a variant of the request for the operator probe:
/// JSON → the value becomes an object; query/form → `name[$op]=value`.
fn operator_request(
    ip: &InsertionPoint,
    base: &Request,
    op: Option<&str>,
    value: &str,
) -> Option<Request> {
    match ip.kind {
        InsertionKind::ParamJson => {
            let v = serde_json::Value::String(value.to_string()).to_string();
            let replacement = match op {
                Some(op) => format!("{{\"{op}\":{v}}}"),
                None => v,
            };
            Some(base.splice(ip.range.clone(), replacement.as_bytes()))
        }
        InsertionKind::ParamUrl | InsertionKind::ParamBody => {
            let raw = base.raw();
            let eq = ip.range.start.checked_sub(1)?;
            if raw.get(eq) != Some(&b'=') {
                return None;
            }
            let name_start = raw[..eq]
                .iter()
                .rposition(|c| matches!(c, b'&' | b'?' | b'\n' | b' '))
                .map(|p| p + 1)
                .unwrap_or(0);
            let raw_name = String::from_utf8_lossy(&raw[name_start..eq]).to_string();
            let enc = encode_splice(ip, value);
            let replacement = match op {
                Some(op) => format!(
                    "{raw_name}%5B{}%5D={}",
                    op.replace('$', "%24"),
                    String::from_utf8_lossy(&enc)
                ),
                None => format!("{raw_name}={}", String::from_utf8_lossy(&enc)),
            };
            Some(base.splice(name_start..ip.range.end, replacement.as_bytes()))
        }
        _ => None,
    }
}

struct NoSqlInjection;
impl ActiveCheck for NoSqlInjection {
    fn id(&self) -> &str {
        "nosqli.operator"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        NOSQLI_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point.filter(|ip| {
                matches!(
                    ip.kind,
                    InsertionKind::ParamJson | InsertionKind::ParamUrl | InsertionKind::ParamBody
                )
            }) else {
                return vec![];
            };
            let base = &ctx.exchange.request;
            let baseline_body = ctx
                .exchange
                .response
                .as_ref()
                .map(|r| r.body().to_vec())
                .unwrap_or_default();
            let send = |req: Request| async move {
                let resp = ctx.http.send(req.clone()).await.ok()?;
                Some((Fingerprint::of(&resp), req, resp))
            };

            // Error-based: syntax that breaks a server-side JS / query parser.
            let err_payload = format!("{}'\"`{{;$Foo}}", original(ip));
            let probe = ip.build_request(base, &encode_splice(ip, &err_payload));
            if let Some((_, req, resp)) = send(probe).await {
                if let Some(sig) = nosql_error(resp.body(), &baseline_body) {
                    let mut f = ctx.finding(
                        self.issue_def_id(),
                        format!(
                            "Parameter '{}' produced a NoSQL database error (\"{sig}\") for the payload '{err_payload}', which is absent from the unmodified response.",
                            ip.name
                        ),
                        Confidence::Firm,
                    );
                    f.parameter = Some(ip.name.clone());
                    f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(req, resp)];
                    return vec![f];
                }
            }

            // Operator differential. A non-matching literal is the
            // reference; `$eq` with the same literal must behave like it
            // (the object was accepted as a predicate), while `$ne` matches
            // everything and must differ. Both literals are repeated so the
            // reference measures page volatility.
            let lit = "vaneNoMatch7q";
            let (Some(lit_req), Some(eq_req), Some(ne_req)) = (
                operator_request(ip, base, None, lit),
                operator_request(ip, base, Some("$eq"), lit),
                operator_request(ip, base, Some("$ne"), lit),
            ) else {
                return vec![];
            };
            let (lit_again, eq_again) = (lit_req.clone(), eq_req.clone());
            let Some((l1, ..)) = send(lit_req.clone()).await else {
                return vec![];
            };
            let Some((l2, ..)) = send(lit_req).await else {
                return vec![];
            };
            let Some(reference) = Baseline::from_samples(&[l1, l2]) else {
                return vec![];
            };
            let mut ignore: HashSet<String> =
                reference.ignore_with(&payload_tokens([lit, "eq", "ne"]));
            ignore.extend(encoding_residue());
            let Some((eq_fp, ..)) = send(eq_req).await else {
                return vec![];
            };
            if !reference.equivalent(&eq_fp, &ignore) {
                return vec![];
            }
            let Some((ne_fp, ne_sent, ne_resp)) = send(ne_req.clone()).await else {
                return vec![];
            };
            if !reference.different(&ne_fp, &ignore) || ne_fp.status >= 500 {
                return vec![];
            }
            // Reproduce the split with all other scan traffic paused, so that
            // other checks changing the application's data cannot cause it.
            let quiet = ctx.http.quiet().await;
            let mut again = Vec::new();
            for req in [lit_again, eq_again, ne_req] {
                let Ok(resp) = quiet.send(req).await else {
                    return vec![];
                };
                again.push(Fingerprint::of(&resp));
            }
            if !reference.equivalent(&again[0], &ignore)
                || !reference.equivalent(&again[1], &ignore)
                || !reference.different(&again[2], &ignore)
            {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                format!(
                    "Parameter '{}' is interpreted as a NoSQL query operator: a non-matching literal and the same literal wrapped in '$eq' produced equivalent responses, while '$ne' (match everything else) produced a materially different response, reproducibly. Attackers can alter query logic, e.g. bypass authentication or enumerate records.",
                    ip.name
                ),
                Confidence::Firm,
            );
            f.severity = Severity::High;
            f.parameter = Some(ip.name.clone());
            f.evidence = vec![
                ctx.exchange.clone(),
                HttpExchange::observed(ne_sent, ne_resp),
            ];
            vec![f]
        })
    }
}

// ---------------------------------------------------------------- XXE

/// The request with its form or JSON fields sent as an XML document. `value`
/// gives each element's content from its position and original value.
pub(crate) fn as_xml(
    base: &Request,
    points: &[InsertionPoint],
    dtd: &str,
    value: impl Fn(usize, String) -> String,
) -> Option<Request> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for ip in points {
        let is_field = matches!(ip.kind, InsertionKind::ParamBody | InsertionKind::ParamJson)
            && ip.prefix.is_empty();
        let valid = ip
            .name
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && ip
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'));
        if is_field && valid && fields.len() < 8 && !fields.iter().any(|(n, _)| *n == ip.name) {
            let original = url::form_urlencoded::parse(format!("v={}", original(ip)).as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            let escaped = original.replace('&', "&amp;").replace('<', "&lt;");
            fields.push((ip.name.clone(), escaped));
        }
    }
    if fields.is_empty() {
        return None;
    }
    let elements: String = fields
        .into_iter()
        .enumerate()
        .map(|(i, (name, original))| format!("<{name}>{}</{name}>", value(i, original)))
        .collect();
    let body = format!("<?xml version=\"1.0\"?>{dtd}<root>{elements}</root>");
    Some(with_xml_body(base, &body))
}

fn with_xml_body(base: &Request, body: &str) -> Request {
    let typed = with_header(base, "Content-Type", "application/xml");
    let sized = with_header(&typed, "Content-Length", &body.len().to_string());
    let head_end = sized.parsed().head.end.min(sized.raw().len());
    let mut raw = sized.raw()[..head_end].to_vec();
    raw.extend_from_slice(body.as_bytes());
    Request::from_raw(base.url.clone(), Bytes::from(raw))
}

struct XxeInband;
impl XxeInband {
    /// Endpoints that read a form or JSON often accept XML too, either because
    /// the framework picks a parser by `Content-Type` or because the page's own
    /// script sends XML.
    async fn resend_as_xml(&self, ctx: &ActiveCheckContext<'_>) -> Vec<Finding> {
        let base = &ctx.exchange.request;
        let points = ctx.insertion_points;
        let send = |request: Option<Request>| async move {
            let request = request?;
            let response = ctx.http.send(request.clone()).await.ok()?;
            Some((request, response))
        };
        let keep = |_: usize, v: String| v;
        let Some((_, valid)) = send(as_xml(base, points, "", keep)).await else {
            return vec![];
        };
        let Some((_, broken)) =
            send(Some(with_xml_body(base, "<?xml version=\"1.0\"?><root><"))).await
        else {
            return vec![];
        };
        // A parser is at work when it can tell the two documents apart.
        let mentions_xml = String::from_utf8_lossy(broken.body())
            .to_ascii_lowercase()
            .contains("xml");
        let parsed =
            valid.status() != broken.status() || (mentions_xml && valid.body() != broken.body());
        if valid.status() == 415 || !parsed {
            return vec![];
        }

        let baseline = String::from_utf8_lossy(valid.body()).into_owned();
        for uri in ["file:///etc/passwd", "file:///c:/windows/win.ini"] {
            let dtd = format!("<!DOCTYPE root [<!ENTITY vanexxe SYSTEM \"{uri}\">]>");
            // One element at a time: validation stops at the first bad one.
            for element in 0..8 {
                let place = |i: usize, v: String| match i == element {
                    true => "&vanexxe;".to_string(),
                    false => v,
                };
                let Some(probe) = as_xml(base, points, &dtd, place) else {
                    break;
                };
                if !probe.body().windows(9).any(|w| w == b"&vanexxe;") {
                    break; // past the last field
                }
                let Some((probe, resp)) = send(Some(probe)).await else {
                    continue;
                };
                let text = String::from_utf8_lossy(resp.body());
                let Some(file) = crate::active_checks::traversal_signature(&text, &baseline) else {
                    continue;
                };
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!("The endpoint accepts XML in place of its usual body and resolves external entities: an entity referencing {uri} returned the contents of {file}."),
                    Confidence::Certain,
                );
                f.severity = Severity::High;
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
        }

        // No file came back. Entities declared in the request being expanded
        // at all is still the precondition for XXE, and worth fixing.
        let success = |r: &Response| (200..300).contains(&r.status());
        if !success(&valid) {
            return vec![];
        }
        let reference = |i: usize, v: String| if i == 0 { "&vaneent;".to_string() } else { v };
        let first = std::cell::RefCell::new(String::new());
        let _ = as_xml(base, points, "", |i, v| {
            if i == 0 {
                *first.borrow_mut() = v.clone();
            }
            v
        });
        let dtd = format!(
            "<!DOCTYPE root [<!ENTITY vaneent \"{}\">]>",
            first
                .into_inner()
                .replace('"', "&#34;")
                .replace('%', "&#37;")
        );
        let undefined = send(as_xml(base, points, "", reference)).await;
        let declared = send(as_xml(base, points, &dtd, reference)).await;
        let (Some((_, undefined)), Some((probe, declared))) = (undefined, declared) else {
            return vec![];
        };
        if success(&undefined) || !success(&declared) {
            return vec![];
        }
        let mut f = ctx.finding(
            XML_ENTITIES_DEF,
            format!(
                "The endpoint accepts XML in place of its usual body and expands entities declared in the request: a declared entity was accepted (status {}), the same document without the declaration was refused (status {}). Reading files through an external entity was attempted and not observed in the response.",
                declared.status(),
                undefined.status()
            ),
            Confidence::Firm,
        );
        f.severity = Severity::Low;
        f.evidence = vec![
            ctx.exchange.clone(),
            HttpExchange::observed(probe, declared),
        ];
        vec![f]
    }
}

impl ActiveCheck for XxeInband {
    fn id(&self) -> &str {
        "xxe.inband"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Request
    }
    fn issue_def_id(&self) -> u32 {
        XXE_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let base = &ctx.exchange.request;
            let Some(leaf) = ctx
                .insertion_points
                .iter()
                .find(|ip| ip.kind == InsertionKind::ParamXml && ip.prefix.is_empty())
            else {
                return self.resend_as_xml(ctx).await;
            };
            let raw = base.raw();
            let body = base.parsed().body.clone();
            if body.end > raw.len() {
                return vec![];
            }
            let body_bytes = &raw[body.clone()];
            if body_bytes
                .windows(9)
                .any(|w| w.eq_ignore_ascii_case(b"<!doctype"))
            {
                return vec![]; // existing DTD: do not risk a malformed document
            }
            // DOCTYPE goes after the XML declaration, else at body start.
            let decl_end = if body_bytes.starts_with(b"<?xml") {
                body_bytes
                    .windows(2)
                    .position(|w| w == b"?>")
                    .map(|p| p + 2)
                    .unwrap_or(0)
            } else {
                0
            };
            let insert_at = body.start + decl_end;
            if insert_at > leaf.range.start {
                return vec![];
            }
            let root = {
                let rest = &raw[insert_at..];
                let lt = rest.iter().position(|c| *c == b'<').unwrap_or(0);
                let name: String = rest[lt + 1..]
                    .iter()
                    .take_while(|c| !c.is_ascii_whitespace() && **c != b'>' && **c != b'/')
                    .map(|c| *c as char)
                    .collect();
                if name.is_empty() {
                    "r".to_string()
                } else {
                    name
                }
            };
            let baseline = ctx
                .exchange
                .response
                .as_ref()
                .map(|r| String::from_utf8_lossy(r.body()).into_owned())
                .unwrap_or_default();
            for uri in ["file:///etc/passwd", "file:///c:/windows/win.ini"] {
                let dtd = format!("<!DOCTYPE {root} [<!ENTITY vanexxe SYSTEM \"{uri}\">]>");
                // Splice the higher offset first so the lower stays valid.
                let step = base.splice(leaf.range.clone(), b"&vanexxe;");
                let probe = step.splice(insert_at..insert_at, dtd.as_bytes());
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let text = String::from_utf8_lossy(resp.body());
                let Some(file) = crate::active_checks::traversal_signature(&text, &baseline) else {
                    continue;
                };
                let mut f = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "The XML parser resolves external entities: an entity referencing {uri} placed in element '{}' returned the contents of {file}.",
                        leaf.name
                    ),
                    Confidence::Certain,
                );
                f.severity = Severity::High;
                f.parameter = Some(leaf.name.clone());
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

// ------------------------------------------------- XPath and LDAP injection

/// Injection into a query language that has no harmless way to double-check
/// by quoting: recognised by its parser's error message.
struct QueryErrors {
    id: &'static str,
    def: u32,
    language: &'static str,
    probes: &'static [&'static str],
    errors: &'static str,
    compiled: std::sync::OnceLock<regex::Regex>,
}

static XPATH_ERRORS: QueryErrors = QueryErrors {
    id: "xpath.error",
    def: XPATH_DEF,
    language: "XPath expression",
    probes: &["'", "\"", "]"],
    errors: r"(?i)error in xpath|invalid xpath|xpath (syntax )?error|xpath(parse|evaluation|expression)?exception|simplexmlelement::xpath\(\)|domxpath::(query|evaluate)\(\)|xmlxpath(comp)?eval|xpathevalerror|system\.xml\.xpath",
    compiled: std::sync::OnceLock::new(),
};

static LDAP_ERRORS: QueryErrors = QueryErrors {
    id: "ldap.error",
    def: LDAP_DEF,
    language: "LDAP filter",
    probes: &["(", "*)(", "\\"],
    errors: r"(?i)bad search filter|invalid (ldap )?(search )?filter|ldapexception|invalidsearchfilterexception|com\.sun\.jndi\.ldap|ldap_search(_ext)?\(\)|unbalanced parens|invalidfiltererror|ldaperr: dsid|javax\.naming\.\w*exception|\[ldap: error code|as an ldap filter because",
    compiled: std::sync::OnceLock::new(),
};

impl ActiveCheck for &'static QueryErrors {
    fn id(&self) -> &str {
        self.id
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        self.def
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point.filter(|ip| value_kind(ip)) else {
                return vec![];
            };
            let errors = self
                .compiled
                .get_or_init(|| regex::Regex::new(self.errors).expect("static regex"));
            let base = &ctx.exchange.request;
            let o = original(ip);
            let message = |r: &Response| {
                let text = String::from_utf8_lossy(r.body()).into_owned();
                errors.find(&text).map(|m| m.as_str().to_string())
            };
            if ctx
                .exchange
                .response
                .as_ref()
                .is_some_and(|r| message(r).is_some())
            {
                return vec![];
            }
            for suffix in self.probes {
                let payload = format!("{o}{suffix}");
                let probe = ip.build_request(base, &encode_splice(ip, &payload));
                let Ok(resp) = ctx.http.send(probe.clone()).await else {
                    continue;
                };
                let Some(error) = message(&resp) else {
                    continue;
                };
                let clean = ctx.http.send(base.clone()).await;
                let again = ctx.http.send(probe.clone()).await;
                if clean.is_ok_and(|r| message(&r).is_some())
                    || !again.is_ok_and(|r| message(&r).is_some())
                {
                    return vec![];
                }
                let mut f = ctx.finding(
                    self.def,
                    format!(
                        "Parameter '{}' is part of an {}: the value '{}' produced the error \"{error}\", repeatably, and the unmodified request does not.",
                        ip.name,
                        self.language,
                        payload.escape_debug()
                    ),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = Some(ip.name.clone());
                f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
                return vec![f];
            }
            vec![]
        })
    }
}

// ------------------------------------------- client-side template injection

/// The expression brackets a page configures (`{{` and `}}` unless changed).
fn angular_symbols(body: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(body);
    let configured = |call: &str| {
        let rest = &text[text.find(call)? + call.len()..];
        let rest = rest.trim_start().strip_prefix('(')?.trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let symbol = rest[1..].split(quote).next()?;
        (1..=8).contains(&symbol.len()).then(|| symbol.to_string())
    };
    (
        configured("startSymbol").unwrap_or_else(|| "{{".into()),
        configured("endSymbol").unwrap_or_else(|| "}}".into()),
    )
}

/// Whether AngularJS evaluates `expression` in this page: it is literally in
/// the text or an attribute of an element inside `ng-app`.
fn compiled_by_angular(body: &[u8], expression: &str) -> bool {
    let text = String::from_utf8_lossy(body);
    if !text.contains(expression) {
        return false;
    }
    let doc = scraper::Html::parse_document(&text);
    let has = |el: &scraper::ElementRef<'_>, names: &[&str]| {
        el.value().attrs().any(|(name, _)| {
            let name = name.trim_start_matches("data-").trim_start_matches("x-");
            names.contains(&name)
        })
    };
    doc.tree
        .nodes()
        .filter_map(scraper::ElementRef::wrap)
        .any(|el| {
            let holds = el
                .children()
                .any(|c| c.value().as_text().is_some_and(|t| t.contains(expression)))
                || el
                    .value()
                    .attrs()
                    .any(|(name, value)| !name.starts_with("on") && value.contains(expression));
            if !holds || matches!(el.value().name(), "script" | "style" | "noscript") {
                return false;
            }
            let mut inside = false;
            for node in
                std::iter::once(el).chain(el.ancestors().filter_map(scraper::ElementRef::wrap))
            {
                if has(&node, &["ng-non-bindable"]) {
                    return false;
                }
                inside |= has(&node, &["ng-app"]);
            }
            inside
        })
}

struct AngularTemplateInjection;
impl ActiveCheck for AngularTemplateInjection {
    fn id(&self) -> &str {
        "csti.angular"
    }
    fn phase(&self) -> Phase {
        Phase::A2
    }
    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }
    fn issue_def_id(&self) -> u32 {
        CSTI_DEF
    }
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
        Box::pin(async move {
            let Some(ip) = ctx
                .insertion_point
                .filter(|ip| value_kind(ip) && ip.kind != InsertionKind::Header)
            else {
                return vec![];
            };
            let Some(page) = ctx.exchange.response.as_ref().filter(|r| {
                crate::active_checks::renders_as_html(r)
                    && r.body().windows(6).any(|w| w == b"ng-app")
            }) else {
                return vec![];
            };
            let (open, close) = angular_symbols(page.body());
            let (a, b) = operands(ip, 0x6e67);
            let expression = format!("{open}{a}*{b}{close}");
            let probe = ip.build_request(&ctx.exchange.request, &encode_splice(ip, &expression));
            let Ok(resp) = ctx.http.send(probe.clone()).await else {
                return vec![];
            };
            if !crate::active_checks::renders_as_html(&resp)
                || !compiled_by_angular(resp.body(), &expression)
            {
                return vec![];
            }
            let mut f = ctx.finding(
                self.issue_def_id(),
                format!(
                    "Parameter '{}' is written into markup that AngularJS compiles (inside ng-app): the expression {expression} is returned unchanged where the framework evaluates it. An attacker-crafted expression runs script in the visitor's browser even if HTML characters are escaped.",
                    ip.name
                ),
                Confidence::Firm,
            );
            f.severity = Severity::High;
            f.parameter = Some(ip.name.clone());
            f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(probe, resp)];
            vec![f]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_reflection_rules() {
        assert_eq!(
            host_reflection(302, Some("https://vane-host-canary.test/reset"), b""),
            Some("the redirect Location")
        );
        assert_eq!(
            host_reflection(302, Some("/login?h=vane-host-canary.test"), b""),
            None
        );
        assert!(
            host_reflection(200, None, b"<a href=\"https://vane-host-canary.test/x\">").is_some()
        );
        assert_eq!(
            host_reflection(200, None, b"host vane-host-canary.test"),
            None
        );
    }

    #[test]
    fn operator_requests_rewrite_names_and_json() {
        let url: url::Url = "http://t.test/u?user=bob&x=1".parse().unwrap();
        let raw = "GET /u?user=bob&x=1 HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let base = Request::from_raw(url, Bytes::from(raw));
        let start = raw.find("bob").unwrap();
        let ip = InsertionPoint::splice(
            InsertionKind::ParamUrl,
            "user",
            b"bob".to_vec(),
            start..start + 3,
        );
        let r = operator_request(&ip, &base, Some("$ne"), "zz").unwrap();
        assert!(String::from_utf8_lossy(r.raw()).starts_with("GET /u?user%5B%24ne%5D=zz&x=1 "));

        let url: url::Url = "http://t.test/api".parse().unwrap();
        let raw = "POST /api HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/json\r\n\r\n{\"user\":\"bob\"}";
        let base = Request::from_raw(url, Bytes::from(raw));
        let start = raw.find("\"bob\"").unwrap();
        let ip = InsertionPoint::splice(
            InsertionKind::ParamJson,
            "user",
            b"\"bob\"".to_vec(),
            start..start + 5,
        );
        let r = operator_request(&ip, &base, Some("$ne"), "zz").unwrap();
        assert!(String::from_utf8_lossy(r.raw()).ends_with("{\"user\":{\"$ne\":\"zz\"}}"));
    }

    #[test]
    fn angular_expressions_count_only_where_they_are_compiled() {
        let hit = |page: &str| compiled_by_angular(page.as_bytes(), "{{7*8}}");
        assert!(hit("<body ng-app><p>Hi {{7*8}}</p></body>"));
        assert!(hit(
            "<body data-ng-app='x'><input value=\"{{7*8}}\"></body>"
        ));
        assert!(!hit("<body><p>{{7*8}}</p></body>"), "no app");
        assert!(!hit("<div ng-app></div><p>{{7*8}}</p>"), "outside the app");
        assert!(!hit("<body ng-app><script>var x='{{7*8}}'</script></body>"));
        assert!(!hit(
            "<body ng-app><p ng-non-bindable><b>{{7*8}}</b></p></body>"
        ));
        assert!(!hit("<body ng-app><p>&#123;{ 7*8 }}</p></body>"));
    }

    #[test]
    fn configured_expression_brackets_are_used() {
        let symbols = |s: &str| angular_symbols(s.as_bytes());
        assert_eq!(symbols("<body ng-app>"), ("{{".into(), "}}".into()));
        assert_eq!(
            symbols("$interpolateProvider. startSymbol('[['). endSymbol( \"]]\" );"),
            ("[[".into(), "]]".into())
        );
        assert_eq!(
            symbols("startSymbol(x) endSymbol('é"),
            ("{{".into(), "é".into())
        );
    }

    #[test]
    fn form_fields_become_xml_elements() {
        let url: url::Url = "http://t.test/stock".parse().unwrap();
        let raw = "POST /stock HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\nid=1&note=a%26b%3Cc";
        let base = Request::from_raw(url, Bytes::from(raw));
        let cfg = vane_core::config::InsertionPointConfig {
            kinds: vec!["param_body".into()],
            ..Default::default()
        };
        let points = vane_core::derive::derive_insertion_points(&base, &cfg);
        let out = as_xml(&base, &points, "", |_, v| v).unwrap();
        let text = String::from_utf8_lossy(out.raw()).into_owned();
        let body = "<?xml version=\"1.0\"?><root><id>1</id><note>a&amp;b&lt;c</note></root>";
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
        assert!(
            text.contains(&format!("Content-Length: {}\r\n", body.len()))
                || text.contains(&format!("Content-Length: {}", body.len()))
        );
        assert!(text.contains("Content-Type: application/xml"));
        assert_eq!(text.matches("Content-Type").count(), 1);
    }

    #[test]
    fn query_language_errors_are_specific() {
        let xpath = regex::Regex::new(XPATH_ERRORS.errors).unwrap();
        let ldap = regex::Regex::new(LDAP_ERRORS.errors).unwrap();
        assert!(xpath.is_match("Couldn't find partners. Error in XPath expression"));
        assert!(xpath.is_match("Warning: SimpleXMLElement::xpath(): Invalid predicate"));
        assert!(ldap.is_match("Warning: ldap_search(): Search: Bad search filter"));
        for page in [
            "Learn XPath and LDAP online",
            "Invalid value for field filter",
        ] {
            assert!(!xpath.is_match(page) && !ldap.is_match(page), "{page}");
        }
    }

    #[test]
    fn original_values_survive_reencoding() {
        let url: url::Url = "http://t.test/?q=a+b%28c%29".parse().unwrap();
        let base = Request::get(url);
        let cfg = vane_core::config::InsertionPointConfig {
            kinds: vec!["param_url".into()],
            ..Default::default()
        };
        let ip = &vane_core::derive::derive_insertion_points(&base, &cfg)[0];
        let probe = ip.build_request(&base, &encode_splice(ip, &format!("{}'+x", original(ip))));
        assert_eq!(probe.parsed().target, "/?q=a%20b%28c%29'%2Bx");
    }
}
