//! WebSocket connections the pages of the site open.
//!
//! The addresses come from the crawled pages and scripts. Each is opened the
//! way a page of the site would, then as a page of another site, to see
//! whether a stranger's page could use the visitor's login. Messages found in
//! the scripts are sent with values that show injection in the answer.

use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use bytes::Bytes;
use regex::Regex;
use tokio_util::sync::CancellationToken;
use vane_checks::active_checks::sql_error_signature;
use vane_core::check::Catalog;
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_crawl::{CrawledPage, Scope};
use vane_http::{HttpStack, WsOutcome};

const HIJACKING_DEF: u32 = 9000436;
const SQLI_DEF: u32 = 1049088;
const COMMAND_DEF: u32 = 1048832;
const MAX_ENDPOINTS: usize = 10;
const MAX_MESSAGES: usize = 8;
const MAX_VALUES: usize = 6;
/// How long to wait for the answer to one message.
const WAIT: Duration = Duration::from_millis(1500);
const STRANGER: &str = "https://vane-other-site.test";

/// A path at the end of a string, also after `${host}`.
static PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`}](/[A-Za-z0-9_\-./?=&%]*)["'`]"#).unwrap());
static FULL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`](wss?://[^"'`\s$<>{}]+)["'`]"#).unwrap());
/// `new WebSocket(name)`: the address was put together elsewhere.
static NAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"WebSocket\(\s*([A-Za-z_$][\w$]*)\s*[,)]").unwrap());
/// Text given to `.send(…)`, plain or as an object to be written as JSON.
static SENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\.send\(\s*(?:'(?P<single>[^'\n]{1,300})'|"(?P<double>(?:[^"\\\n]|\\.){1,300})"|JSON\.stringify\(\s*\{(?P<object>[^{}]{1,300})\})"#,
    )
    .unwrap()
});
static MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["']?([A-Za-z_$][\w$]*)["']?\s*(?::\s*("[^"]*"|'[^']*'|[^,]*))?(?:,|$)"#).unwrap()
});

/// Addresses of WebSockets on the target's host, as `http(s)` URLs.
fn endpoints(pages: &[CrawledPage], target: &url::Url) -> Vec<url::Url> {
    let mut found = BTreeSet::new();
    for page in pages {
        let Some(response) = &page.exchange.response else {
            continue;
        };
        let source = String::from_utf8_lossy(response.body());
        if !(source.contains("WebSocket") || source.contains("ws://") || source.contains("wss://"))
        {
            continue;
        }
        let names: Vec<&str> = NAMED
            .captures_iter(&source)
            .filter_map(|m| m.get(1))
            .map(|m| m.as_str())
            .collect();
        for line in source.split(['\n', ';']) {
            let assigns = line.split_once('=').is_some_and(|(left, _)| {
                let name = left.trim_end().rsplit([' ', ',', '.', '(']).next();
                name.is_some_and(|n| names.contains(&n))
            });
            // A bare path only counts where a connection is opened.
            if line.contains("WebSocket(") || assigns {
                for m in PATH.captures_iter(line) {
                    found.extend(target.join(&m[1]));
                }
            }
            for m in FULL.captures_iter(line) {
                found.extend(m[1].replacen("ws", "http", 1).parse::<url::Url>());
            }
        }
    }
    found.retain(|u| u.origin() == target.origin());
    found.into_iter().take(MAX_ENDPOINTS).collect()
}

/// Stands for what the user would type.
const PLAIN_TEXT: &str = "vane";

/// `socket.send(box.value)`: the message is whatever the user typed.
static TYPED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\.send\(\s*[A-Za-z_$][\w$.\[\]]*\s*\)").unwrap()
});

/// Messages the scripts send, with a sample where a value is not written out.
fn sent_messages(pages: &[CrawledPage]) -> Vec<String> {
    let mut found = BTreeSet::new();
    for page in pages {
        let Some(response) = &page.exchange.response else {
            continue;
        };
        let source = String::from_utf8_lossy(response.body());
        if !source.contains("WebSocket") {
            continue;
        }
        if TYPED.is_match(&source) {
            found.insert(PLAIN_TEXT.to_string());
        }
        for m in SENT.captures_iter(&source) {
            if let Some(object) = m.name("object") {
                let mut message = serde_json::Map::new();
                for member in MEMBER.captures_iter(object.as_str()) {
                    let value = member.get(2).map_or("", |v| v.as_str().trim());
                    let quoted = value
                        .strip_prefix(['"', '\''])
                        .and_then(|v| v.strip_suffix(['"', '\'']));
                    let value = match quoted {
                        Some(text) => text.into(),
                        None => serde_json::from_str(value).unwrap_or_else(|_| {
                            vane_crawl::links::smart_value("text", &member[1]).into()
                        }),
                    };
                    message.insert(member[1].to_string(), value);
                }
                if !message.is_empty() {
                    found.insert(serde_json::Value::Object(message).to_string());
                }
            } else if let Some(text) = m.name("single").or(m.name("double")) {
                found.insert(text.as_str().replace("\\\"", "\""));
            }
        }
    }
    found.into_iter().take(MAX_MESSAGES).collect()
}

/// `message` with `payload` appended to each of its values in turn.
fn injected(message: &str, payload: &str) -> Vec<(String, String)> {
    match serde_json::from_str::<serde_json::Value>(message) {
        Ok(serde_json::Value::Object(members)) => members
            .iter()
            .filter(|(_, v)| v.is_string() || v.is_number())
            .take(MAX_VALUES)
            .map(|(name, value)| {
                let old = match value {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                let mut changed = members.clone();
                changed.insert(name.clone(), format!("{old}{payload}").into());
                (name.clone(), serde_json::Value::Object(changed).to_string())
            })
            .collect(),
        _ => vec![("(message)".into(), format!("{message}{payload}"))],
    }
}

struct Probe<'a> {
    stack: &'a HttpStack,
    url: url::Url,
    cookies: String,
}

impl Probe<'_> {
    async fn open(&self, origin: &str, signed_in: bool, texts: &[String]) -> Option<WsOutcome> {
        let mut headers = vec![("Origin".to_string(), origin.to_string())];
        if signed_in && !self.cookies.is_empty() {
            headers.push(("Cookie".into(), self.cookies.clone()));
        }
        self.stack
            .websocket(&self.url, &headers, texts, WAIT)
            .await
            .ok()
    }

    /// The handshake, with the messages exchanged as the body.
    fn exchange(&self, outcome: &WsOutcome, texts: &[String]) -> HttpExchange {
        let mut answer = outcome.response.clone();
        for message in &outcome.greeting {
            answer.extend(format!("< {message}\n").bytes());
        }
        for (text, replies) in texts.iter().zip(&outcome.replies) {
            answer.extend(format!("> {text}\n").bytes());
            for reply in replies {
                answer.extend(format!("< {reply}\n").bytes());
            }
        }
        HttpExchange::observed(
            Request::from_raw(self.url.clone(), Bytes::from(outcome.request.clone())),
            Response::from_raw(Bytes::from(answer), ResponseMeta::unmeasured()),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    catalog: &dyn Catalog,
    id: u32,
    severity: Severity,
    confidence: Confidence,
    url: &url::Url,
    parameter: Option<String>,
    detail: String,
    evidence: Vec<HttpExchange>,
) -> Finding {
    let def = catalog.lookup(id);
    Finding {
        issue_def_id: id,
        name: def
            .as_ref()
            .map_or_else(|| format!("unknown #{id}"), |d| d.name.clone()),
        severity,
        confidence,
        detail,
        remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
        url: url.clone(),
        parameter,
        evidence,
        oast: vec![],
        cwe: def
            .map(|d| d.cwe.iter().cloned().collect())
            .unwrap_or_default(),
    }
}

pub async fn findings(
    target: &url::Url,
    pages: &[CrawledPage],
    stack: &HttpStack,
    scope: &Scope,
    catalog: &dyn Catalog,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
) -> Vec<Finding> {
    let found: Vec<url::Url> = endpoints(pages, target)
        .into_iter()
        .filter(|u| scope.allows(u))
        .collect();
    if found.is_empty() {
        return Vec::new();
    }
    let messages: Vec<String> = sent_messages(pages)
        .into_iter()
        .filter(|m| !(scope.avoids_destructive() && vane_crawl::looks_destructive(m)))
        .collect();
    on_progress(format!(
        "websocket: testing {} address(es) with {} kind(s) of message",
        found.len(),
        messages.len()
    ));
    let mut out = Vec::new();
    for url in found {
        if cancel.is_cancelled() {
            break;
        }
        let cookies: Vec<String> = stack
            .cookies_for(&url)
            .into_iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect();
        let probe = Probe {
            stack,
            url,
            cookies: cookies.join("; "),
        };
        out.extend(hijacking(&probe, target, catalog).await);
        // Sending messages is what submitting a form is.
        if scope.submit_forms {
            for message in &messages {
                out.extend(injection(&probe, target, message, catalog).await);
            }
        }
    }
    on_progress(format!("websocket: {} finding(s)", out.len()));
    out
}

async fn hijacking(probe: &Probe<'_>, target: &url::Url, catalog: &dyn Catalog) -> Option<Finding> {
    let own = target.origin().ascii_serialization();
    if probe.cookies.is_empty() || !probe.open(&own, true, &[]).await?.opened() {
        return None; // no login another site could use
    }
    let foreign = probe.open(STRANGER, true, &[]).await?;
    if !foreign.opened() {
        return None;
    }
    let anonymous = probe.open(&own, false, &[]).await?;
    // Open to everybody is a problem only if the login changes what one gets.
    let needs_login = !anonymous.opened();
    let differs = !foreign.greeting.is_empty() && foreign.greeting != anonymous.greeting;
    let (severity, confidence, why) = match (needs_login, differs) {
        (true, _) => (
            Severity::High,
            Confidence::Firm,
            "Without the session cookie the connection is refused, so the cookie alone decides.",
        ),
        (_, true) => (
            Severity::High,
            Confidence::Tentative,
            "With the session cookie the first messages differ from those without it, so the connection seems to belong to the user.",
        ),
        _ => (
            Severity::Low,
            Confidence::Tentative,
            "The connection also opens without a session, so this matters only if the messages depend on who is signed in.",
        ),
    };
    let evidence = vec![
        probe.exchange(&foreign, &[]),
        probe.exchange(&anonymous, &[]),
    ];
    Some(finding(
        catalog,
        HIJACKING_DEF,
        severity,
        confidence,
        &probe.url,
        None,
        format!("The WebSocket accepted a connection with the session cookie and the header 'Origin: {STRANGER}', which is what a page of another site sends. {why}"),
        evidence,
    ))
}

async fn injection(
    probe: &Probe<'_>,
    target: &url::Url,
    message: &str,
    catalog: &dyn Catalog,
) -> Option<Finding> {
    const COMMAND: &str = ";echo vw$((41231*50777))vw;";
    const RESULT: &str = "vw2093586487vw";
    let own = target.origin().ascii_serialization();
    let plain = vec![message.to_string()];
    let usual = probe.open(&own, true, &plain).await?;
    let usual: String = usual.replies.concat().join("\n");
    for (name, text) in injected(message, "'\"") {
        let sent = vec![text];
        let outcome = probe.open(&own, true, &sent).await?;
        let reply = outcome.replies.concat().join("\n");
        if let Some((error, database)) = sql_error_signature(reply.as_bytes(), usual.as_bytes()) {
            return Some(finding(
                catalog,
                SQLI_DEF,
                Severity::High,
                Confidence::Firm,
                &probe.url,
                Some(name.clone()),
                format!("A quote in '{name}' of a WebSocket message made the database report an error ({database}): {error}. The unchanged message does not. Message sent: {}", sent[0]),
                vec![probe.exchange(&outcome, &sent)],
            ));
        }
    }
    for (name, text) in injected(message, COMMAND) {
        let sent = vec![text];
        let outcome = probe.open(&own, true, &sent).await?;
        if outcome.replies.concat().iter().any(|r| r.contains(RESULT)) {
            return Some(finding(
                catalog,
                COMMAND_DEF,
                Severity::High,
                Confidence::Certain,
                &probe.url,
                Some(name.clone()),
                format!("'{name}' of a WebSocket message is run as a command: the answer contains the result of the multiplication in '{COMMAND}'."),
                vec![probe.exchange(&outcome, &sent)],
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(body: &str) -> CrawledPage {
        CrawledPage {
            exchange: HttpExchange::observed(
                Request::get("http://t.test/app.js".parse().unwrap()),
                Response::from_raw(
                    Bytes::from(format!("HTTP/1.1 200 OK\r\n\r\n{body}")),
                    ResponseMeta::unmeasured(),
                ),
            ),
            depth: 0,
        }
    }

    #[test]
    fn addresses_are_read_from_scripts() {
        let target = "http://t.test/".parse().unwrap();
        let pages = [page(
            r#"const a = "/not/this"; var s = new WebSocket("ws://" + location.host + "/chat?x=1");
               s2 = new WebSocket('/live'); let u = "ws://t.test/feed"; const w = `ws://${location.host}/named`; new WebSocket(w); let o = "wss://other.test/no";"#,
        )];
        let found: Vec<String> = endpoints(&pages, &target)
            .iter()
            .map(|u| u.path().to_string())
            .collect();
        assert_eq!(found, ["/chat", "/feed", "/live", "/named"]);
    }

    #[test]
    fn messages_are_rebuilt_and_changed_value_by_value() {
        let pages = [page(
            r#"new WebSocket(u); s.send('PING'); s.send(JSON.stringify({type: "search", id: 7, email: box.value}));"#,
        )];
        let messages = sent_messages(&pages);
        assert_eq!(messages[0], "PING");
        let typed = [page("new WebSocket(u); s.send(box.value);")];
        assert_eq!(sent_messages(&typed), ["vane"]);
        assert_eq!(messages.len(), 2);
        assert_eq!(
            messages[1],
            r#"{"email":"vane@example.com","id":7,"type":"search"}"#
        );
        let changed = injected(&messages[1], "'");
        assert_eq!(changed.len(), 3);
        assert_eq!(changed[1].0, "id");
        assert!(changed[1].1.contains(r#""id":"7'""#));
        assert_eq!(injected("PING", "'")[0].1, "PING'");
        assert_eq!(41_231u64 * 50_777, 2_093_586_487);
    }
}
