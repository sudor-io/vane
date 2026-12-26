//! One browser tab whose requests are all answered by Vane's HTTP stack.
//!
//! Session, scope, speed limits, and the refusal to contact other hosts
//! therefore apply to pages opened in the browser exactly as they do to the
//! rest of the scan, and every exchange is available as evidence.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::Engine;
use bytes::Bytes;
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use vane_core::config::BrowserConfig;
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::RedirectPolicy;
use vane_crawl::Scope;
use vane_http::{HttpStack, SendPolicy};

use crate::cdp::{Browser, Event};

/// A page is done when nothing has happened for this long.
const QUIET: Duration = Duration::from_millis(400);
/// The same after pressing a button that has not requested anything.
const NOTHING_HAPPENS: Duration = Duration::from_millis(150);
const MAX_CACHED_SCRIPT: usize = 8 << 20;
const MAX_CACHE: usize = 64 << 20;

/// What the tabs of one browser share.
pub struct Shared<'a> {
    pub cfg: &'a BrowserConfig,
    pub stack: &'a HttpStack,
    pub policy: SendPolicy,
    pub scope: &'a Scope,
    pub target: url::Url,
    /// Scripts already fetched, by address.
    scripts: Mutex<HashMap<String, Response>>,
}

impl<'a> Shared<'a> {
    pub fn new(
        cfg: &'a BrowserConfig,
        stack: &'a HttpStack,
        policy: &SendPolicy,
        scope: &'a Scope,
        target: &url::Url,
    ) -> Self {
        Self {
            cfg,
            stack,
            // The browser follows redirects itself, one request at a time.
            policy: SendPolicy {
                redirect: RedirectPolicy::Never,
                label: "browser".into(),
                ..policy.clone()
            },
            scope,
            target: target.clone(),
            scripts: Mutex::default(),
        }
    }

    pub fn on_target(&self, url: &url::Url) -> bool {
        url.origin() == self.target.origin()
    }

    /// Runs before any script of a page. Pages must not open other windows,
    /// and applications that keep their login in local storage find it there.
    fn setup_script(&self) -> String {
        let token = self.stack.session_token().unwrap_or_default();
        let stored: serde_json::Map<String, Value> = self
            .cfg
            .local_storage
            .iter()
            .map(|(k, v)| (k.clone(), v.replace("{token}", &token).into()))
            .collect();
        format!(
            r#"(() => {{
  window.vaneDomXss = n => vaneDomHit(String(n));
  window.open = u => {{ if (u) vaneOpened(new URL(u, location.href).href); return null; }};
  if (location.origin === {origin})
    for (const [k, v] of Object.entries({stored}))
      try {{ if (localStorage.getItem(k) === null) localStorage.setItem(k, v); }} catch (e) {{}}
}})();
{watch}"#,
            watch = include_str!("watch.js"),
            origin = Value::from(self.target.origin().ascii_serialization()),
            stored = Value::Object(stored),
        )
    }
}

pub struct Tab<'a> {
    browser: &'a Browser,
    pub shared: &'a Shared<'a>,
    id: String,
    events: mpsc::UnboundedReceiver<Event>,
    /// Requests made by pages since the last [`Tab::take_exchanges`].
    exchanges: Vec<HttpExchange>,
    /// Addresses pages wanted to open in a new window.
    pub opened: Vec<String>,
    /// Arguments of `vaneDomXss(…)` calls: injected code that ran.
    pub hits: HashSet<String>,
    /// How long nothing may be requested before the page counts as settled.
    quiet: Duration,
}

/// What to do with a request of the page.
enum Answer {
    Send(Box<Request>),
    /// Let the browser fetch it: a host the user allowed.
    Direct,
    Refuse,
    Empty(&'static str),
}

impl<'a> Tab<'a> {
    pub async fn open(browser: &'a Browser, shared: &'a Shared<'a>) -> Result<Tab<'a>> {
        let (id, events) = browser.open_tab().await?;
        let tab = Tab {
            browser,
            shared,
            id,
            events,
            exchanges: Vec::new(),
            opened: Vec::new(),
            quiet: QUIET,
            hits: HashSet::new(),
        };
        for (method, params) in [
            ("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]})),
            ("Network.enable", json!({})),
            ("Network.setBypassServiceWorker", json!({"bypass": true})),
            ("Page.enable", json!({})),
            (
                "Emulation.setFocusEmulationEnabled",
                json!({"enabled": true}),
            ),
            ("Runtime.enable", json!({})),
            ("Runtime.addBinding", json!({"name": "vaneDomHit"})),
            ("Runtime.addBinding", json!({"name": "vaneOpened"})),
            (
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source": shared.setup_script()}),
            ),
        ] {
            browser.call(Some(&tab.id), method, params).await?;
        }
        // Scripts look at cookies to tell whether someone is signed in.
        let cookies: Vec<Value> = shared
            .stack
            .cookies_for(&shared.target)
            .into_iter()
            .map(|(name, value)| {
                json!({"name": name, "value": value, "url": shared.target.as_str()})
            })
            .collect();
        for cookie in cookies {
            let _ = browser
                .call(Some(&tab.id), "Network.setCookie", cookie)
                .await;
        }
        Ok(tab)
    }

    /// Open `url` and wait until the page has settled.
    pub async fn goto(&mut self, url: &str) -> Result<()> {
        self.navigate(json!({"url": url})).await
    }

    /// Open `url` as if a link on `referrer` had led there, on a site that
    /// passes on its full address.
    pub async fn goto_from(&mut self, url: &str, referrer: &str) -> Result<()> {
        self.navigate(json!({
            "url": url, "referrer": referrer, "referrerPolicy": "unsafeUrl"
        }))
        .await
    }

    /// Open `url` while the page's scripts find other values in its storage
    /// or window name. `values` maps `local:key`, `session:key`, and `name`.
    /// Nothing is really stored, so other tabs do not see them.
    pub async fn goto_with(&mut self, url: &str, values: Value) -> Result<()> {
        let source = format!("window[Symbol.for('vane')].planted = {values};");
        let method = "Page.addScriptToEvaluateOnNewDocument";
        let added = self
            .command(method, json!({"source": source}), false)
            .await?;
        let loaded = self.goto(url).await;
        let id = json!({"identifier": added["identifier"]});
        self.command("Page.removeScriptToEvaluateOnNewDocument", id, false)
            .await?;
        loaded
    }

    async fn navigate(&mut self, params: Value) -> Result<()> {
        // From one `#fragment` to another nothing would be loaded.
        self.command("Page.navigate", json!({"url": "about:blank"}), false)
            .await?;
        self.command("Page.navigate", params, true)
            .await
            .map(|_| ())
    }

    /// Run a script in the page and return its (JSON) result.
    pub async fn evaluate(&mut self, script: &str) -> Result<Value> {
        self.run_script(script, false).await
    }

    /// Run a script and wait until what it started has settled.
    pub async fn act(&mut self, script: &str) -> Result<Value> {
        self.run_script(script, true).await
    }

    /// Like [`Self::act`], for pressing a button: most only change the page.
    pub async fn press(&mut self, script: &str) -> Result<Value> {
        self.quiet = NOTHING_HAPPENS;
        let result = self.run_script(script, true).await;
        self.quiet = QUIET;
        result
    }

    async fn run_script(&mut self, script: &str, settle: bool) -> Result<Value> {
        let params = json!({"expression": script, "returnByValue": true, "userGesture": true});
        let result = self.command("Runtime.evaluate", params, settle).await?;
        Ok(result["result"]["value"].clone())
    }

    pub fn take_exchanges(&mut self) -> Vec<HttpExchange> {
        std::mem::take(&mut self.exchanges)
    }

    /// Send a command while answering the requests it causes; with `settle`,
    /// go on until the page is quiet or its time is up.
    async fn command(&mut self, method: &str, params: Value, settle: bool) -> Result<Value> {
        let browser = self.browser;
        let id = self.id.clone();
        let deadline =
            Instant::now() + Duration::from_millis(self.shared.cfg.page_timeout_ms.max(1000));
        let call = browser.call(Some(&id), method, params);
        tokio::pin!(call);
        let mut result: Option<Result<Value>> = None;
        let mut sending = FuturesUnordered::new();
        let mut last_event = Instant::now();
        let mut quiet = self.quiet;
        loop {
            if result.is_some() && !settle {
                break;
            }
            let quiet_at = last_event + quiet;
            let wake = if result.is_some() && sending.is_empty() {
                quiet_at.min(deadline)
            } else {
                deadline
            };
            tokio::select! {
                answer = &mut call, if result.is_none() => {
                    result = Some(answer);
                    last_event = Instant::now();
                }
                event = self.events.recv() => {
                    let Some((name, params)) = event else {
                        anyhow::bail!("{}", browser.why_gone());
                    };
                    if name == "Fetch.requestPaused" {
                        last_event = Instant::now();
                        quiet = QUIET;
                        sending.extend(self.paused(params));
                    } else {
                        self.noted(&name, &params);
                    }
                }
                Some(exchange) = sending.next(), if !sending.is_empty() => {
                    last_event = Instant::now();
                    self.exchanges.extend(exchange);
                }
                _ = tokio::time::sleep_until(wake.into()) => break,
            }
        }
        // Whatever is still waiting for an answer would hold up the next page.
        if !sending.is_empty() {
            self.browser.tell(&self.id, "Page.stopLoading", json!({}));
        }
        result.unwrap_or_else(|| Err(anyhow::anyhow!("the page did not load in time")))
    }

    fn noted(&mut self, name: &str, params: &Value) {
        match name {
            "Runtime.bindingCalled" => {
                let payload = params["payload"].as_str().unwrap_or_default().to_string();
                match params["name"].as_str() {
                    Some("vaneDomHit") => {
                        self.hits.insert(payload);
                    }
                    _ => self.opened.push(payload),
                }
            }
            // "Really delete?" is answered with no.
            "Page.javascriptDialogOpening" => self.browser.tell(
                &self.id,
                "Page.handleJavaScriptDialog",
                json!({"accept": params["type"] == "beforeunload"}),
            ),
            _ => {}
        }
    }

    /// Answer a request the page wants to make. Returns the work left to do.
    fn paused(
        &self,
        params: Value,
    ) -> Option<impl Future<Output = Option<HttpExchange>> + use<'a>> {
        let (browser, shared, tab) = (self.browser, self.shared, self.id.clone());
        let id = params["requestId"].clone();
        let request = match decide(shared, &params) {
            Answer::Send(request) => *request,
            Answer::Direct => {
                browser.tell(&tab, "Fetch.continueRequest", json!({"requestId": id}));
                return None;
            }
            Answer::Refuse => {
                refuse(browser, &tab, &id);
                return None;
            }
            Answer::Empty(content_type) => {
                browser.tell(
                    &tab,
                    "Fetch.fulfillRequest",
                    json!({"requestId": id, "responseCode": 200, "body": "",
                           "responseHeaders": [{"name": "Content-Type", "value": content_type}]}),
                );
                return None;
            }
        };
        let is_script = params["resourceType"] == "Script";
        Some(async move {
            let address = request.url.to_string();
            if is_script {
                let cached = shared.scripts.lock().unwrap().get(&address).cloned();
                if let Some(response) = cached {
                    fulfil(browser, &tab, &id, &response);
                    return None;
                }
            }
            match shared.stack.send(request.clone(), &shared.policy).await {
                Ok(response) => {
                    fulfil(browser, &tab, &id, &response);
                    if is_script
                        && response.status() == 200
                        && response.body().len() <= MAX_CACHED_SCRIPT
                    {
                        let mut scripts = shared.scripts.lock().unwrap();
                        let used: usize = scripts.values().map(|r| r.body().len()).sum();
                        if used < MAX_CACHE {
                            scripts.insert(address, response.clone());
                        }
                    }
                    Some(HttpExchange::observed(request, response))
                }
                Err(_) => {
                    refuse(browser, &tab, &id);
                    None
                }
            }
        })
    }
}

fn refuse(browser: &Browser, tab: &str, id: &Value) {
    browser.tell(
        tab,
        "Fetch.failRequest",
        json!({"requestId": id, "errorReason": "BlockedByClient"}),
    );
}

fn fulfil(browser: &Browser, tab: &str, id: &Value, response: &Response) {
    // The stack has already undone these.
    const FRAMING: &[&str] = &[
        "content-length",
        "content-encoding",
        "transfer-encoding",
        "connection",
        "keep-alive",
    ];
    let headers: Vec<Value> = response
        .parsed()
        .headers
        .iter()
        .filter(|h| !FRAMING.contains(&h.name.to_ascii_lowercase().as_str()))
        .map(|h| json!({"name": h.name, "value": h.value}))
        .collect();
    browser.tell(
        tab,
        "Fetch.fulfillRequest",
        json!({
            "requestId": id,
            "responseCode": response.status(),
            "responseHeaders": headers,
            "body": base64::engine::general_purpose::STANDARD.encode(response.body()),
        }),
    );
}

fn decide(shared: &Shared<'_>, params: &Value) -> Answer {
    let request = &params["request"];
    let kind = params["resourceType"].as_str().unwrap_or("");
    let method = request["method"].as_str().unwrap_or("GET");
    let Some(url) = request["url"]
        .as_str()
        .and_then(|u| url::Url::parse(u).ok())
    else {
        return Answer::Refuse;
    };
    // Nothing here is looked at, and event streams never end.
    if matches!(kind, "Image" | "Media" | "Font" | "EventSource" | "Ping") {
        return Answer::Refuse;
    }
    if !shared.on_target(&url) {
        let allowed = url
            .host_str()
            .is_some_and(|host| shared.cfg.allow_hosts.iter().any(|h| h == host));
        return match allowed && method == "GET" && kind != "Document" {
            true => Answer::Direct,
            false => Answer::Refuse,
        };
    }
    if kind == "Stylesheet" {
        return Answer::Empty("text/css");
    }
    if url.path() == "/favicon.ico" {
        return Answer::Refuse;
    }
    let Some(request) = to_request(url, method, request, &shared.stack.cookie_names()) else {
        return Answer::Refuse;
    };
    match shared.scope.allows_page_request(&request) {
        true => Answer::Send(Box::new(request)),
        false => Answer::Refuse,
    }
}

/// The browser's request as Vane sends it. Headers that only describe the
/// browser are left out, as are cookies the session already has.
fn to_request(url: url::Url, method: &str, request: &Value, known: &[String]) -> Option<Request> {
    let engine = base64::engine::general_purpose::STANDARD;
    let body: Vec<u8> = match request["postDataEntries"].as_array() {
        Some(parts) => parts
            .iter()
            .filter_map(|p| engine.decode(p["bytes"].as_str()?).ok())
            .flatten()
            .collect(),
        None => request["postData"].as_str().unwrap_or("").into(),
    };
    let simple = matches!(method, "GET" | "HEAD");
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        &url[url::Position::BeforePath..url::Position::AfterQuery],
        &url[url::Position::BeforeHost..url::Position::AfterPort],
    );
    for (name, value) in request["headers"].as_object()? {
        let lower = name.to_ascii_lowercase();
        let value = value.as_str()?.replace(['\r', '\n'], " ");
        let skipped = lower.starts_with("sec-")
            || matches!(
                lower.as_str(),
                "host"
                    | "user-agent"
                    | "content-length"
                    | "connection"
                    | "accept-encoding"
                    | "accept-language"
                    | "upgrade-insecure-requests"
                    | "cache-control"
                    | "pragma"
            )
            || (simple && matches!(lower.as_str(), "referer" | "origin"));
        if skipped {
            continue;
        }
        if lower == "cookie" {
            let own: Vec<&str> = value
                .split("; ")
                .filter(|c| {
                    let name = c.split('=').next().unwrap_or("");
                    !known.iter().any(|k| k == name)
                })
                .collect();
            if !own.is_empty() {
                head.push_str(&format!("Cookie: {}\r\n", own.join("; ")));
            }
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() || !simple {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut raw = head.into_bytes();
    raw.extend_from_slice(&body);
    Some(Request::from_raw(url, Bytes::from(raw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_requests_keep_what_matters() {
        let url: url::Url = "http://t.test:81/api/items?x=1".parse().unwrap();
        let sent = json!({
            "headers": {
                "User-Agent": "browser", "sec-ch-ua": "x", "X-Token": "abc",
                "Content-Type": "application/json", "Cookie": "sid=1; theme=dark",
                "Origin": "http://t.test:81"
            },
            "postData": "ignored",
            "postDataEntries": [{"bytes": "eyJhIjox"}, {"bytes": "fQ=="}]
        });
        let r = to_request(url, "POST", &sent, &["sid".into()]).unwrap();
        assert_eq!(r.body(), br#"{"a":1}"#);
        assert_eq!(r.header("host"), Some("t.test:81"));
        assert_eq!(r.header("x-token"), Some("abc"));
        assert_eq!(r.header("cookie"), Some("theme=dark"));
        assert_eq!(r.header("content-length"), Some("7"));
        assert_eq!(r.header("origin"), Some("http://t.test:81"));
        assert!(r.header("user-agent").is_none() && r.header("sec-ch-ua").is_none());
        assert_eq!(r.parsed().target, "/api/items?x=1");
    }
}
