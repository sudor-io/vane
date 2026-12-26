//! The browser process and its control channel.
//!
//! The browser is driven over a private pipe, so no debugging port is open on
//! the machine. It cannot reach the network by itself: its proxy setting
//! points at a closed port, and every request it wants to make is answered by
//! Vane's own HTTP stack (see [`crate::tab`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use vane_core::config::BrowserConfig;

/// An event of one tab: method name and parameters.
pub type Event = (String, Value);

const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const MEMORY_CHECK: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Shared {
    calls: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    tabs: Mutex<HashMap<String, mpsc::UnboundedSender<Event>>>,
    gone: AtomicBool,
    over_memory: AtomicBool,
}

impl Shared {
    /// The browser ended: fail every waiting call and end every tab.
    fn close(&self) {
        self.gone.store(true, Ordering::Relaxed);
        self.calls.lock().unwrap().clear();
        self.tabs.lock().unwrap().clear();
    }
}

pub struct Browser {
    child: Child,
    to_browser: mpsc::UnboundedSender<Vec<u8>>,
    shared: Arc<Shared>,
    next_id: AtomicU64,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    memory_limit_mb: usize,
    // Removed when the browser is dropped.
    _profile: tempfile::TempDir,
}

const USUAL_NAMES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
    "microsoft-edge",
    "brave-browser",
];
const USUAL_PATHS: &[&str] = &[
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
];

/// The configured browser, or the first installed one.
pub fn find(cfg: &BrowserConfig) -> Option<PathBuf> {
    if let Some(path) = &cfg.path {
        return Some(PathBuf::from(path)).filter(|p| p.is_file());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    USUAL_NAMES
        .iter()
        .flat_map(|name| dirs.iter().map(move |dir| dir.join(name)))
        .chain(USUAL_PATHS.iter().map(PathBuf::from))
        .find(|p| p.is_file())
}

impl Browser {
    pub async fn launch(cfg: &BrowserConfig) -> Result<Self> {
        if !cfg!(unix) {
            bail!("browser mode is available on Linux and macOS only");
        }
        let program = find(cfg).with_context(|| match &cfg.path {
            Some(path) => format!("no browser at '{path}'"),
            None => "no Chrome or Chromium found; install one or set browser.path".into(),
        })?;
        let profile = tempfile::Builder::new().prefix("vane-browser").tempdir()?;
        // Only the hosts the user allows are reached directly.
        let bypass = std::iter::once("<-loopback>")
            .chain(cfg.allow_hosts.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(";");
        let mut command = Command::new("sh");
        command
            // The browser reads commands from descriptor 3 and answers on 4.
            .args([
                "-c",
                r#"exec "$0" "$@" 3<&0 4>&1 </dev/null >/dev/null 2>&1"#,
            ])
            .arg(&program)
            .args([
                "--headless=new",
                "--remote-debugging-pipe",
                "--proxy-server=http://127.0.0.1:9",
                &format!("--proxy-bypass-list={bypass}"),
                &format!("--user-data-dir={}", profile.path().display()),
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                // One renderer process keeps memory low; the pages all belong
                // to the same target.
                "--disable-site-isolation-trials",
                "--disable-features=IsolateOrigins,site-per-process,Translate,MediaRouter,OptimizationHints",
                "--renderer-process-limit=1",
                "--js-flags=--max-old-space-size=512",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--disable-extensions",
                "--disable-component-update",
                "--disable-background-networking",
                // Only one tab counts as visible. In the others timers would
                // run once a second, and scripts that load in steps never end.
                "--disable-background-timer-throttling",
                "--disable-backgrounding-occluded-windows",
                "--disable-renderer-backgrounding",
                "--disable-default-apps",
                "--disable-sync",
                "--no-first-run",
                "--no-default-browser-check",
                "--mute-audio",
                "--password-store=basic",
                "--use-mock-keychain",
                "--window-size=1280,900",
                "about:blank",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .with_context(|| format!("starting {}", program.display()))?;
        let mut stdin = child.stdin.take().context("browser input")?;
        let stdout = child.stdout.take().context("browser output")?;
        let shared = Arc::new(Shared::default());

        let (to_browser, mut commands) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(message) = commands.recv().await {
                if stdin.write_all(&message).await.is_err() || stdin.flush().await.is_err() {
                    break;
                }
            }
        });
        let state = shared.clone();
        let reader = tokio::spawn(async move {
            let mut stdout = BufReader::new(stdout);
            let mut message = Vec::new();
            while matches!(stdout.read_until(0, &mut message).await, Ok(n) if n > 0) {
                message.pop(); // the terminating zero
                if let Ok(value) = serde_json::from_slice::<Value>(&message) {
                    deliver(&state, value);
                }
                message.clear();
            }
            state.close();
        });
        let mut tasks = vec![writer, reader];
        if let (Some(pid), limit @ 1..) = (child.id(), cfg.memory_limit_mb) {
            tasks.push(tokio::spawn(watch_memory(pid, limit, shared.clone())));
        }
        let browser = Self {
            child,
            to_browser,
            shared,
            next_id: AtomicU64::new(1),
            tasks,
            memory_limit_mb: cfg.memory_limit_mb,
            _profile: profile,
        };
        browser
            .call(None, "Browser.getVersion", json!({}))
            .await
            .context("the browser did not start")?;
        let _ = browser
            .call(
                None,
                "Browser.setDownloadBehavior",
                json!({"behavior": "deny"}),
            )
            .await;
        Ok(browser)
    }

    /// Send a command, to one tab or to the browser itself.
    pub async fn call(&self, tab: Option<&str>, method: &str, params: Value) -> Result<Value> {
        let answer = self.start_call(tab, method, params)?;
        let answer = tokio::time::timeout(CALL_TIMEOUT, answer)
            .await
            .with_context(|| format!("{method} was not answered"))?
            .map_err(|_| anyhow::anyhow!("{}", self.why_gone()))?;
        if let Some(error) = answer.get("error") {
            bail!("{method}: {}", error["message"].as_str().unwrap_or("error"));
        }
        Ok(answer.get("result").cloned().unwrap_or_default())
    }

    /// Send a command without waiting for its answer.
    pub fn tell(&self, tab: &str, method: &str, params: Value) {
        let _ = self.start_call(Some(tab), method, params);
    }

    fn start_call(
        &self,
        tab: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<oneshot::Receiver<Value>> {
        if self.gone() {
            bail!("{}", self.why_gone());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(tab) = tab {
            message["sessionId"] = tab.into();
        }
        let (tx, rx) = oneshot::channel();
        self.shared.calls.lock().unwrap().insert(id, tx);
        let mut raw = message.to_string().into_bytes();
        raw.push(0);
        let _ = self.to_browser.send(raw);
        Ok(rx)
    }

    /// Open a tab; returns its id and events.
    pub async fn open_tab(&self) -> Result<(String, mpsc::UnboundedReceiver<Event>)> {
        let target = self
            .call(None, "Target.createTarget", json!({"url": "about:blank"}))
            .await?;
        let attached = self
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target["targetId"], "flatten": true}),
            )
            .await?;
        let id = attached["sessionId"]
            .as_str()
            .context("the browser opened no tab")?
            .to_string();
        let (tx, rx) = mpsc::unbounded_channel();
        self.shared.tabs.lock().unwrap().insert(id.clone(), tx);
        Ok((id, rx))
    }

    pub fn gone(&self) -> bool {
        self.shared.gone.load(Ordering::Relaxed)
    }

    pub fn why_gone(&self) -> String {
        if self.shared.over_memory.load(Ordering::Relaxed) {
            return format!(
                "the browser was closed because it used more than {} MB (browser.memory_limit_mb)",
                self.memory_limit_mb
            );
        }
        "the browser closed unexpectedly".into()
    }

    pub async fn close(mut self) {
        let _ = self.start_call(None, "Browser.close", json!({}));
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn deliver(shared: &Shared, message: Value) {
    if let Some(id) = message["id"].as_u64() {
        if let Some(waiting) = shared.calls.lock().unwrap().remove(&id) {
            let _ = waiting.send(message);
        }
        return;
    }
    let (Some(tab), Some(method)) = (message["sessionId"].as_str(), message["method"].as_str())
    else {
        return;
    };
    if let Some(events) = shared.tabs.lock().unwrap().get(tab) {
        let _ = events.send((method.to_string(), message["params"].clone()));
    }
}

/// Close the browser when it and its child processes use more than `limit` MB.
async fn watch_memory(pid: u32, limit: usize, shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(MEMORY_CHECK);
    loop {
        tick.tick().await;
        let used = tokio::task::spawn_blocking(move || memory_mb(pid)).await;
        match used {
            Ok(Some(mb)) if mb > limit => {
                shared.over_memory.store(true, Ordering::Relaxed);
                let _ = Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .status()
                    .await;
                shared.close();
                return;
            }
            Ok(Some(_)) => {}
            _ => return, // not measurable on this system
        }
    }
}

/// Memory used by `root` and everything it started, shared pages counted once.
/// `None` where `/proc` does not say.
fn memory_mb(root: u32) -> Option<usize> {
    let mut parents: HashMap<u32, u32> = HashMap::new();
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let stat = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
        // The name in brackets can contain anything; the parent follows it.
        let parent = stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.split(' ').nth(1)?.parse().ok());
        parents.extend(parent.map(|parent: u32| (pid, parent)));
    }
    let belongs = |mut pid: u32| {
        for _ in 0..16 {
            if pid == root {
                return true;
            }
            match parents.get(&pid) {
                Some(parent) => pid = *parent,
                None => return false,
            }
        }
        false
    };
    let kb: usize = parents
        .keys()
        .filter(|pid| belongs(**pid))
        .filter_map(|pid| {
            let usage = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?;
            let line = usage.lines().find(|l| l.starts_with("Pss:"))?;
            line.split_whitespace().nth(1)?.parse::<usize>().ok()
        })
        .sum();
    (kb > 0).then_some(kb / 1024)
}
