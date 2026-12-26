//! Active-audit scheduling: audit items, work units, failure accounting.
//!
//! The runner turns crawled pages into **items** (one per distinct endpoint
//! and parameter shape), expands each item into **units** (one check run on
//! one insertion point, or one request-scope check run), and executes units
//! concurrently with bounded parallelism. Only the A5 framing probes run
//! alone; time-delay checks run with everything else and take exclusive use of
//! the network ([`Lane`]) for the moment they confirm a suspected delay.
//!
//! Failure accounting follows the configured budget:
//! - a unit whose every request failed at the transport level counts as a
//!   failure against its insertion point; after
//!   `skip_insertion_point_after` consecutive failures that point is
//!   abandoned, and after `fail_item_after` abandoned points the whole item is;
//! - a global [`Breaker`] trips after `abort_after_consecutive_failures`
//!   consecutive transport failures anywhere, stopping the remaining active
//!   work instead of hammering a dead or blocking target.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use tokio::sync::OnceCell;

use vane_core::active::{ActiveCheck, AuditHttp, H2Probe, H2ProbeOutcome, RawProbeOutcome};
use vane_core::config::{FailureBudgetConfig, InsertionPointConfig};
use vane_core::task::CheckScope;
use vane_core::{InsertionPoint, Phase, Request, Response};
use vane_crawl::CrawledPage;

use crate::overlap::Address;

/// How long a target may stay silent, and how many requests must have failed
/// meanwhile, before the audit gives up on it.
const SILENCE: Duration = Duration::from_secs(60);
const SILENT_FAILURES: u32 = 10;
/// During confirmations only one request is under way, so that few failures
/// add up; after this long, a handful is enough.
const LONG_SILENCE: Duration = Duration::from_secs(120);
const LONG_SILENT_FAILURES: u32 = 3;
/// Pause between attempts to reach a target that refuses connections.
const OUTAGE_RETRY: Duration = Duration::from_secs(1);

/// Global consecutive-transport-failure circuit breaker.
pub struct Breaker {
    consecutive: AtomicU32,
    threshold: u32,
    /// When the current run of failures began.
    silent_since: Mutex<Option<Instant>>,
    /// Requests answered so far.
    answers: AtomicU32,
    /// Held by the request that waits for the target to come back.
    outage: tokio::sync::Mutex<()>,
    waiting: AtomicBool,
    /// Why the audit gave up.
    reason: Mutex<Option<String>>,
}

impl Breaker {
    pub fn new(threshold: u32) -> Self {
        Self {
            consecutive: AtomicU32::new(0),
            threshold,
            silent_since: Mutex::default(),
            answers: AtomicU32::new(0),
            outage: tokio::sync::Mutex::default(),
            waiting: AtomicBool::new(false),
            reason: Mutex::default(),
        }
    }

    /// Whether requests are held back until the target accepts connections.
    pub fn waiting(&self) -> bool {
        self.waiting.load(Ordering::Relaxed)
    }

    /// Send; if the target does not even accept the connection (it restarts,
    /// or is overloaded), wait for it instead of using up the tests that are
    /// left. Such a request was never sent, so sending it again is safe.
    async fn send_when_up<F>(&self, send: impl Fn() -> F) -> anyhow::Result<Response>
    where
        F: Future<Output = anyhow::Result<Response>>,
    {
        let refused = |result: &anyhow::Result<Response>| {
            result.as_ref().is_err_and(|e| {
                matches!(
                    e.downcast_ref::<vane_http::SendError>(),
                    Some(vane_http::SendError::Connect(_))
                )
            })
        };
        if self.tripped() {
            // What is still running would only wait for its timeouts.
            return Err(vane_http::SendError::Transport("the audit was stopped".into()).into());
        }
        let result = send().await;
        if !refused(&result) {
            return result;
        }
        let answers = self.answers.load(Ordering::Relaxed);
        self.silent_since
            .lock()
            .unwrap()
            .get_or_insert_with(Instant::now);
        // One request asks at a time; the others follow once it gets through.
        let _turn = self.outage.lock().await;
        self.waiting.store(true, Ordering::Relaxed);
        let last = loop {
            let result = send().await;
            // Others are being answered: only this address is closed.
            let others = self.answers.load(Ordering::Relaxed) != answers;
            if !refused(&result) || others || self.silence() >= SILENCE {
                break result;
            }
            tokio::time::sleep(OUTAGE_RETRY).await;
        };
        self.waiting.store(false, Ordering::Relaxed);
        last
    }

    /// Once true it stays true: the tests skipped meanwhile are not made up
    /// for when the target comes back.
    pub fn tripped(&self) -> bool {
        let mut reason = self.reason.lock().unwrap();
        if reason.is_none() {
            let failures = self.consecutive.load(Ordering::Relaxed);
            if self.threshold > 0 && (failures >= self.threshold || self.silent(failures)) {
                *reason = Some(self.describe(failures));
            }
        }
        reason.is_some()
    }

    /// A dead server lets requests time out one by one, so counting alone
    /// takes far too long to notice it.
    fn silent(&self, failures: u32) -> bool {
        (failures >= SILENT_FAILURES && self.silence() >= SILENCE)
            || (failures >= LONG_SILENT_FAILURES && self.silence() >= LONG_SILENCE)
    }

    fn silence(&self) -> Duration {
        let since = *self.silent_since.lock().unwrap();
        since.map(|t| t.elapsed()).unwrap_or_default()
    }

    pub fn reason(&self) -> String {
        self.reason.lock().unwrap().clone().unwrap_or_default()
    }

    fn describe(&self, failures: u32) -> String {
        if failures >= self.threshold {
            return format!("{failures} consecutive transport failures");
        }
        format!(
            "no answer for {} seconds, {failures} requests failed",
            self.silence().as_secs()
        )
    }

    fn success(&self) {
        self.answers.fetch_add(1, Ordering::Relaxed);
        self.consecutive.store(0, Ordering::Relaxed);
        *self.silent_since.lock().unwrap() = None;
    }

    fn failure(&self) {
        self.consecutive.fetch_add(1, Ordering::Relaxed);
        self.silent_since
            .lock()
            .unwrap()
            .get_or_insert_with(Instant::now);
    }
}

/// The audit's shared network lane. Every send enters it; a confirmation
/// ([`AuditHttp::quiet`]) closes it: new requests wait, and the ones in flight
/// get [`Lane::drain`] to finish.
pub struct Lane {
    state: Mutex<LaneState>,
    changed: tokio::sync::Notify,
    /// One confirmation at a time.
    turn: tokio::sync::Mutex<()>,
    /// Confirmations waiting for their turn. The lane stays closed between
    /// them, so a batch waits for the traffic to drain only once.
    waiting: AtomicUsize,
    /// Session used only by confirmations, so that a straggling request
    /// cannot block them through the server's per-session lock.
    quiet_session: usize,
    drain: Duration,
}

#[derive(Default)]
struct LaneState {
    in_flight: usize,
    closed: bool,
}

struct LaneUse<'a>(&'a Lane);

struct LaneClosed<'a> {
    lane: &'a Lane,
    _turn: tokio::sync::MutexGuard<'a, ()>,
}

impl Lane {
    /// `sessions` parallel sessions are open; the last one is reserved for
    /// confirmations when there is more than one.
    pub fn new(sessions: usize) -> Self {
        Self {
            state: Mutex::default(),
            changed: tokio::sync::Notify::new(),
            turn: tokio::sync::Mutex::default(),
            waiting: AtomicUsize::new(0),
            quiet_session: sessions.saturating_sub(1),
            // A hanging request (a probe that made the server sleep) must not
            // stall the whole scan. It hardly loads the server, but with a
            // single session it can still hold the lock the measurement needs.
            drain: Duration::from_secs(if sessions > 1 { 2 } else { 30 }),
        }
    }

    /// Sessions left for regular audit work.
    pub fn work_sessions(&self) -> usize {
        self.quiet_session.max(1)
    }

    /// Wait until `ready` holds for the state, then apply `then`.
    async fn when(&self, ready: impl Fn(&LaneState) -> bool, then: impl Fn(&mut LaneState)) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap();
                if ready(&state) {
                    then(&mut state);
                    return;
                }
            }
            changed.await;
        }
    }

    async fn enter(&self) -> LaneUse<'_> {
        self.when(|s| !s.closed, |s| s.in_flight += 1).await;
        LaneUse(self)
    }

    async fn close(&self) -> LaneClosed<'_> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let queued = Queued(self);
        let turn = self.turn.lock().await;
        let closed = LaneClosed {
            lane: self,
            _turn: turn,
        };
        drop(queued);
        self.state.lock().unwrap().closed = true;
        let _ = tokio::time::timeout(self.drain, self.when(|s| s.in_flight == 0, |_| ())).await;
        closed
    }

    fn reopen(&self) {
        self.state.lock().unwrap().closed = false;
        self.changed.notify_waiters();
    }
}

/// A place in the queue for [`Lane::turn`], also given up by cancellation.
struct Queued<'a>(&'a Lane);

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        let last = self.0.waiting.fetch_sub(1, Ordering::SeqCst) == 1;
        // The previous confirmation left the lane closed for this one; if it
        // was cancelled before its turn, nobody else would reopen it.
        if last && self.0.turn.try_lock().is_ok() {
            self.0.reopen();
        }
    }
}

impl Drop for LaneUse<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().in_flight -= 1;
        self.0.changed.notify_waiters();
    }
}

impl Drop for LaneClosed<'_> {
    fn drop(&mut self) {
        if self.lane.waiting.load(Ordering::SeqCst) == 0 {
            self.lane.reopen();
        }
    }
}

/// Responses to the first request of host-scope checks. Template libraries
/// open with the same few `GET`s thousands of times; each distinct one is
/// sent once. Later requests of a check may depend on state it created, so
/// only a check's first request is ever shared.
#[derive(Default)]
pub struct FirstResponses {
    cells: Mutex<HashMap<Bytes, Arc<OnceCell<Response>>>>,
    bytes: AtomicUsize,
}

impl FirstResponses {
    /// Total response bytes kept; beyond that, new requests are just sent.
    const MAX_BYTES: usize = 64 * 1024 * 1024;

    async fn get(&self, request: &Request, inner: &dyn AuditHttp) -> anyhow::Result<Response> {
        // Raw bytes do not carry the scheme and port of the target.
        let mut key = request.url.as_str().as_bytes().to_vec();
        key.push(b'\n');
        key.extend_from_slice(request.raw());
        let key = Bytes::from(key);
        let cell = {
            let mut cells = self.cells.lock().unwrap();
            if self.bytes.load(Ordering::Relaxed) > Self::MAX_BYTES && !cells.contains_key(&key) {
                None
            } else {
                Some(Arc::clone(cells.entry(key.clone()).or_default()))
            }
        };
        let Some(cell) = cell else {
            return inner.send(request.clone()).await;
        };
        // Concurrent callers wait for one send; errors are not remembered.
        let response = cell
            .get_or_try_init(|| async {
                let response = inner.send(request.clone()).await?;
                self.bytes
                    .fetch_add(response.raw().len(), Ordering::Relaxed);
                anyhow::Ok(response)
            })
            .await?;
        Ok(response.clone())
    }
}

/// [`AuditHttp`] wrapper that counts sends/failures for one unit and feeds
/// the global breaker.
pub struct CountingHttp<'a> {
    inner: &'a dyn AuditHttp,
    breaker: &'a Breaker,
    lane: &'a Lane,
    first: Option<&'a FirstResponses>,
    address: Option<Address>,
    started: AtomicBool,
    sent: AtomicU32,
    failed: AtomicU32,
}

/// [`AuditHttp::quiet`] handle: owns the lane while it lives.
struct QuietHttp<'a> {
    http: &'a CountingHttp<'a>,
    lane: LaneClosed<'a>,
}

impl AuditHttp for QuietHttp<'_> {
    fn cookies_for(&self, url: &url::Url) -> Vec<(String, String)> {
        self.http.inner.cookies_for(url)
    }

    fn send<'b>(
        &'b self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
        Box::pin(async move {
            let session = self.lane.lane.quiet_session;
            let send = || vane_http::in_session(session, self.http.inner.send(request.clone()));
            let result = self.http.breaker.send_when_up(send).await;
            self.http.account(&result);
            result
        })
    }
}

impl<'a> CountingHttp<'a> {
    pub fn new(inner: &'a dyn AuditHttp, breaker: &'a Breaker, lane: &'a Lane) -> Self {
        Self {
            inner,
            breaker,
            lane,
            first: None,
            address: None,
            started: AtomicBool::new(false),
            sent: AtomicU32::new(0),
            failed: AtomicU32::new(0),
        }
    }

    /// Share the response to this unit's first request with other units.
    pub fn sharing_first(mut self, first: &'a FirstResponses) -> Self {
        self.first = Some(first);
        self
    }

    /// Mind that `address` may fail when requests overlap.
    pub fn minding(mut self, address: Address) -> Self {
        self.address = Some(address);
        self
    }

    pub fn sent(&self) -> u32 {
        self.sent.load(Ordering::Relaxed)
    }

    pub fn failed(&self) -> u32 {
        self.failed.load(Ordering::Relaxed)
    }

    fn account<T>(&self, result: &anyhow::Result<T>) {
        self.sent.fetch_add(1, Ordering::Relaxed);
        let ours = |e: &anyhow::Error| {
            e.downcast_ref::<vane_http::SendError>()
                .is_some_and(vane_http::SendError::is_local)
        };
        if result.is_ok() {
            self.breaker.success();
        } else if !result.as_ref().is_err_and(ours) {
            // A probe that was never sent says nothing about the target.
            self.failed.fetch_add(1, Ordering::Relaxed);
            self.breaker.failure();
        }
    }
}

impl AuditHttp for CountingHttp<'_> {
    fn cookies_for(&self, url: &url::Url) -> Vec<(String, String)> {
        self.inner.cookies_for(url)
    }

    fn send<'b>(
        &'b self,
        request: Request,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
        Box::pin(async move {
            // Before the lane: a confirmation waits for what is inside.
            let _turn = match &self.address {
                Some(address) => address.turn().await,
                None => None,
            };
            let _lane = self.lane.enter().await;
            let shareable = !self.started.swap(true, Ordering::Relaxed)
                && request.parsed().method.eq_ignore_ascii_case("GET")
                && request.parsed().body.is_empty();
            let result = match self.first {
                Some(first) if shareable => {
                    let send = || first.get(&request, self.inner);
                    self.breaker.send_when_up(send).await
                }
                _ => {
                    let send = || self.inner.send(request.clone());
                    match &self.address {
                        Some(address) => address.send(|| self.breaker.send_when_up(send)).await,
                        None => self.breaker.send_when_up(send).await,
                    }
                }
            };
            self.account(&result);
            result
        })
    }

    fn quiet<'b>(&'b self) -> Pin<Box<dyn Future<Output = Box<dyn AuditHttp + 'b>> + Send + 'b>> {
        Box::pin(async move {
            Box::new(QuietHttp {
                http: self,
                lane: self.lane.close().await,
            }) as Box<dyn AuditHttp + 'b>
        })
    }

    fn send_raw<'b>(
        &'b self,
        url: url::Url,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<RawProbeOutcome>> + Send + 'b>> {
        Box::pin(async move {
            let _lane = self.lane.enter().await;
            let result = self.inner.send_raw(url, payload, timeout).await;
            self.account(&result);
            result
        })
    }

    fn send_h2<'b>(
        &'b self,
        url: url::Url,
        probe: H2Probe,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<H2ProbeOutcome>> + Send + 'b>> {
        Box::pin(async move {
            let _lane = self.lane.enter().await;
            let result = self.inner.send_h2(url, probe, timeout).await;
            self.account(&result);
            result
        })
    }
}

/// One auditable endpoint with its insertion points and failure state.
pub struct Item<'a> {
    pub page: &'a CrawledPage,
    pub ips: Vec<InsertionPoint>,
    ip_failures: Vec<AtomicU32>,
    abandoned: AtomicU32,
    budget: FailureBudgetConfig,
}

impl Item<'_> {
    /// Whether a unit targeting `ip` (or the request, for `None`) should run.
    pub fn should_run(&self, ip: Option<usize>) -> bool {
        if self.budget.fail_item_after > 0
            && self.abandoned.load(Ordering::Relaxed) >= self.budget.fail_item_after
        {
            return false;
        }
        match ip {
            Some(k) => {
                self.budget.skip_insertion_point_after == 0
                    || self.ip_failures[k].load(Ordering::Relaxed)
                        < self.budget.skip_insertion_point_after
            }
            None => true,
        }
    }

    /// Give points that were given up another chance.
    pub fn forgive(&self) {
        self.abandoned.store(0, Ordering::Relaxed);
        for failures in &self.ip_failures {
            failures.store(0, Ordering::Relaxed);
        }
    }

    /// Record a finished unit: all-failed runs count against the point.
    pub fn record(&self, ip: Option<usize>, sent: u32, failed: u32) {
        let Some(k) = ip else { return };
        if sent == 0 {
            return;
        }
        if failed == sent {
            let n = self.ip_failures[k].fetch_add(1, Ordering::Relaxed) + 1;
            if n == self.budget.skip_insertion_point_after {
                self.abandoned.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.ip_failures[k].store(0, Ordering::Relaxed);
        }
    }
}

/// Path segments nothing on the server ever looks up.
///
/// Every segment of a URL is a possible input (`/users/42`), but most are
/// fixed routes or file names. When a page with a nonsense segment is the same
/// "not found" page (or single-page-app shell) as a nonsense URL, the segment
/// is only routed, and the dozens of probes per check are wasted. A handler
/// that does read the segment answers differently ("no such user").
pub async fn drop_fixed_path_points(
    items: &mut [Item<'_>],
    http: &dyn AuditHttp,
    concurrency: usize,
) -> usize {
    use futures::StreamExt;
    use vane_checks::diff::{payload_tokens, Baseline, Fingerprint};
    const NONSENSE: [&str; 2] = ["vnzq7x1", "vnzq7x2"];

    let is_path = |ip: &InsertionPoint| {
        matches!(
            ip.kind,
            vane_core::InsertionKind::UrlPathFilename | vane_core::InsertionKind::UrlPathFolder
        )
    };
    let fetch = |url: url::Url| async move {
        let response = http.send(Request::get(url.clone())).await.ok()?;
        Some((url, Fingerprint::of(&response)))
    };
    // The page error handling itself shows is worth testing once, so the
    // first item keeps all of its points.
    let mut wanted: Vec<url::Url> = Vec::new();
    let mut points: Vec<(usize, usize, url::Url)> = Vec::new();
    for (index, item) in items.iter().enumerate().skip(1) {
        let base = &item.page.exchange.request;
        let points_here = item.ips.iter().enumerate();
        for (k, ip) in points_here.filter(|(_, ip)| is_path(ip) && !is_record_id(&ip.base_value)) {
            let probe = ip.build_request(base, NONSENSE[0].as_bytes());
            let target = probe.parsed().target.clone();
            let path = target.split('?').next().unwrap_or("/");
            let Ok(url) = base.url.join(path) else {
                continue;
            };
            if !wanted.contains(&url) {
                wanted.push(url.clone());
            }
            points.push((index, k, url));
        }
    }
    let Some(root) = items.first().map(|i| i.page.exchange.request.url.clone()) else {
        return 0;
    };
    // What this server says to nonsense, with and without a script extension
    // (the two are often handled by different layers).
    let mut nowhere = Vec::new();
    for extension in ["", ".php", ".html"] {
        let mut samples = Vec::new();
        for word in NONSENSE {
            if let Ok(url) = root.join(&format!("/{word}{extension}")) {
                samples.extend(fetch(url).await.map(|(_, fp)| fp));
            }
        }
        if samples.len() == NONSENSE.len() {
            nowhere.extend(Baseline::from_samples(&samples));
        }
    }
    let seen: HashMap<url::Url, Fingerprint> = futures::stream::iter(wanted)
        .map(fetch)
        .buffer_unordered(concurrency)
        .filter_map(|r| async move { r })
        .collect()
        .await;

    let mut fixed: HashMap<usize, HashSet<usize>> = HashMap::new();
    for (index, k, url) in points {
        let Some(fp) = seen.get(&url) else { continue };
        // The page may name the URL it could not find.
        let echoed = payload_tokens(NONSENSE.into_iter().chain([url.path(), "php", "html"]));
        if nowhere
            .iter()
            .any(|page| page.equivalent(fp, &page.ignore_with(&echoed)))
        {
            fixed.entry(index).or_default().insert(k);
        }
    }
    let dropped = fixed.values().map(HashSet::len).sum();
    for (index, points) in fixed {
        let item = &mut items[index];
        let mut k = 0;
        item.ips.retain(|_| {
            k += 1;
            !points.contains(&(k - 1))
        });
        item.ip_failures.truncate(item.ips.len());
    }
    dropped
}

/// A path segment naming a record: a number or a UUID. Nonsense there leads to
/// the "not found" page too, but because there is no such record.
pub(crate) fn is_record_id(segment: &[u8]) -> bool {
    let number = !segment.is_empty() && segment.iter().all(u8::is_ascii_digit);
    let uuid = segment.len() == 36 && segment.iter().all(|b| b.is_ascii_hexdigit() || *b == b'-');
    number || uuid
}

const STATIC_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "bmp",
    "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "ogg", "wav", "pdf", "zip", "gz",
];

/// A parameterless GET for a static resource: nothing to inject into.
pub fn is_static_asset(page: &CrawledPage) -> bool {
    let req = &page.exchange.request;
    if !req.parsed().method.eq_ignore_ascii_case("GET") || req.url.query().is_some() {
        return false;
    }
    let ext_static = req
        .url
        .path()
        .rsplit('/')
        .next()
        .and_then(|f| f.rsplit_once('.'))
        .map(|(_, e)| STATIC_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false);
    let ct_static = page
        .exchange
        .response
        .as_ref()
        .and_then(|r| r.header("content-type"))
        .map(|c| {
            let c = c.to_ascii_lowercase();
            c.starts_with("image/")
                || c.starts_with("font/")
                || c.starts_with("video/")
                || c.starts_with("audio/")
                || c.starts_with("text/css")
                || c.contains("javascript")
        })
        .unwrap_or(false);
    ext_static || ct_static
}

/// Parameters by which one script serves many pages.
fn chooses_page(name: &str) -> bool {
    [
        "page",
        "action",
        "view",
        "module",
        "controller",
        "route",
        "op",
        "do",
        "cmd",
        "section",
    ]
    .iter()
    .any(|n| name.eq_ignore_ascii_case(n))
}

/// Endpoint + parameter-shape signature used to audit repeated shapes once.
fn item_signature(page: &CrawledPage, ips: &[InsertionPoint]) -> String {
    let req = &page.exchange.request;
    let url = &req.url;
    let mut names: Vec<String> = ips
        .iter()
        .map(|ip| format!("{}:{}", ip.kind.as_str(), ip.name))
        .collect();
    names.sort();
    names.dedup();
    // `index.php?page=a&id=` and `?page=b&id=` are different programs. With
    // nothing but the page's name to test, one of them is enough.
    let mut script = String::new();
    if ips.iter().any(|ip| {
        use vane_core::InsertionKind::{ParamBody, ParamJson, ParamUrl};
        matches!(ip.kind, ParamUrl | ParamBody | ParamJson) && !chooses_page(&ip.name)
    }) {
        for (name, value) in url.query_pairs() {
            let is_name = value.starts_with(|c: char| c.is_ascii_alphabetic());
            if chooses_page(&name) && is_name {
                script.push_str(&format!("{name}={value}&"));
            }
        }
    }
    let ct = req.header("content-type").unwrap_or("");
    format!(
        "{} {}://{}:{}{}?{script} [{}] {} {}",
        req.parsed().method.to_ascii_uppercase(),
        url.scheme(),
        url.host_str().unwrap_or(""),
        url.port_or_known_default().unwrap_or(0),
        url.path(),
        ct.split(';').next().unwrap_or("").trim(),
        names.join(","),
        // Operations share an address and often argument names.
        vane_crawl::graphql::document(req).unwrap_or_default()
    )
}

/// Pages on which headers absent from the request are tested.
const HEADER_SAMPLE: usize = 10;

/// Whether a page speaks of the visitor's `User-Agent` or `Referer`. Scripts
/// write these names differently.
fn shows_headers(response: &vane_core::Response) -> bool {
    let body = String::from_utf8_lossy(response.body()).to_ascii_lowercase();
    ["user agent", "user-agent", "referer"]
        .iter()
        .any(|name| body.contains(name))
}

/// Pages on which one cookie is tested: those that answer differently when it
/// changes, and a few others, where it may be used without a visible trace.
const COOKIE_USERS: usize = 20;
const COOKIE_SAMPLE: usize = 4;

/// Whether an application is likely to do more with a cookie than look up a
/// session or count visitors.
fn is_input_cookie(name: &str, value: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let session = ["sess", "token", "csrf", "xsrf", "auth", "jwt"];
    let statistics = [
        "_ga", "_gid", "_fbp", "__utm", "__cf", "cf_", "ak_bmsc", "bm_", "awsalb", "incap_",
    ];
    if name.ends_with("sid")
        || session.iter().any(|s| name.contains(s))
        || statistics.iter().any(|s| name.starts_with(s))
    {
        return false;
    }
    // A long run of letters and digits is a random identifier.
    let random = value.len() >= 20
        && value.bytes().all(|b| b.is_ascii_alphanumeric())
        && value.bytes().any(|b| b.is_ascii_digit());
    !random
}

/// Add points for the cookies the site has set: the session sends them, so
/// the recorded requests do not contain them. `cookies` gives those sent to
/// an address. Returns the names of the cookies to be tested.
pub async fn add_cookie_points(
    items: &mut [Item<'_>],
    cfg: &InsertionPointConfig,
    cookies: impl Fn(&url::Url) -> Vec<(String, String)>,
    http: &dyn AuditHttp,
    concurrency: usize,
) -> Vec<String> {
    let mut asked = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let request = &item.page.exchange.request;
        let mut points = Vec::new();
        for (name, value) in cookies(&request.url) {
            let known = item.ips.iter().any(|ip| {
                ip.kind == vane_core::InsertionKind::ParamCookie
                    && ip.name.split('@').next() == Some(&name)
            });
            if !known && is_input_cookie(&name, &value) {
                points.extend(vane_core::session_cookie_points(
                    request, &name, &value, cfg,
                ));
            }
        }
        if !points.is_empty() {
            asked.push((index, request.clone(), points));
        }
    }
    // Whether the page changes with the cookie, for each point.
    let answered: Vec<(usize, Vec<(InsertionPoint, bool)>)> = futures::stream::iter(asked)
        .map(|(index, request, points)| async move {
            let body = |request: Request| async move {
                let response = http.send(request).await.ok()?;
                Some((response.status(), response.body().to_vec()))
            };
            let mut same = None;
            if request.parsed().method == "GET" {
                let first = body(request.clone()).await;
                // A page that is different every time shows nothing.
                let second = body(request.clone()).await;
                same = first.filter(|first| second.as_ref() == Some(first));
            }
            let mut out = Vec::new();
            for point in points {
                let mut used = false;
                if same.is_some() {
                    // Another value, and one that breaks a query or a page.
                    let other = format!("{}7'\"", point.original_text());
                    let changed = body(point.build_request(&request, other.as_bytes())).await;
                    used = changed.is_some() && changed != same;
                }
                out.push((point, used));
            }
            (index, out)
        })
        .buffered(concurrency.max(1))
        .collect()
        .await;

    let mut pages: HashMap<(String, bool), usize> = HashMap::new();
    let mut names = std::collections::BTreeSet::new();
    for (index, points) in answered {
        for (point, used) in points {
            let count = pages.entry((point.name.clone(), used)).or_default();
            if *count >= if used { COOKIE_USERS } else { COOKIE_SAMPLE } {
                continue;
            }
            *count += 1;
            names.insert(point.name.split('@').next().unwrap_or("").to_string());
            items[index].ip_failures.push(AtomicU32::new(0));
            items[index].ips.push(point);
        }
    }
    names.into_iter().collect()
}

/// A header point synthesised for a header the request does not carry.
fn is_added_header(ip: &InsertionPoint) -> bool {
    ip.kind == vane_core::InsertionKind::Header && ip.range.is_empty()
}

/// Checks that already found something in a header. A vulnerable header is
/// usually one shared piece of code; proving it again on every page only
/// repeats the finding.
#[derive(Default)]
pub struct ProvenHeaders(Mutex<HashSet<(usize, String)>>);

impl ProvenHeaders {
    fn key(check: usize, ip: Option<&InsertionPoint>) -> Option<(usize, String)> {
        ip.filter(|ip| is_added_header(ip))
            .map(|ip| (check, ip.name.to_ascii_lowercase()))
    }

    pub fn contains(&self, check: usize, ip: Option<&InsertionPoint>) -> bool {
        Self::key(check, ip).is_some_and(|key| self.0.lock().unwrap().contains(&key))
    }

    pub fn record(&self, check: usize, ip: Option<&InsertionPoint>) {
        self.0.lock().unwrap().extend(Self::key(check, ip));
    }
}

pub fn build_items<'a>(
    pages: &'a [CrawledPage],
    ip_cfg: &InsertionPointConfig,
    budget: FailureBudgetConfig,
) -> Vec<Item<'a>> {
    let mut seen = HashSet::new();
    let mut bodies = HashSet::new();
    let mut header_items = 0;
    let mut items = Vec::new();
    for page in pages {
        let Some(response) = &page.exchange.response else {
            continue;
        };
        if is_static_asset(page) {
            continue;
        }
        let mut ips = vane_core::derive_insertion_points(&page.exchange.request, ip_cfg);
        if !seen.insert(item_signature(page, &ips)) {
            continue;
        }
        // Single-page apps answer every route with the same document: without
        // parameters of its own, an identical page is the same endpoint.
        let request = &page.exchange.request;
        let bare = request.url.query().is_none() && request.parsed().body.is_empty();
        if bare && !bodies.insert((response.status(), response.body().to_vec())) {
            continue;
        }
        // Headers the request did not carry are handled by code shared across
        // the application (logging, statistics), so a sample of pages does.
        // Pages that talk about these headers read them, so all are tested.
        header_items += 1;
        if header_items > HEADER_SAMPLE && !shows_headers(response) {
            ips.retain(|ip| !is_added_header(ip));
        }
        let ip_failures = (0..ips.len()).map(|_| AtomicU32::new(0)).collect();
        items.push(Item {
            page,
            ips,
            ip_failures,
            abandoned: AtomicU32::new(0),
            budget,
        });
    }
    items
}

/// One check run: (item index, check index, insertion point index).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Unit {
    pub item: usize,
    pub check: usize,
    pub ip: Option<usize>,
}

/// A schedulable piece of audit work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Work {
    /// Host-scope check against the first page seen on a host.
    Host {
        page: usize,
        check: usize,
    },
    Item(Unit),
}

impl Work {
    /// Reporting order, independent of completion order.
    pub fn order(self) -> (bool, usize, usize, Option<usize>) {
        match self {
            Work::Host { page, check } => (false, page, check, None),
            Work::Item(u) => (true, u.item, u.check, u.ip),
        }
    }
}

/// Short name for a request, the same in every run over the same pages.
pub fn request_id(request: &Request) -> String {
    let mut text = request.url.as_str().as_bytes().to_vec();
    text.push(b'\n');
    text.extend_from_slice(request.raw());
    vane_core::hashes::md5_hex(&text)
}

/// Name under which finished `work` is remembered for a resumed scan.
///
/// `None` for work that has to be done again: stored payloads are looked for
/// at the end by the run that sent them, and callbacks reach only the listener
/// that was open at the time. `requests` are the [`request_id`]s of `items`.
pub fn work_key(
    work: Work,
    pages: &[CrawledPage],
    items: &[Item<'_>],
    requests: &[String],
    checks: &[&dyn ActiveCheck],
) -> Option<String> {
    let check = match work {
        Work::Host { check, .. } => checks[check],
        Work::Item(u) => checks[u.check],
    };
    if check.uses_oast() || check.phase() == Phase::S2 {
        return None;
    }
    let id = check.id();
    Some(match work {
        Work::Host { page, .. } => {
            let url = &pages[page].exchange.request.url;
            format!("host {id} {}", url.origin().ascii_serialization())
        }
        Work::Item(u) => {
            let point = u.ip.map(|k| &items[u.item].ips[k]);
            let point = point.map_or(String::new(), |ip| {
                format!("{}:{}:{}", ip.kind.as_str(), ip.range.start, ip.name)
            });
            format!("item {id} {} {point}", requests[u.item])
        }
    })
}

/// Work in progress: assigns each piece to the least busy session and knows
/// what has been running longest.
pub struct Tracker {
    running: Mutex<HashMap<Work, (usize, Instant)>>,
    sessions: usize,
}

/// Held while a piece of work runs, in session `session`.
pub struct Running<'a> {
    pub session: usize,
    work: Work,
    tracker: &'a Tracker,
}

impl Tracker {
    pub fn new(sessions: usize) -> Self {
        Self {
            running: Mutex::default(),
            sessions: sessions.max(1),
        }
    }

    pub fn start(&self, work: Work) -> Running<'_> {
        let mut running = self.running.lock().unwrap();
        let mut load = vec![0usize; self.sessions];
        for (session, _) in running.values() {
            load[*session] += 1;
        }
        let session = (0..self.sessions).min_by_key(|s| load[*s]).unwrap_or(0);
        running.insert(work, (session, Instant::now()));
        Running {
            session,
            work,
            tracker: self,
        }
    }

    pub fn slowest(&self) -> Option<(Work, Duration)> {
        let running = self.running.lock().unwrap();
        running
            .iter()
            .min_by_key(|(_, (_, since))| *since)
            .map(|(work, (_, since))| (*work, since.elapsed()))
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.tracker.running.lock().unwrap().remove(&self.work);
    }
}

/// Framing probes need the target to themselves: other traffic on the same
/// backend connection pool could be corrupted by, or be mistaken for, a desync.
pub fn runs_alone(check: &dyn ActiveCheck) -> bool {
    check.phase() == Phase::A5
}

/// Index of the first answered page of every scheme/host/port.
pub fn first_page_per_host(pages: &[CrawledPage]) -> Vec<usize> {
    let mut seen = HashSet::new();
    pages
        .iter()
        .enumerate()
        .filter(|(_, p)| p.exchange.response.is_some())
        .filter(|(_, p)| {
            let url = &p.exchange.request.url;
            seen.insert((
                url.scheme().to_string(),
                url.host_str().unwrap_or("").to_string(),
                url.port_or_known_default(),
            ))
        })
        .map(|(i, _)| i)
        .collect()
}

/// Whether `text` contains `word` on its own, not inside a longer word.
fn has_word(text: &str, word: &str) -> bool {
    let inside = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    text.match_indices(word).any(|(at, _)| {
        !inside(text[..at].chars().next_back()) && !inside(text[at + word.len()..].chars().next())
    })
}

/// Remove host checks for products the site shows no sign of. Returns how
/// many checks were removed.
pub async fn drop_irrelevant(
    hosts: &mut Vec<Work>,
    pages: &[CrawledPage],
    checks: &[&dyn ActiveCheck],
    http: &dyn AuditHttp,
) -> usize {
    let choosy = |work: &Work| matches!(work, Work::Host { check, .. } if !checks[*check].relevant(&|_| false));
    let mut starts: Vec<usize> = hosts
        .iter()
        .filter(|w| choosy(w))
        .filter_map(|w| match w {
            Work::Host { page, .. } => Some(*page),
            Work::Item(_) => None,
        })
        .collect();
    starts.dedup();
    let mut removed = HashSet::new();
    for start in starts {
        let root = &pages[start].exchange.request.url;
        let lower = |r: &Response| String::from_utf8_lossy(r.raw()).to_ascii_lowercase();
        let mut texts: Vec<String> = pages
            .iter()
            .filter(|p| p.exchange.request.url.origin() == root.origin())
            .filter_map(|p| p.exchange.response.as_ref())
            .map(lower)
            .collect();
        // The most common product may sit behind a front page that hides it.
        if let Ok(login) = root.join("/wp-login.php") {
            texts.extend(http.send(Request::get(login)).await.ok().map(|r| lower(&r)));
        }
        let known: Mutex<HashMap<String, bool>> = Mutex::default();
        let mentions = |word: &str| {
            *known
                .lock()
                .unwrap()
                .entry(word.to_string())
                .or_insert_with(|| texts.iter().any(|t| has_word(t, word)))
        };
        hosts.retain(|work| match work {
            Work::Host { page, check } if *page == start => {
                let keep = checks[*check].relevant(&mentions);
                if !keep {
                    removed.insert(*check);
                }
                keep
            }
            _ => true,
        });
    }
    removed.len()
}

/// Checks that find the most serious problems with the fewest requests.
const FIRST_CHECKS: &[&str] = &[
    "sqli.error",
    "xss.reflected",
    "cmdi.echo",
    "ssti.expression",
    "traversal.file",
    "xxe.inband",
    "redirect.open",
    "graphql.introspection",
];

/// Every check run the audit needs, breadth first: one check on all pages,
/// then the next. A slow page holds up only its own checks, and a scan that is
/// interrupted has looked everywhere for the worst problems.
pub fn build_units(items: &[Item<'_>], checks: &[&dyn ActiveCheck]) -> Vec<Unit> {
    let mut order: Vec<usize> = (0..checks.len()).collect();
    order.sort_by_key(|&ci| {
        FIRST_CHECKS
            .iter()
            .position(|id| *id == checks[ci].id())
            .unwrap_or(FIRST_CHECKS.len())
    });
    let mut units = Vec::new();
    for ci in order {
        for (ii, item) in items.iter().enumerate() {
            let unit = |ip| Unit {
                item: ii,
                check: ci,
                ip,
            };
            match checks[ci].scope() {
                CheckScope::Request => units.push(unit(None)),
                CheckScope::InsertionPoint => {
                    units.extend((0..item.ips.len()).map(|k| unit(Some(k))));
                }
                CheckScope::Host => {}
            }
        }
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use vane_core::http::{HttpExchange, ResponseMeta};

    fn page(url: &str, ct: &str) -> CrawledPage {
        let req = Request::get(url.parse().unwrap());
        let resp = Response::from_raw(
            Bytes::from(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\nx")),
            ResponseMeta::unmeasured(),
        );
        CrawledPage {
            exchange: HttpExchange::observed(req, resp),
            depth: 0,
        }
    }

    #[test]
    fn static_assets_and_repeated_shapes_are_skipped() {
        let pages = vec![
            page("http://t.test/app.js", "application/javascript"),
            page("http://t.test/logo.png", "image/png"),
            page("http://t.test/item?id=1", "text/html"),
            page("http://t.test/item?id=2", "text/html"),
            page("http://t.test/item?id=3&sort=asc", "text/html"),
            page("http://t.test/app.js?v=1", "application/javascript"),
        ];
        let cfg = InsertionPointConfig::default();
        let items = build_items(&pages, &cfg, FailureBudgetConfig::default());
        let urls: Vec<&str> = items
            .iter()
            .map(|i| i.page.exchange.request.url.as_str())
            .collect();
        assert_eq!(
            urls,
            vec![
                "http://t.test/item?id=1",
                "http://t.test/item?id=3&sort=asc",
                "http://t.test/app.js?v=1"
            ]
        );
    }

    #[test]
    fn failure_budget_abandons_points_then_item() {
        let pages = vec![page("http://t.test/x?a=1&b=2&c=3", "text/html")];
        let cfg = InsertionPointConfig {
            kinds: vec!["param_url".into()],
            ..Default::default()
        };
        let items = build_items(&pages, &cfg, FailureBudgetConfig::default());
        let item = &items[0];
        assert!(item.should_run(Some(0)));
        item.record(Some(0), 3, 3);
        assert!(item.should_run(Some(0)));
        item.record(Some(0), 3, 3);
        assert!(
            !item.should_run(Some(0)),
            "point abandoned after 2 failures"
        );
        assert!(item.should_run(Some(1)));
        item.record(Some(1), 2, 1); // partial failure resets
        item.record(Some(1), 1, 1);
        assert!(item.should_run(Some(1)));
        item.record(Some(1), 1, 1);
        assert!(!item.should_run(Some(2)), "item abandoned after 2 points");
        assert!(!item.should_run(None));
    }

    #[test]
    fn product_names_are_matched_as_whole_words() {
        assert!(has_word("x-powered-by: asp.net", "asp"));
        assert!(has_word("/wp-content/themes", "wp-content"));
        assert!(!has_word("every aspect of it", "asp"));
        assert!(!has_word("", "asp"));
    }

    #[test]
    fn numbers_and_uuids_name_records() {
        assert!(is_record_id(b"42"));
        assert!(is_record_id(b"0b5e2f5c-1d2a-4c3b-9a77-0123456789ab"));
        assert!(!is_record_id(b"v1"));
        assert!(!is_record_id(b"users"));
        assert!(!is_record_id(b""));
    }

    #[test]
    fn a_front_controller_serves_different_pages() {
        let cfg = InsertionPointConfig::default();
        let signature = |url: &str| {
            let page = page(url, "text/html");
            let ips = vane_core::derive::derive_insertion_points(&page.exchange.request, &cfg);
            item_signature(&page, &ips)
        };
        let base = "http://t.test/index.php";
        assert_ne!(
            signature(&format!("{base}?page=a&id=1")),
            signature(&format!("{base}?page=b&id=1"))
        );
        assert_eq!(
            signature(&format!("{base}?page=a")),
            signature(&format!("{base}?page=b"))
        );
        assert_eq!(
            signature(&format!("{base}?page=1&id=1")),
            signature(&format!("{base}?page=2&id=1")),
            "page numbers are not programs"
        );
    }

    #[test]
    fn breaker_trips_and_resets() {
        let b = Breaker::new(3);
        b.failure();
        b.failure();
        assert!(!b.tripped());
        b.success();
        b.failure();
        b.failure();
        b.failure();
        assert!(b.tripped());
        assert!(!Breaker::new(0).tripped());

        let slow = Breaker::new(1000);
        for _ in 0..SILENT_FAILURES {
            slow.failure();
        }
        assert!(!slow.tripped(), "a short pause is no reason to stop");
        *slow.silent_since.lock().unwrap() = Some(Instant::now() - SILENCE);
        assert!(slow.tripped());
        assert!(slow.reason().starts_with("no answer for 6"));
        slow.success();
        assert!(slow.tripped(), "tests were skipped meanwhile");
        assert!(slow.reason().starts_with("no answer for 6"));

        let slow = Breaker::new(1000);
        for _ in 0..LONG_SILENT_FAILURES {
            slow.failure();
        }
        *slow.silent_since.lock().unwrap() = Some(Instant::now() - SILENCE);
        assert!(!slow.tripped());
        *slow.silent_since.lock().unwrap() = Some(Instant::now() - LONG_SILENCE);
        assert!(slow.tripped());
    }

    /// Counts sends and tracks how many overlap.
    #[derive(Default)]
    struct SlowHttp {
        sent: AtomicU32,
        now: AtomicU32,
        peak: AtomicU32,
    }

    impl AuditHttp for SlowHttp {
        fn send<'b>(
            &'b self,
            _request: Request,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
            Box::pin(async move {
                self.sent.fetch_add(1, Ordering::SeqCst);
                let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(n, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                self.now.fetch_sub(1, Ordering::SeqCst);
                Ok(Response::from_raw(
                    Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\nx"),
                    ResponseMeta::unmeasured(),
                ))
            })
        }
    }

    fn get(url: &str) -> Request {
        Request::get(url.parse().unwrap())
    }

    #[tokio::test]
    async fn quiet_measurements_exclude_all_other_traffic() {
        let (net, breaker, lane) = (SlowHttp::default(), Breaker::new(0), Lane::new(1));
        let noise = CountingHttp::new(&net, &breaker, &lane);
        let timed = CountingHttp::new(&net, &breaker, &lane);
        let measure = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let quiet = timed.quiet().await;
            assert_eq!(
                net.now.load(Ordering::SeqCst),
                0,
                "in-flight traffic drained"
            );
            net.peak.store(0, Ordering::SeqCst);
            for _ in 0..3 {
                quiet.send(get("http://t.test/")).await.unwrap();
            }
            assert_eq!(net.peak.load(Ordering::SeqCst), 1, "measured alone");
        };
        let load = futures::future::join_all((0..8).map(|_| async {
            for _ in 0..4 {
                noise.send(get("http://t.test/")).await.unwrap();
            }
        }));
        tokio::time::timeout(
            Duration::from_secs(10),
            futures::future::join(measure, load),
        )
        .await
        .expect("no deadlock between measurement and load");
        assert_eq!(timed.sent(), 3);
    }

    /// Refuses connections until `up`, and always those to `/closed`.
    struct Restarting {
        up: Instant,
        refused: AtomicU32,
    }
    impl AuditHttp for Restarting {
        fn send<'b>(
            &'b self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
            Box::pin(async move {
                if Instant::now() < self.up || request.url.path() == "/closed" {
                    self.refused.fetch_add(1, Ordering::SeqCst);
                    anyhow::bail!(vane_http::SendError::Connect("refused".into()));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(Response::from_raw(
                    Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\nx"),
                    ResponseMeta::unmeasured(),
                ))
            })
        }
    }

    #[tokio::test]
    async fn a_short_outage_costs_no_tests() {
        let net = Restarting {
            up: Instant::now() + Duration::from_millis(1500),
            refused: AtomicU32::new(0),
        };
        let (breaker, lane) = (Breaker::new(5), Lane::new(1));
        let http = CountingHttp::new(&net, &breaker, &lane);
        let sends = (0..30).map(|_| http.send(get("http://t.test/")));
        let answers = futures::future::join_all(sends).await;
        assert!(answers.iter().all(|r| r.is_ok()));
        assert_eq!((http.sent(), http.failed()), (30, 0));
        assert!(!breaker.tripped() && !breaker.waiting());
        assert!(
            net.refused.load(Ordering::SeqCst) < 40,
            "one asks at a time"
        );

        // One closed address does not hold anything up while others answer.
        let busy = async {
            for _ in 0..100 {
                http.send(get("http://t.test/")).await.unwrap();
            }
        };
        let started = Instant::now();
        let closed = async {
            let result = http.send(get("http://t.test/closed")).await;
            assert!(result.is_err());
            assert!(started.elapsed() < Duration::from_secs(2));
        };
        futures::future::join(busy, closed).await;
        assert_eq!(http.failed(), 1);

        // Given up: what is still running ends at once.
        for _ in 0..5 {
            breaker.failure();
        }
        assert!(breaker.tripped());
        assert!(http.send(get("http://t.test/")).await.is_err());
    }

    #[tokio::test]
    async fn only_identical_first_requests_are_shared() {
        let (net, breaker, lane) = (SlowHttp::default(), Breaker::new(0), Lane::new(1));
        let first = FirstResponses::default();
        futures::future::join_all((0..10).map(|_| async {
            let http = CountingHttp::new(&net, &breaker, &lane).sharing_first(&first);
            http.send(get("http://t.test/")).await.unwrap();
            assert_eq!(http.sent(), 1);
        }))
        .await;
        assert_eq!(
            net.sent.load(Ordering::SeqCst),
            1,
            "ten checks, one request"
        );

        let http = CountingHttp::new(&net, &breaker, &lane).sharing_first(&first);
        http.send(get("http://t.test:81/")).await.unwrap();
        assert_eq!(
            net.sent.load(Ordering::SeqCst),
            2,
            "another port is another request"
        );
        http.send(get("http://t.test/")).await.unwrap();
        assert_eq!(
            net.sent.load(Ordering::SeqCst),
            3,
            "a second request is never shared"
        );
    }

    #[test]
    fn work_goes_to_the_least_busy_session() {
        let tracker = Tracker::new(2);
        let work = |check| Work::Host { page: 0, check };
        let a = tracker.start(work(0));
        let b = tracker.start(work(1));
        assert_ne!(a.session, b.session);
        let freed = b.session;
        drop(b);
        assert_eq!(tracker.start(work(2)).session, freed);
        assert_eq!(tracker.slowest().unwrap().0, work(0));
    }

    #[tokio::test]
    async fn a_hanging_request_does_not_block_a_confirmation() {
        let lane = Lane::new(3);
        assert_eq!((lane.work_sessions(), lane.quiet_session), (2, 2));
        let hanging = lane.enter().await;
        let started = Instant::now();
        let closed = lane.close().await;
        assert!(started.elapsed() < Duration::from_secs(4), "bounded wait");
        let blocked = tokio::time::timeout(Duration::from_millis(30), lane.enter()).await;
        assert!(blocked.is_err(), "new traffic waits");
        drop(closed);
        drop(lane.enter().await);
        drop(hanging);
        // A confirmation abandoned while waiting reopens the lane.
        let busy = lane.enter().await;
        let _ = tokio::time::timeout(Duration::from_millis(30), lane.close()).await;
        drop(lane.enter().await);
        drop(busy);
        // So does one abandoned while queued behind another.
        let first = lane.close().await;
        let queued = tokio::time::timeout(Duration::from_millis(30), lane.close()).await;
        assert!(queued.is_err());
        drop(first);
        tokio::time::timeout(Duration::from_secs(1), lane.enter())
            .await
            .expect("lane is open again");
    }

    #[test]
    fn identical_pages_and_shared_headers_are_not_audited_again() {
        let mut pages: Vec<CrawledPage> = (0..15)
            .map(|n| page(&format!("http://t.test/spa/{n}"), "text/html"))
            .collect();
        let cfg = InsertionPointConfig::default();
        let items = build_items(&pages, &cfg, FailureBudgetConfig::default());
        assert_eq!(items.len(), 1, "one document behind fifteen routes");

        for (n, p) in pages.iter_mut().enumerate() {
            let raw = format!("HTTP/1.1 200 OK\r\n\r\npage {n}");
            p.exchange.response = Some(Response::from_raw(
                Bytes::from(raw),
                ResponseMeta::unmeasured(),
            ));
        }
        let items = build_items(&pages, &cfg, FailureBudgetConfig::default());
        assert_eq!(items.len(), 15);
        let with_headers = items.iter().filter(|i| i.ips.iter().any(is_added_header));
        assert_eq!(with_headers.count(), HEADER_SAMPLE);

        let header = items[0].ips.iter().find(|ip| is_added_header(ip));
        let other = items[0].ips.iter().find(|ip| !is_added_header(ip));
        let proven = ProvenHeaders::default();
        proven.record(3, header);
        proven.record(3, other);
        assert!(proven.contains(3, header) && !proven.contains(4, header));
        assert!(!proven.contains(3, other), "parameters are always tested");
    }

    /// A server with a fixed page, a route that looks its segment up, and the
    /// same not-found page for everything else.
    struct RoutedHttp;
    impl AuditHttp for RoutedHttp {
        fn send<'b>(
            &'b self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
            let path = request.url.path().to_string();
            let body = match path.strip_prefix("/users/") {
                Some(name) => format!("no user called {name} in the database"),
                None => format!("404: the page {path} does not exist on this server"),
            };
            Box::pin(async move {
                Ok(Response::from_raw(
                    Bytes::from(format!("HTTP/1.1 404 Not Found\r\n\r\n{body}")),
                    ResponseMeta::unmeasured(),
                ))
            })
        }
    }

    #[tokio::test]
    async fn only_path_segments_the_server_reads_are_tested() {
        let mut pages: Vec<CrawledPage> = ["/", "/help/contact.html?a=1", "/users/bob?b=1"]
            .iter()
            .map(|p| page(&format!("http://t.test{p}"), "text/html"))
            .collect();
        for (n, p) in pages.iter_mut().enumerate() {
            let raw = format!("HTTP/1.1 200 OK\r\n\r\npage {n}");
            p.exchange.response = Some(Response::from_raw(
                Bytes::from(raw),
                ResponseMeta::unmeasured(),
            ));
        }
        let cfg = InsertionPointConfig {
            kinds: ["param_url", "url_path_filename", "url_path_folder"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        let mut items = build_items(&pages, &cfg, FailureBudgetConfig::default());
        let dropped = drop_fixed_path_points(&mut items, &RoutedHttp, 4).await;
        let names =
            |i: usize| -> Vec<&str> { items[i].ips.iter().map(|p| p.name.as_str()).collect() };
        assert_eq!(names(1), ["a"], "fixed folder and file name");
        assert_eq!(names(2), ["b", "(filename)"], "the user name is looked up");
        assert_eq!(dropped, 3);
        assert!(items[2].should_run(Some(1)));
    }
}
