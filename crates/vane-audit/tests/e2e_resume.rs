//! End-to-end scan resume: a store-backed scan that is cancelled leaves an
//! unfinished run with phase checkpoints; a second invocation with
//! `resume = true` continues from the checkpoints — rehydrating crawled pages
//! (no re-crawl), reloading passive findings, and finishing the active stage.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_audit::{run_resumable_scan, ResumableScanOutput};
use vane_core::{ScanConfig, Severity};
use vane_store::{Store, StoredFinding};

const XSS_REFLECTED: u32 = 2097920;

fn resp(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Fixture with one reflected-XSS page and a per-path request counter.
/// `robots.txt` requests are counted to prove crawl rehydration skips crawling.
struct Fixture {
    base: String,
    robots_requests: Arc<AtomicUsize>,
    all_requests: Arc<AtomicUsize>,
}

async fn fixture() -> Fixture {
    let robots_requests = Arc::new(AtomicUsize::new(0));
    let robots_srv = robots_requests.clone();
    let all_requests = Arc::new(AtomicUsize::new(0));
    let all_srv = all_requests.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let robots = robots_srv.clone();
            all_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    total += n;
                    if n == 0 || buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/");
                let q = target
                    .split_once('?')
                    .map(|(_, query)| query)
                    .unwrap_or("")
                    .split('&')
                    .filter_map(|kv| kv.split_once('='))
                    .find(|(k, _)| *k == "q")
                    .map(|(_, v)| percent_decode(v))
                    .unwrap_or_default();
                let out = match path {
                    "/robots.txt" => {
                        robots.fetch_add(1, Ordering::SeqCst);
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    "/" => resp("200 OK", "<html><a href='/vuln?q=hello'>vuln</a></html>"),
                    "/vuln" => resp("200 OK", &format!("<html><p>{q}</p></html>")),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Fixture {
        base: format!("http://{}:{}/", addr.ip(), addr.port()),
        robots_requests,
        all_requests,
    }
}

fn has_xss(findings: &[vane_core::Finding]) -> bool {
    findings
        .iter()
        .any(|f| f.issue_def_id == XSS_REFLECTED && f.url.path() == "/vuln")
}

fn xss_stored(findings: &[StoredFinding]) -> bool {
    findings
        .iter()
        .any(|f| f.issue_def_id == XSS_REFLECTED && f.url.contains("/vuln"))
}

#[tokio::test]
async fn resume_after_crawl_rehydrates_pages_and_finishes_the_scan() {
    let fx = fixture().await;
    let store = Store::open_in_memory().unwrap();

    // Cancel as soon as the crawl completes: run is persisted with crawl done
    // but neither passive nor active completed.
    let cancel = CancellationToken::new();
    let cancel_crawl = cancel.clone();
    let first = run_resumable_scan(
        fx.base.parse().unwrap(),
        ScanConfig::default(),
        &store,
        false,
        cancel,
        move |msg| {
            if msg.starts_with("crawl complete") {
                cancel_crawl.cancel();
            }
        },
    )
    .await;
    let first = first.expect("a stopped scan still reports what it found");
    assert!(first.recorded.is_none(), "the run must stay open");
    let reason = first.scan.incomplete.expect("the scan was stopped");
    assert!(reason.contains("left unfinished"), "{reason}");

    let unfinished = store
        .unfinished_run(&fx.base)
        .unwrap()
        .expect("unfinished run after cancel");
    assert!(store.phase_done(unfinished.id, "crawl").unwrap());
    assert!(!store.phase_done(unfinished.id, "passive").unwrap());
    assert!(!store.phase_done(unfinished.id, "active").unwrap());
    assert!(!store.crawl_pages(unfinished.id).unwrap().is_empty());

    let robots_before = fx.robots_requests.load(Ordering::SeqCst);
    assert_eq!(robots_before, 1, "first run should have crawled robots.txt");

    let progress: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let progress_log = progress.clone();
    let outcome: ResumableScanOutput = run_resumable_scan(
        fx.base.parse().unwrap(),
        ScanConfig::default(),
        &store,
        true,
        CancellationToken::new(),
        move |msg| progress_log.lock().unwrap().push(msg),
    )
    .await
    .unwrap();

    assert!(outcome.resumed, "must report the run was resumed");
    let recorded = outcome.recorded.as_ref().expect("the run must be recorded");
    assert_eq!(recorded.run.id, unfinished.id);
    assert!(recorded.run.finished_at.is_some());
    assert_eq!(recorded.delta.previous_run, None);
    assert!(
        has_xss(&outcome.scan.findings),
        "active stage after resume must find the planted XSS: {:?}",
        outcome
            .scan
            .findings
            .iter()
            .map(|f| (f.issue_def_id, f.url.path()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        fx.robots_requests.load(Ordering::SeqCst),
        robots_before,
        "resumed scan must rehydrate pages instead of re-crawling"
    );
    let log = progress.lock().unwrap().join("\n");
    assert!(
        log.contains("rehydrated"),
        "missing rehydrate message: {log}"
    );

    for phase in ["crawl", "passive", "active"] {
        assert!(store.phase_done(unfinished.id, phase).unwrap());
    }
    assert!(store.unfinished_run(&fx.base).unwrap().is_none());
}

#[tokio::test]
async fn resume_after_passive_reloads_findings_and_skips_passive() {
    let fx = fixture().await;
    let store = Store::open_in_memory().unwrap();

    // Cancel when the active stage starts: crawl and passive are complete and
    // persisted, active never ran.
    let cancel = CancellationToken::new();
    let cancel_active = cancel.clone();
    let first = run_resumable_scan(
        fx.base.parse().unwrap(),
        ScanConfig::default(),
        &store,
        false,
        cancel,
        move |msg| {
            if msg.starts_with("active audit") {
                cancel_active.cancel();
            }
        },
    )
    .await;
    let first = first.expect("a stopped scan still reports what it found");
    assert!(first.recorded.is_none(), "the run must stay open");
    let reason = first.scan.incomplete.expect("the scan was stopped");
    assert!(reason.contains("left unfinished"), "{reason}");

    let unfinished = store
        .unfinished_run(&fx.base)
        .unwrap()
        .expect("unfinished run after cancel");
    assert!(store.phase_done(unfinished.id, "crawl").unwrap());
    assert!(store.phase_done(unfinished.id, "passive").unwrap());
    assert!(!store.phase_done(unfinished.id, "active").unwrap());
    let passive_snapshot = store.run_findings(unfinished.id).unwrap();
    assert!(
        !passive_snapshot.is_empty(),
        "passive findings must be checkpointed"
    );
    assert!(!xss_stored(&passive_snapshot), "active never ran");

    let progress: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let progress_log = progress.clone();
    let outcome = run_resumable_scan(
        fx.base.parse().unwrap(),
        ScanConfig::default(),
        &store,
        true,
        CancellationToken::new(),
        move |msg| progress_log.lock().unwrap().push(msg),
    )
    .await
    .unwrap();

    assert!(outcome.resumed);
    let recorded = outcome.recorded.as_ref().expect("the run must be recorded");
    assert_eq!(recorded.run.id, unfinished.id);
    assert!(recorded.run.finished_at.is_some());
    let log = progress.lock().unwrap().join("\n");
    assert!(
        log.contains("completed passive stage") && log.contains("passive skipped"),
        "passive stage was not skipped/reloaded: {log}"
    );
    assert!(has_xss(&outcome.scan.findings));
    assert!(
        outcome
            .scan
            .findings
            .iter()
            .any(|f| matches!(f.severity, Severity::Info | Severity::Low)),
        "reloaded passive findings must survive into the final result"
    );
    assert!(store.phase_done(unfinished.id, "active").unwrap());
    assert!(store.unfinished_run(&fx.base).unwrap().is_none());
}

/// Stopped in the middle of the active audit, a scan goes on with the checks
/// that had not finished, and still reports everything.
#[tokio::test]
async fn resume_goes_on_in_the_middle_of_the_active_audit() {
    let fx = fixture().await;
    let store = Store::open_in_memory().unwrap();
    let cancel = CancellationToken::new();
    let (stop, seen) = (cancel.clone(), fx.all_requests.clone());
    tokio::spawn(async move {
        while seen.load(Ordering::SeqCst) < 300 {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        stop.cancel();
    });
    let first = run_resumable_scan(
        fx.base.parse().unwrap(),
        ScanConfig::default(),
        &store,
        false,
        cancel,
        |_| {},
    )
    .await;
    assert!(
        first.unwrap().recorded.is_none(),
        "the scan must be stopped before its end"
    );
    let unfinished = store.unfinished_run(&fx.base).unwrap().unwrap();
    let done = store.progress(unfinished.id).unwrap().len();
    assert!(done > 0, "finished checks must be remembered");

    let progress: Arc<Mutex<Vec<String>>> = Arc::default();
    let progress_log = progress.clone();
    let outcome = run_resumable_scan(
        fx.base.parse().unwrap(),
        ScanConfig::default(),
        &store,
        true,
        CancellationToken::new(),
        move |msg| progress_log.lock().unwrap().push(msg),
    )
    .await
    .unwrap();
    let log = progress.lock().unwrap().join("\n");
    assert!(
        log.contains(&format!(
            "{done} unit(s) of the active audit are already done"
        )),
        "{log}"
    );
    assert!(has_xss(&outcome.scan.findings));
    let recorded = outcome.recorded.as_ref().expect("the run must be recorded");
    assert!(xss_stored(&store.run_findings(recorded.run.id).unwrap()));
    assert!(store.progress(recorded.run.id).unwrap().is_empty());
}
