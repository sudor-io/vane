//! Addresses that fail when requests overlap.
//!
//! Some applications answer each request well but fail when two arrive at the
//! same time: they lock the user's record, or write to a database that takes
//! one writer. A scan sends many requests at once, gets an error page for most
//! of them, and sees nothing of what the probe did. A failed request is
//! therefore sent once more. Where that helps too often to be chance, the
//! address is tested one request at a time from then on, and if that is not
//! enough, everything in its folder is.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;
use vane_core::Response;

/// Failures in a row that failed again when repeated: these come from the
/// probes, and are not repeated any more.
const REPEATS: u32 = 16;
/// Repeated requests that were answered well, before it counts as a pattern …
const RECOVERED: u32 = 2;
/// … and one in how many answers they have to be at least. A server that fails
/// now and then does so whether requests overlap or not.
const ONE_IN: u32 = 20;
/// How long a repeated request waits for the others of the place to finish. A
/// hanging one must not hold up everything.
const DRAIN: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Place {
    answers: AtomicU32,
    recovered: AtomicU32,
    repeated_in_vain: AtomicU32,
    one_at_a_time: AtomicBool,
    turn: Arc<tokio::sync::Mutex<()>>,
    /// Shared by requests under way; a repeated one has it for itself.
    room: tokio::sync::RwLock<()>,
}

impl Place {
    fn one_at_a_time(&self) -> bool {
        self.one_at_a_time.load(Ordering::Relaxed)
    }

    fn worth_repeating(&self) -> bool {
        !self.one_at_a_time() && self.repeated_in_vain.load(Ordering::Relaxed) < REPEATS
    }

    fn repeated(&self, recovered: bool) {
        if !recovered {
            self.repeated_in_vain.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.repeated_in_vain.store(0, Ordering::Relaxed);
        let recovered = self.recovered.fetch_add(1, Ordering::Relaxed) + 1;
        if recovered >= RECOVERED
            && recovered.saturating_mul(ONE_IN) >= self.answers.load(Ordering::Relaxed)
        {
            self.one_at_a_time.store(true, Ordering::Relaxed);
        }
    }
}

/// What is known about all addresses of a scan.
#[derive(Default)]
pub struct Overlap {
    places: Mutex<HashMap<String, Arc<Place>>>,
}

/// One address, for the requests of one unit of work.
pub struct Address {
    page: Arc<Place>,
    folder: Arc<Place>,
}

impl Overlap {
    /// The address of the page under test. Probes may change the path.
    pub fn at(&self, url: &url::Url) -> Address {
        let page = &url[..url::Position::AfterPath];
        let folder = &page[..page.rfind('/').map_or(page.len(), |i| i + 1)];
        let mut places = self.places.lock().unwrap();
        let mut place = |kind: &str, name: &str| {
            let key = format!("{kind} {name}");
            Arc::clone(places.entry(key).or_default())
        };
        Address {
            page: place("page", page),
            folder: place("folder", folder),
        }
    }

    /// Number of pages and folders tested one request at a time.
    pub fn affected(&self) -> usize {
        let places = self.places.lock().unwrap();
        places.values().filter(|p| p.one_at_a_time()).count()
    }
}

/// Statuses of an application that tripped over another request.
fn failed(result: &anyhow::Result<Response>) -> bool {
    result
        .as_ref()
        .is_ok_and(|response| matches!(response.status(), 409 | 500))
}

impl Address {
    /// Wait for this request's turn, if the address needs that.
    pub async fn turn(&self) -> Option<OwnedMutexGuard<()>> {
        let place = [&self.folder, &self.page]
            .into_iter()
            .find(|p| p.one_at_a_time())?;
        Some(Arc::clone(&place.turn).lock_owned().await)
    }

    /// Send, and once more if the application failed for reasons that may have
    /// nothing to do with the request.
    pub async fn send<F>(&self, send: impl Fn() -> F) -> anyhow::Result<Response>
    where
        F: Future<Output = anyhow::Result<Response>>,
    {
        // Once the page is settled, or repeating there did not help: it may be
        // the other pages of the folder that get in the way.
        let place = match self.page.worth_repeating() {
            true => &self.page,
            false => &self.folder,
        };
        let result = {
            let _folder = self.folder.room.read().await;
            let _page = self.page.room.read().await;
            send().await
        };
        place.answers.fetch_add(1, Ordering::Relaxed);
        if !failed(&result) || !place.worth_repeating() {
            return result;
        }
        let _alone = tokio::time::timeout(DRAIN, place.room.write()).await;
        let second = send().await;
        if second.is_err() {
            return result;
        }
        place.repeated(!failed(&second));
        second
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::http::ResponseMeta;

    fn answer(status: u16) -> anyhow::Result<Response> {
        let raw = format!("HTTP/1.1 {status} X\r\n\r\nx");
        Ok(Response::from_raw(raw.into(), ResponseMeta::unmeasured()))
    }

    /// Fails every request that arrives while another one is under way.
    #[derive(Default)]
    struct Fragile {
        now: AtomicU32,
        sent: AtomicU32,
    }

    impl Fragile {
        async fn answer(&self) -> anyhow::Result<Response> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            let others = self.now.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(2)).await;
            self.now.fetch_sub(1, Ordering::SeqCst);
            answer(if others > 0 { 500 } else { 200 })
        }
    }

    async fn failures(server: &Fragile, overlap: &Overlap, pages: &[&str]) -> usize {
        let one = |i: usize| async move {
            let url = pages[i % pages.len()].parse().unwrap();
            let address = overlap.at(&url);
            let mut failures = 0;
            for _ in 0..40 {
                let _turn = address.turn().await;
                failures += usize::from(failed(&address.send(|| server.answer()).await));
            }
            failures
        };
        let all = futures::future::join_all((0..8).map(one)).await;
        all.into_iter().sum()
    }

    #[tokio::test]
    async fn overlapping_requests_that_fail_are_sent_one_at_a_time() {
        let (server, overlap) = (Fragile::default(), Overlap::default());
        let failed = failures(&server, &overlap, &["http://t.test/a/b"]).await;
        assert!(failed < 32, "{failed} of 320");
        assert_eq!(overlap.affected(), 1);

        // Pages that get in each other's way.
        let (server, overlap) = (Fragile::default(), Overlap::default());
        let pages = ["http://t.test/a/b", "http://t.test/a/c"];
        let failed = failures(&server, &overlap, &pages).await;
        assert!(failed < 64, "{failed} of 320");
    }

    #[tokio::test]
    async fn errors_caused_by_the_probe_are_not_repeated_for_ever() {
        let overlap = Overlap::default();
        let address = overlap.at(&"http://t.test/a".parse().unwrap());
        let sent = AtomicU32::new(0);
        for _ in 0..100 {
            let send = || async {
                sent.fetch_add(1, Ordering::SeqCst);
                answer(500)
            };
            assert_eq!(address.send(send).await.unwrap().status(), 500);
        }
        assert_eq!(sent.load(Ordering::SeqCst), 100 + 2 * REPEATS);
        assert_eq!(overlap.affected(), 0);
    }

    #[tokio::test]
    async fn a_rare_failure_does_not_slow_the_page_down() {
        let overlap = Overlap::default();
        let address = overlap.at(&"http://t.test/a".parse().unwrap());
        let sent = AtomicU32::new(0);
        for _ in 0..1000 {
            let send = || async {
                let n = sent.fetch_add(1, Ordering::SeqCst);
                answer(if n % 100 == 99 { 500 } else { 200 })
            };
            assert_eq!(address.send(send).await.unwrap().status(), 200);
        }
        assert_eq!(overlap.affected(), 0);
    }
}
