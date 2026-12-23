//! Adaptive per-host concurrency gate.
//!
//! Scans run as fast as the target allows: up to `max` requests are in flight
//! per host, waiters are woken the moment a slot frees up, and the limit
//! adapts to the target. Overload signals (`429`, `503`, timeouts, transport
//! failures) lower it once per burst: by half, or by less when the target only
//! refuses the odd request. Successes grow it back towards `max`, slowly once
//! it reaches the level where the target last pushed back.
//!
//! Servers that limit the request *rate* refuse bursts even when few requests
//! are in flight, so once one has refused requests, new ones are spread evenly
//! over the time a response takes.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Growth is this much slower beyond the last known overload level.
const PROBE_FACTOR: f64 = 0.1;
/// Reduction when the target answers most requests and refuses a few.
const GENTLE_CUT: f64 = 0.85;

struct State {
    in_flight: usize,
    limit: f64,
    last_cut: Option<Instant>,
    /// Limit in force when the target last signalled overload.
    wall: f64,
    /// Successes since the last cut.
    answered: usize,
    /// The target has refused requests for coming too fast.
    refuses: bool,
    /// Typical response time.
    latency: Option<Duration>,
    /// Earliest start of the next request to a target that refuses bursts.
    next_start: Option<Instant>,
}

pub(crate) struct HostGate {
    max: usize,
    state: Mutex<State>,
    freed: Notify,
}

/// An in-flight slot. Dropping it (including when the send is cancelled)
/// frees the slot and wakes a waiter.
pub(crate) struct Permit {
    gate: Arc<HostGate>,
    acquired: Instant,
}

impl HostGate {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        let max = max.max(1);
        Arc::new(Self {
            max,
            state: Mutex::new(State {
                in_flight: 0,
                limit: max as f64,
                last_cut: None,
                wall: f64::INFINITY,
                answered: 0,
                refuses: false,
                latency: None,
                next_start: None,
            }),
            freed: Notify::new(),
        })
    }

    pub(crate) async fn acquire(self: &Arc<Self>) -> Permit {
        let mut permit = self.slot().await;
        if let Some(start) = self.next_start() {
            tokio::time::sleep_until(start.into()).await;
            permit.acquired = Instant::now();
        }
        permit
    }

    /// When the next request may start, if requests have to be spread out.
    fn next_start(&self) -> Option<Instant> {
        let mut st = self.state.lock().unwrap();
        let latency = st.latency.filter(|_| st.refuses)?;
        let now = Instant::now();
        let start = st.next_start.map_or(now, |t| t.max(now));
        // Never more than a second apart, whatever a slow page took.
        let gap = latency
            .min(Duration::from_secs(1))
            .div_f64(st.limit.max(1.0));
        st.next_start = Some(start + gap);
        Some(start)
    }

    async fn slot(self: &Arc<Self>) -> Permit {
        loop {
            // Register before checking, so a slot freed in between is seen.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            {
                let mut st = self.state.lock().unwrap();
                if st.in_flight < (st.limit as usize).max(1) {
                    st.in_flight += 1;
                    return Permit {
                        gate: Arc::clone(self),
                        acquired: Instant::now(),
                    };
                }
            }
            freed.await;
        }
    }

    pub(crate) fn limit(&self) -> usize {
        self.state.lock().unwrap().limit as usize
    }
}

impl Permit {
    /// The target answered normally.
    pub(crate) fn succeeded(self) {
        let mut st = self.gate.state.lock().unwrap();
        st.answered += 1;
        let took = self.acquired.elapsed();
        st.latency = Some(st.latency.map_or(took, |l| (l * 7 + took) / 8));
        if st.limit < self.gate.max as f64 {
            let step = if st.limit + 1.0 >= st.wall {
                PROBE_FACTOR
            } else {
                1.0
            };
            st.limit = (st.limit + step / st.limit).min(self.gate.max as f64);
        }
    }

    /// The target signalled overload. Requests that were already in flight at
    /// the last cut belong to the same burst and do not cut again; the first
    /// failure of a request started after it does.
    pub(crate) fn overloaded(self) {
        self.cut(false);
    }

    /// The target refused the request (`429`) without trouble serving others.
    pub(crate) fn refused(self) {
        self.cut(true);
    }

    fn cut(self, refused: bool) {
        let mut st = self.gate.state.lock().unwrap();
        st.refuses |= refused;
        if st.last_cut.is_none_or(|t| self.acquired > t) {
            let mostly_fine = refused && st.answered as f64 >= 4.0 * st.limit;
            let factor = if mostly_fine { GENTLE_CUT } else { 0.5 };
            st.wall = st.limit;
            st.limit = (st.limit * factor).max(1.0);
            st.last_cut = Some(Instant::now());
            st.answered = 0;
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.gate.state.lock().unwrap().in_flight -= 1;
        self.gate.freed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn never_exceeds_the_limit_and_serves_every_waiter() {
        let gate = HostGate::new(4);
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut tasks = Vec::new();
        for _ in 0..200 {
            let (gate, now, peak) = (gate.clone(), now.clone(), peak.clone());
            tasks.push(tokio::spawn(async move {
                let _permit = gate.acquire().await;
                let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(n, Ordering::SeqCst);
                tokio::task::yield_now().await;
                now.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for t in tasks {
            tokio::time::timeout(Duration::from_secs(5), t)
                .await
                .expect("no waiter is stranded")
                .unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn one_burst_halves_once_and_the_next_round_halves_again() {
        let gate = HostGate::new(32);
        for expected in [16, 8] {
            let mut burst = Vec::new();
            for _ in 0..gate.limit() {
                burst.push(gate.acquire().await);
            }
            for permit in burst {
                permit.overloaded();
            }
            assert_eq!(gate.limit(), expected);
        }
        // Recovers quickly to where it hurt, then probes carefully upwards.
        for _ in 0..200 {
            gate.acquire().await.succeeded();
        }
        assert!((14..=16).contains(&gate.limit()), "{}", gate.limit());
        for _ in 0..10_000 {
            gate.acquire().await.succeeded();
        }
        assert_eq!(gate.limit(), 32);
    }

    #[tokio::test]
    async fn occasional_refusals_cost_little_and_requests_are_spread_out() {
        let gate = HostGate::new(20);
        for _ in 0..80 {
            gate.acquire().await.succeeded();
        }
        gate.acquire().await.refused();
        assert_eq!(gate.limit(), 17);
        gate.acquire().await.refused();
        assert_eq!(gate.limit(), 8, "refused again right away");

        gate.state.lock().unwrap().latency = Some(Duration::from_millis(80));
        let started = Instant::now();
        let mut held = Vec::new();
        for _ in 0..5 {
            held.push(gate.acquire().await);
        }
        assert!(started.elapsed() >= Duration::from_millis(35));
    }

    #[tokio::test]
    async fn a_cancelled_holder_frees_its_slot() {
        let gate = HostGate::new(1);
        let held = gate.acquire().await;
        drop(held);
        tokio::time::timeout(Duration::from_secs(1), gate.acquire())
            .await
            .expect("slot was released");
    }
}
