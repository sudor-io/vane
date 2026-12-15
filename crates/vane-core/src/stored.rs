//! Stored-payload registry for second-order detection.
//!
//! A first-order check observes its own response. A stored bug only shows up
//! when the injected value is later rendered somewhere else — so a check
//! *registers* the payload it sent, and the runner runs a revisit pass after
//! the active stage: re-fetch every crawled page and look for any registered
//! marker in an executable position.
//!
//! The registry is shared (`&StoredRegistry`) between the check that injects
//! and the runner that revisits. It carries the injection exchange so a
//! confirmed hit can cite both halves of the proof.

use crate::http::HttpExchange;
use std::sync::Mutex;

/// One payload injected in the hope it persists and detonates later.
#[derive(Debug, Clone)]
pub struct StoredProbe {
    /// Unique token embedded in the payload; the revisit greps for it.
    pub marker: String,
    /// Issue definition this probe reports as (e.g. stored XSS).
    pub issue_def_id: u32,
    /// URL and parameter the payload was injected into (the finding anchor).
    pub injection_url: String,
    pub parameter: String,
    /// Human-readable proof sentence carried into the finding.
    pub detail: String,
    /// True when the injection response already echoed the marker. Then a hit
    /// on the *same* URL is reflective, not stored, and must not be reported.
    pub reflected_at_injection: bool,
    /// The request/response that carried the injection (evidence half 1).
    pub injection: HttpExchange,
}

/// Thread-safe collection of probes awaiting the revisit pass.
#[derive(Default)]
pub struct StoredRegistry {
    probes: Mutex<Vec<StoredProbe>>,
}

impl StoredRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, probe: StoredProbe) {
        self.probes
            .lock()
            .expect("stored registry mutex poisoned")
            .push(probe);
    }

    pub fn probes(&self) -> Vec<StoredProbe> {
        self.probes
            .lock()
            .expect("stored registry mutex poisoned")
            .clone()
    }

    pub fn is_empty(&self) -> bool {
        self.probes
            .lock()
            .expect("stored registry mutex poisoned")
            .is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trips() {
        let reg = StoredRegistry::new();
        assert!(reg.is_empty());
        // A StoredProbe requires an exchange; build one with an unsent request.
        let url = url::Url::parse("http://t.test/guestbook").unwrap();
        let probe = StoredProbe {
            marker: "vaneStored0001".into(),
            issue_def_id: 1,
            injection_url: url.to_string(),
            parameter: "comment".into(),
            detail: "d".into(),
            reflected_at_injection: false,
            injection: HttpExchange::unsent(crate::http::Request::get(url)),
        };
        reg.register(probe);
        assert!(!reg.is_empty());
        assert_eq!(reg.probes().len(), 1);
        assert_eq!(reg.probes()[0].marker, "vaneStored0001");
    }
}
