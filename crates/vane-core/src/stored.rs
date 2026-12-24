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
    pages: Vec<url::Url>,
}

/// Pages looked at right after a value was stored.
const NEAR: usize = 4;

impl StoredRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// `pages` are the known pages that may show stored values.
    pub fn with_pages(pages: Vec<url::Url>) -> Self {
        Self {
            pages,
            ..Self::default()
        }
    }

    /// Pages in the same folder as `url`: the ones most likely to show what a
    /// form there has saved.
    pub fn near(&self, url: &url::Url) -> Vec<url::Url> {
        let folder = |u: &url::Url| {
            let path = u.path();
            path[..path.rfind('/').map_or(0, |i| i + 1)].to_string()
        };
        let mut out: Vec<url::Url> = Vec::new();
        for page in &self.pages {
            if page.origin() == url.origin() && folder(page) == folder(url) && !out.contains(page) {
                out.push(page.clone());
            }
        }
        // The form's own page first.
        out.sort_by_key(|page| page.path() != url.path());
        out.truncate(NEAR);
        out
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
        let urls = ["/a/show", "/b/other", "/a/edit"].map(|p| format!("http://t.test{p}"));
        let pages = urls.iter().map(|u| u.parse().unwrap()).collect();
        let reg = StoredRegistry::with_pages(pages);
        let near = reg.near(&"http://t.test/a/edit?x=1".parse().unwrap());
        assert_eq!(near.len(), 2);
        assert_eq!(near[0].path(), "/a/edit");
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
