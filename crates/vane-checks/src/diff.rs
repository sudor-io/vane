//! Response-diff engine for differential (boolean/inference) checks.
//!
//! Real pages are not byte-stable: CSRF tokens, timestamps, nonces, rotating
//! ads, and request ids change on every load. Comparing raw bytes therefore
//! misses every differential vulnerability on a dynamic page, and comparing
//! lengths produces false positives. This module compares responses the way a
//! mature scanner does:
//!
//! 1. A response is reduced to a [`Fingerprint`]: status plus a multiset of
//!    word tokens (alphanumeric runs) from the body.
//! 2. A [`Baseline`] is built from **several fresh loads** of the unmodified
//!    request. Every token whose count differs between those loads is
//!    *volatile* and ignored in all later comparisons.
//! 3. Tokens that come from the injected payloads themselves are ignored too,
//!    so a page that merely echoes the input never looks "different".
//! 4. [`Fingerprint::distance`] counts the remaining token differences; two
//!    responses are *equivalent* when that distance is zero (or within a tiny
//!    tolerance on very large pages) and *different* when it is materially
//!    above the baseline's own noise.

use std::collections::{HashMap, HashSet};

use vane_core::http::Response;

/// Status + token multiset of one response.
#[derive(Debug, Clone, PartialEq)]
pub struct Fingerprint {
    pub status: u16,
    tokens: HashMap<String, u32>,
    total: u32,
}

impl Fingerprint {
    pub fn of(resp: &Response) -> Self {
        Self::from_parts(resp.status(), resp.body())
    }

    pub fn from_parts(status: u16, body: &[u8]) -> Self {
        let mut tokens: HashMap<String, u32> = HashMap::new();
        let mut total = 0u32;
        for tok in tokenize(body) {
            *tokens.entry(tok).or_insert(0) += 1;
            total += 1;
        }
        Self {
            status,
            tokens,
            total,
        }
    }

    /// Number of token occurrences that differ between `self` and `other`,
    /// ignoring every token in `ignore`.
    pub fn distance(&self, other: &Fingerprint, ignore: &HashSet<String>) -> u32 {
        let mut d = 0u32;
        for (tok, &a) in &self.tokens {
            if ignore.contains(tok) || looks_dynamic(tok) {
                continue;
            }
            let b = other.tokens.get(tok).copied().unwrap_or(0);
            d += a.abs_diff(b);
        }
        for (tok, &b) in &other.tokens {
            if ignore.contains(tok) || self.tokens.contains_key(tok) || looks_dynamic(tok) {
                continue;
            }
            d += b;
        }
        d
    }

    /// Tokens whose counts differ between the two fingerprints.
    fn differing_tokens(&self, other: &Fingerprint) -> HashSet<String> {
        let mut out = HashSet::new();
        for (tok, &a) in &self.tokens {
            if other.tokens.get(tok).copied().unwrap_or(0) != a {
                out.insert(tok.clone());
            }
        }
        for tok in other.tokens.keys() {
            if !self.tokens.contains_key(tok) {
                out.insert(tok.clone());
            }
        }
        out
    }

    pub fn token_count(&self) -> u32 {
        self.total
    }
}

/// Tokens that are almost certainly per-request values rather than content:
/// long digit-bearing runs (timestamps, ids, nonces) and long hex/base64-like
/// runs (CSRF tokens, hashes, session ids). They are excluded from every
/// distance, so a fresh token on each load never reads as a difference.
pub fn looks_dynamic(tok: &str) -> bool {
    let len = tok.len();
    let digits = tok.bytes().filter(u8::is_ascii_digit).count();
    if digits > 0 && len >= 6 {
        return true;
    }
    if len >= 8 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    len >= 24
}

/// Lowercased alphanumeric runs. Pure punctuation/markup is ignored so that
/// entity-encoding differences (`&#39;` vs `'`) only contribute the entity's
/// alphanumerics, which are identical on both sides of a comparison.
pub fn tokenize(body: &[u8]) -> impl Iterator<Item = String> + '_ {
    body.split(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
        .filter(|t| !t.is_empty())
        .map(|t| String::from_utf8_lossy(t).to_ascii_lowercase())
}

/// Tokens contributed by an injected payload (and its URL/HTML-encoded
/// forms' alphanumerics, which are a subset of the same runs).
pub fn payload_tokens<'a>(payloads: impl IntoIterator<Item = &'a str>) -> HashSet<String> {
    let mut set = HashSet::new();
    for p in payloads {
        for t in tokenize(p.as_bytes()) {
            set.insert(t);
        }
    }
    set
}

/// A stable reference built from repeated loads of the unmodified request.
#[derive(Debug, Clone)]
pub struct Baseline {
    pub reference: Fingerprint,
    /// Tokens that changed between baseline loads (dynamic content).
    pub volatile: HashSet<String>,
    /// Largest raw token distance observed between baseline loads.
    pub noise: u32,
}

impl Baseline {
    /// Build from two or more fresh loads. Returns `None` when the loads do
    /// not agree on status (the endpoint is not stable enough to diff).
    pub fn from_samples(samples: &[Fingerprint]) -> Option<Self> {
        let first = samples.first()?;
        if samples.iter().any(|s| s.status != first.status) {
            return None;
        }
        let mut volatile = HashSet::new();
        for s in &samples[1..] {
            volatile.extend(first.differing_tokens(s));
        }
        // Noise is the raw churn between loads (before excluding volatile
        // tokens): a page whose counter/clock changes on every load will
        // also show a *new* value on the next load, which the volatile set
        // cannot know in advance.
        let empty = HashSet::new();
        let noise = samples[1..]
            .iter()
            .map(|s| first.distance(s, &empty))
            .max()
            .unwrap_or(0);
        Some(Self {
            reference: first.clone(),
            volatile,
            noise,
        })
    }

    /// Ignore set for comparisons: volatile tokens plus payload tokens.
    pub fn ignore_with(&self, extra: &HashSet<String>) -> HashSet<String> {
        let mut set = self.volatile.clone();
        set.extend(extra.iter().cloned());
        set
    }

    /// Tolerance for "equivalent": the baseline's own noise plus 0.2% of the
    /// page's tokens (large pages carry tiny incidental variation, such as a
    /// rendered "N ms" timer that happened to match twice).
    pub fn tolerance(&self) -> u32 {
        self.noise + self.reference.token_count() / 500
    }

    pub fn equivalent(&self, fp: &Fingerprint, ignore: &HashSet<String>) -> bool {
        fp.status == self.reference.status
            && self.reference.distance(fp, ignore) <= self.tolerance()
    }

    /// Materially different from the baseline: a different status, or a
    /// token distance clearly above noise (at least 3 tokens and at least 3×
    /// the tolerance). On a small page that never varies, one token is enough:
    /// `{"found": true}` and `{"found": false}` are opposite answers. Callers
    /// must reproduce the difference before reporting it.
    pub fn different(&self, fp: &Fingerprint, ignore: &HashSet<String>) -> bool {
        if fp.status != self.reference.status {
            return true;
        }
        let d = self.reference.distance(fp, ignore);
        if self.volatile.is_empty() && self.tolerance() == 0 {
            return d >= 1;
        }
        d >= 3 && d >= self.tolerance().saturating_mul(3).max(3)
    }
}

/// Alphanumeric residue of common encodings of quote/space/operator
/// characters (`&#39;`, `&quot;`, `%27`, `\x27`, `'`, …). Echoed
/// payloads leave these behind; callers add them to the ignore set.
pub fn encoding_residue() -> HashSet<String> {
    [
        "39", "34", "x27", "x22", "quot", "apos", "amp", "lt", "gt", "27", "22", "20", "3d",
        "u0027", "u0022", "x3d", "61", "nbsp", "2b", "u003d", "u0026", "26",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(body: &str) -> Fingerprint {
        Fingerprint::from_parts(200, body.as_bytes())
    }

    #[test]
    fn volatile_tokens_are_ignored() {
        let a = fp("<p>Item one</p><input name=csrf value=ab12cd34ef> generated 1700000001");
        let b = fp("<p>Item one</p><input name=csrf value=ff99aa00bb> generated 1700000002");
        let base = Baseline::from_samples(&[a, b]).unwrap();
        let probe = fp("<p>Item one</p><input name=csrf value=0011223344> generated 1700000003");
        // New random token values still differ from the reference; but the
        // reference token itself is volatile, and the new token is 1 token.
        let ignore = base.ignore_with(&HashSet::new());
        assert!(!base.different(&probe, &ignore));
        assert!(base.equivalent(&probe, &ignore));
    }

    #[test]
    fn removed_rows_are_different() {
        let rows = "<tr>alice admin</tr><tr>bob user</tr><tr>carol user</tr>";
        let a = fp(&format!("<table>{rows}</table> t=1"));
        let b = fp(&format!("<table>{rows}</table> t=2"));
        let base = Baseline::from_samples(&[a, b]).unwrap();
        let ignore = base.ignore_with(&HashSet::new());
        assert!(base.equivalent(&fp(&format!("<table>{rows}</table> t=9")), &ignore));
        assert!(base.different(&fp("<table></table> t=3"), &ignore));
    }

    #[test]
    fn one_word_decides_only_on_a_page_that_never_varies() {
        let yes = fp(r#"{ "isPresent": true}"#);
        let no = fp(r#"{ "isPresent": false}"#);
        let base = Baseline::from_samples(&[yes.clone(), yes]).unwrap();
        assert!(base.different(&no, &HashSet::new()));

        let varying =
            Baseline::from_samples(&[fp("present true ad cat"), fp("present true ad dog")])
                .unwrap();
        let ignore = varying.ignore_with(&HashSet::new());
        assert!(!varying.different(&fp("present true ad bird"), &ignore));
    }

    #[test]
    fn payload_echo_is_not_a_difference() {
        let a = fp("<h1>Results for 1</h1>");
        let base = Baseline::from_samples(&[a.clone(), a]).unwrap();
        let ignore = base.ignore_with(&payload_tokens(["1' AND 'q'='q", "1' AND 'q'='z"]));
        let t = fp("<h1>Results for 1&#39; AND &#39;q&#39;=&#39;q</h1>");
        let f = fp("<h1>Results for 1&#39; AND &#39;q&#39;=&#39;z</h1>");
        // `39` comes from the entity; it appears equally in both probes, but
        // not in the baseline: add the encoding residue to the ignore set the
        // way callers do (see `encoding_residue`).
        let mut ignore = ignore;
        ignore.extend(encoding_residue());
        assert!(base.equivalent(&t, &ignore));
        assert!(base.equivalent(&f, &ignore));
    }

    #[test]
    fn status_mismatch_is_unstable_baseline() {
        let a = Fingerprint::from_parts(200, b"ok");
        let b = Fingerprint::from_parts(500, b"ok");
        assert!(Baseline::from_samples(&[a, b]).is_none());
    }
}
