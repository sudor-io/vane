//! Cookie jar for authenticated scans.
//!
//! The jar lives in the HTTP stack, never in a check: every request the stack
//! sends (crawler, passive, active, login) gets the matching cookies, and
//! every `Set-Cookie` response is stored. Checks cannot read credentials or
//! bypass the jar.
//!
//! Scope model follows the useful subset of RFC 6265: host-only vs `Domain`,
//! `Path`, `Secure`, and `Max-Age=0` deletion. Expiry timestamps are ignored
//! because a scan is a short-lived session: non-zero `Max-Age`/`Expires`
//! cookies live for the scan. Values are never printed in reports.

use std::collections::BTreeMap;

use url::Url;

#[derive(Debug, Clone)]
struct Cookie {
    name: String,
    value: String,
    /// Lowercase, no leading dot.
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
}

impl Cookie {
    fn matches(&self, host: &str, path: &str, secure: bool) -> bool {
        if self.secure && !secure {
            return false;
        }
        let domain_ok = if self.host_only {
            host == self.domain
        } else {
            domain_match(host, &self.domain)
        };
        domain_ok && path_match(path, &self.path)
    }
}

/// A per-scan cookie jar.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    /// Configured cookies without a domain (sent to every host).
    globals: BTreeMap<String, String>,
    cookies: Vec<Cookie>,
}

impl CookieJar {
    /// Set a domain-less cookie from config (`[session] cookies`).
    pub fn set_global(&mut self, name: &str, value: &str) {
        self.globals.insert(name.to_string(), value.to_string());
    }

    pub fn set_globals(&mut self, map: &BTreeMap<String, String>) {
        for (k, v) in map {
            self.set_global(k, v);
        }
    }

    /// Forget what the server set; configured cookies stay.
    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Build the `Cookie` header value for `url`, merging any cookie header the
    /// caller already set. Jar cookies win on name collision (the session is
    /// authoritative over caller-supplied defaults), except over the cookies
    /// named in `keep`, which carry a test payload.
    pub fn apply(
        &self,
        url: &Url,
        existing: Option<&str>,
        include_globals: bool,
        keep: &[String],
    ) -> Option<String> {
        let mut pairs: BTreeMap<String, String> = BTreeMap::new();
        let mut kept: Vec<(String, String)> = Vec::new();
        if let Some(header) = existing {
            for part in header.split(';') {
                if let Some((k, v)) = part.split_once('=') {
                    let k = k.trim();
                    if keep.iter().any(|name| name == k) {
                        kept.push((k.to_string(), v.trim().to_string()));
                    } else if !k.is_empty() {
                        pairs.insert(k.to_string(), v.trim().to_string());
                    }
                }
            }
        }
        if include_globals {
            pairs.extend(self.globals.clone());
        }

        if let (Some(host), path) = (url.host_str(), url.path()) {
            let host = host.to_ascii_lowercase();
            let path = if path.is_empty() { "/" } else { path };
            let secure = url.scheme() == "https";
            for cookie in &self.cookies {
                if cookie.matches(&host, path, secure) {
                    pairs.insert(cookie.name.clone(), cookie.value.clone());
                }
            }
        }

        pairs.extend(kept);
        if pairs.is_empty() {
            None
        } else {
            Some(
                pairs
                    .into_iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }

    /// Store one `Set-Cookie` header scoped to the request URL.
    pub fn store_set_cookie(&mut self, url: &Url, header: &str) {
        let Some(host) = url.host_str().map(|h| h.to_ascii_lowercase()) else {
            return;
        };
        let mut parts = header.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            return;
        };
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let value = value.trim();

        let mut domain = host.clone();
        let mut host_only = true;
        let mut path = default_path(url.path());
        let mut secure = false;
        let mut expired = false;

        for attr in parts {
            let (key, val) = attr.split_once('=').unwrap_or((attr, ""));
            match key.trim().to_ascii_lowercase().as_str() {
                "domain" => {
                    let d = val.trim().trim_start_matches('.').to_ascii_lowercase();
                    if !d.is_empty() {
                        domain = d;
                        host_only = false;
                    }
                }
                "path" => {
                    let p = val.trim();
                    if p.starts_with('/') {
                        path = p.to_string();
                    }
                }
                "secure" => secure = true,
                "max-age" if val.trim().parse::<i64>().map(|n| n <= 0).unwrap_or(false) => {
                    expired = true;
                }
                _ => {}
            }
        }

        // A server must not scope a cookie to an unrelated domain.
        if !domain_match(&host, &domain) {
            return;
        }

        if expired {
            self.cookies
                .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
            return;
        }

        let fresh = Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            host_only,
            path,
            secure,
        };
        match self
            .cookies
            .iter_mut()
            .find(|c| c.name == fresh.name && c.domain == fresh.domain && c.path == fresh.path)
        {
            Some(existing) => *existing = fresh,
            None => self.cookies.push(fresh),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.globals.is_empty()
    }

    pub fn len(&self) -> usize {
        self.cookies.len() + self.globals.len()
    }

    /// Cookie names currently held (for progress/diagnostics — never values).
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.globals.keys().cloned().collect();
        names.extend(self.cookies.iter().map(|c| c.name.clone()));
        names.sort();
        names.dedup();
        names
    }
}

fn domain_match(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn path_match(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

fn default_path(request_path: &str) -> String {
    if request_path.is_empty() || !request_path.starts_with('/') {
        return "/".into();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => request_path[..i].to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        s.parse().unwrap()
    }

    #[test]
    fn host_cookie_is_sent_only_to_its_host_and_path() {
        let mut jar = CookieJar::default();
        let login = url("http://app.test/login");
        jar.store_set_cookie(&login, "sid=abc; Path=/; HttpOnly");
        assert_eq!(
            jar.apply(&url("http://app.test/account"), None, true, &[])
                .as_deref(),
            Some("sid=abc")
        );
        assert_eq!(jar.apply(&url("http://other.test/"), None, true, &[]), None);
    }

    #[test]
    fn domain_cookie_reaches_subdomains() {
        let mut jar = CookieJar::default();
        jar.store_set_cookie(&url("http://app.test/"), "sid=abc; Domain=.test");
        assert_eq!(
            jar.apply(&url("http://api.app.test/x"), None, true, &[])
                .as_deref(),
            Some("sid=abc")
        );
        assert_eq!(
            jar.apply(&url("http://badexample.example/"), None, true, &[]),
            None
        );
    }

    #[test]
    fn path_scoping() {
        let mut jar = CookieJar::default();
        jar.store_set_cookie(&url("http://app.test/admin/login"), "a=1; Path=/admin");
        assert!(jar
            .apply(&url("http://app.test/admin/x"), None, true, &[])
            .is_some());
        assert!(jar
            .apply(&url("http://app.test/adminx"), None, true, &[])
            .is_none());
        assert!(jar
            .apply(&url("http://app.test/"), None, true, &[])
            .is_none());
    }

    #[test]
    fn max_age_zero_deletes() {
        let mut jar = CookieJar::default();
        jar.store_set_cookie(&url("http://app.test/"), "sid=abc; Path=/");
        jar.store_set_cookie(&url("http://app.test/"), "sid=; Path=/; Max-Age=0");
        assert!(jar
            .apply(&url("http://app.test/"), None, true, &[])
            .is_none());
    }

    #[test]
    fn secure_cookies_need_https() {
        let mut jar = CookieJar::default();
        jar.store_set_cookie(&url("http://app.test/"), "sid=abc; Secure");
        assert!(jar
            .apply(&url("http://app.test/"), None, true, &[])
            .is_none());
    }

    #[test]
    fn globals_and_existing_header_merge_with_jar_wins() {
        let mut jar = CookieJar::default();
        jar.set_global("theme", "dark");
        jar.store_set_cookie(&url("http://app.test/"), "sid=new");
        let merged = jar
            .apply(
                &url("http://app.test/"),
                Some("sid=old; lang=en"),
                true,
                &[],
            )
            .unwrap();
        let keep = ["sid".to_string()];
        let tested = jar.apply(&url("http://app.test/"), Some("sid=x'"), true, &keep);
        assert_eq!(tested.as_deref(), Some("sid=x'; theme=dark"));
        assert!(merged.contains("sid=new"), "{merged}");
        assert!(merged.contains("lang=en"), "{merged}");
        assert!(merged.contains("theme=dark"), "{merged}");
    }

    #[test]
    fn default_path_follows_rfc() {
        assert_eq!(default_path("/"), "/");
        assert_eq!(default_path("/login"), "/");
        assert_eq!(default_path("/a/b"), "/a");
        assert_eq!(default_path("relative"), "/");
    }
}
