//! vane-crawl — frontier crawler and site map.
//!
//! Breadth-first, depth/time/page-capped, same-host scope. Discovers
//! `robots.txt` sitemaps, extracts links from HTML, and records every
//! exchange into a site map for the audit runner.

pub mod links;
pub mod sitemap;

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};
use vane_core::http::{HttpExchange, Request};
use vane_core::ScanConfig;
use vane_http::{HttpStack, SendPolicy};

/// A crawled page.
#[derive(Debug, Clone)]
pub struct CrawledPage {
    pub exchange: HttpExchange,
    pub depth: usize,
}

/// Accumulated site map for one scan.
#[derive(Debug, Default)]
pub struct SiteMap {
    pub pages: Vec<CrawledPage>,
    seen: HashSet<String>,
}

impl SiteMap {
    /// Rebuild a site map from archived pages (scan resume). Visited keys are
    /// restored from each page's URL.
    pub fn from_pages(pages: Vec<CrawledPage>) -> Self {
        let mut map = SiteMap::default();
        for page in pages {
            let norm = normalize(&page.exchange.request.url);
            map.seen.insert(norm);
            map.pages.push(page);
        }
        map
    }

    pub fn visited(&self, normalized: &str) -> bool {
        self.seen.contains(normalized)
    }

    fn record(&mut self, normalized: String, page: CrawledPage) {
        self.seen.insert(normalized);
        self.pages.push(page);
    }
}

/// Normalize a URL for dedup: drop the fragment only (query order is
/// semantically significant and must not be sorted away).
pub fn normalize(u: &url::Url) -> String {
    let mut out = u.clone();
    out.set_fragment(None);
    out.to_string()
}

fn same_origin(u: &url::Url, origin: &Option<(String, u16)>) -> bool {
    origin
        .as_ref()
        .and_then(|(host, port)| {
            u.host_str().map(|h| {
                h.eq_ignore_ascii_case(host) && u.port_or_known_default().unwrap_or(80) == *port
            })
        })
        .unwrap_or(false)
}

/// Crawl outcome.
pub struct CrawlResult {
    pub sitemap: SiteMap,
    /// Pages attempted but failed (transport errors) with reasons.
    pub errors: Vec<(String, String)>,
}

pub struct CrawlLimits {
    pub max_depth: usize,
    pub max_pages: usize,
    pub time_limit: Option<Duration>,
}

impl CrawlLimits {
    pub fn from_config(cfg: &ScanConfig) -> Self {
        Self {
            max_depth: cfg.execution.crawl_max_depth,
            max_pages: cfg.execution.crawl_max_pages,
            time_limit: cfg.execution.crawl_time_limit,
        }
    }
}

/// Run a bounded crawl from `start` under `limits`, using `stack` for all I/O.
/// Every fetch (including robots.txt seeding) flows through the scoped stack.
pub async fn crawl(
    start: url::Url,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    mut on_page: impl FnMut(&CrawledPage),
) -> CrawlResult {
    let started = Instant::now();
    let start_origin = start.host_str().map(|h| {
        (
            h.to_ascii_lowercase(),
            start.port_or_known_default().unwrap_or(80),
        )
    });
    let mut sitemap = SiteMap::default();
    let mut errors = Vec::new();
    let mut queue: VecDeque<(url::Url, usize)> = VecDeque::new();
    queue.push_back((start.clone(), 0));

    // Seed from robots.txt sitemap declarations (same origin only).
    if let Some((host, _port)) = &start_origin {
        if let Ok(robots) = start.join("/robots.txt") {
            if robots
                .host_str()
                .map(|h| h.eq_ignore_ascii_case(host))
                .unwrap_or(false)
            {
                if let Ok(resp) = stack.send(Request::get(robots.clone()), policy).await {
                    let body = String::from_utf8_lossy(resp.body()).to_string();
                    for loc in sitemap::sitemap_urls(&robots, &body) {
                        if same_origin(&loc, &start_origin) {
                            queue.push_back((loc, 0));
                        }
                    }
                }
            }
        }
    }

    while let Some((url, depth)) = queue.pop_front() {
        if sitemap.pages.len() >= limits.max_pages {
            break;
        }
        if limits.time_limit.is_some_and(|l| started.elapsed() > l) {
            break;
        }
        let norm = normalize(&url);
        if sitemap.visited(&norm) {
            continue;
        }
        // Same-origin scope enforcement (host + port).
        if !same_origin(&url, &start_origin) {
            continue;
        }

        let request = Request::get(url.clone());
        match stack.send(request.clone(), policy).await {
            Ok(response) => {
                let content_type = response
                    .header("content-type")
                    .map(|c| c.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_html = content_type.contains("html");
                let is_sitemap = content_type.contains("xml") && response.body_contains(b"<loc>");
                let discovered = if is_html {
                    links::extract(&url, &response)
                } else if is_sitemap {
                    sitemap::sitemap_locations(&url, &String::from_utf8_lossy(response.body()))
                } else {
                    Vec::new()
                };
                let page = CrawledPage {
                    exchange: HttpExchange::observed(request, response),
                    depth,
                };
                for link in discovered {
                    let next_norm = normalize(&link);
                    if depth < limits.max_depth && !sitemap.visited(&next_norm) {
                        queue.push_back((link, depth + 1));
                    }
                }
                on_page(&page);
                sitemap.record(norm, page);
            }
            Err(e) => {
                errors.push((norm.clone(), e.to_string()));
                sitemap.record(
                    norm,
                    CrawledPage {
                        exchange: HttpExchange::unsent(request),
                        depth,
                    },
                );
            }
        }
    }

    CrawlResult { sitemap, errors }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_drops_fragment_only() {
        let a: url::Url = "http://t.test/x?y=1#frag".parse().unwrap();
        let b: url::Url = "http://t.test/x?y=1".parse().unwrap();
        assert_eq!(normalize(&a), normalize(&b));
        let c: url::Url = "http://t.test/x?b=2&a=1".parse().unwrap();
        assert_ne!(normalize(&c), normalize(&b), "query order is significant");
    }
}
