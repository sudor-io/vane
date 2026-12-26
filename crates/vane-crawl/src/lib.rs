//! vane-crawl — frontier crawler and site map.
//!
//! Breadth-first, depth/time/page-capped, same-host scope. Discovers
//! `robots.txt` sitemaps, extracts links from HTML, and records every
//! exchange into a site map for the audit runner.

pub mod graphql;
pub mod js_calls;
pub mod links;
pub mod sitemap;

use futures::StreamExt;
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::ScanConfig;
use vane_http::{HttpStack, SendError, SendPolicy};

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
            let key = request_key(&page.exchange.request);
            map.seen.insert(key);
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

/// True when a redirect only corrected the spelling of the address, for
/// example by adding the slash of a directory.
fn same_resource(from: &url::Url, to: &url::Url) -> bool {
    from.query().unwrap_or("") == to.query().unwrap_or("")
        && from
            .path()
            .trim_end_matches('/')
            .eq_ignore_ascii_case(to.path().trim_end_matches('/'))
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
    /// Addresses found but not fetched because a page or time limit was hit.
    pub unvisited: usize,
}

#[derive(Clone)]
pub struct CrawlLimits {
    pub max_depth: usize,
    pub max_pages: usize,
    pub time_limit: Option<Duration>,
    pub scope: Scope,
}

impl CrawlLimits {
    pub fn from_config(cfg: &ScanConfig) -> Self {
        let active = cfg.selection.light_active
            || cfg.selection.medium_active
            || cfg.selection.intrusive_active;
        Self {
            max_depth: cfg.execution.crawl_max_depth,
            max_pages: cfg.execution.crawl_max_pages,
            time_limit: cfg.execution.crawl_time_limit,
            scope: Scope {
                // Submitting a form changes state on the target; a scan with
                // no active tier only observes.
                submit_forms: cfg.scope.submit_forms && active,
                passive: !active,
                ..Scope::from_config(&cfg.scope)
            },
        }
    }
}

/// Compiled crawl scope rules and discovery switches.
#[derive(Debug, Clone)]
pub struct Scope {
    include: Vec<regex::Regex>,
    exclude: Vec<regex::Regex>,
    avoid_logout: bool,
    avoid_destructive: bool,
    /// No active tier selected: only safe methods may be sent.
    passive: bool,
    pub submit_forms: bool,
    pub max_variants_per_path: usize,
    pub js_discovery: bool,
    pub concurrency: usize,
    form_values: std::collections::BTreeMap<String, String>,
}

/// Whether a URL path or button label ends the session.
pub fn looks_like_logout(text: &str) -> bool {
    logout_pattern().is_match(text)
}

impl Default for Scope {
    fn default() -> Self {
        Self::from_config(&vane_core::ScopeConfig::default())
    }
}

fn logout_pattern() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)(log[-_]?out|log[-_]?off|sign[-_]?out|sign[-_]?off|/exit\b|end[-_]?session|destroy[-_]?session)")
            .expect("static regex")
    })
}

/// Words that mark an action as destructive in a URL path or button label.
/// Matched as whole words (including the parts of `deleteEmails` and
/// `userRemove`), so `/removed-items` or `/cancellation-policy` pass.
fn destructive_pattern() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r"(?x)
              (?i:(?:^|[^a-z])(?:delete|remove|destroy|erase|purge|wipe|truncate|drop|deactivate|terminate|uninstall|unsubscribe|revoke|factory[-_\ ]?reset|close[-_\ ]?account))
                (?:$|[A-Z]|(?i:[^a-z]|account|user|all|item))
              | [a-z](?:Delete|Remove|Destroy|Erase|Purge|Wipe|Truncate|Drop)(?:$|[^a-z])",
        )
        .expect("static regex")
    })
}

/// Whether a URL path or button label names a destructive action.
pub fn looks_destructive(text: &str) -> bool {
    destructive_pattern().is_match(text)
}

impl Scope {
    /// Invalid patterns are ignored with a warning rather than failing the
    /// scan (validate configs up front with `vane presets` / preflight).
    pub fn from_config(cfg: &vane_core::ScopeConfig) -> Self {
        let compile = |pats: &[String]| -> Vec<regex::Regex> {
            pats.iter()
                .filter_map(|p| match regex::Regex::new(p) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        tracing::warn!("ignoring invalid scope pattern '{p}': {e}");
                        None
                    }
                })
                .collect()
        };
        Self {
            include: compile(&cfg.include),
            exclude: compile(&cfg.exclude),
            avoid_logout: cfg.avoid_logout,
            avoid_destructive: cfg.avoid_destructive,
            passive: false,
            submit_forms: cfg.submit_forms,
            max_variants_per_path: cfg.max_variants_per_path.max(1),
            js_discovery: cfg.js_discovery,
            concurrency: cfg.crawl_concurrency.max(1),
            form_values: cfg.form_values.clone(),
        }
    }

    /// Whether an API call found in JavaScript may be sent. Like submitting a
    /// form, creating something needs an active scan; changing or deleting
    /// existing records additionally needs `avoid_destructive = false`.
    fn allows_call(&self, call: &js_calls::ApiCall) -> bool {
        match call.method.as_str() {
            "GET" => true,
            "POST" => self.submit_forms,
            _ => self.submit_forms && !self.avoid_destructive,
        }
    }

    /// How to fill in forms, given the account's password.
    pub fn fill<'a>(&'a self, password: Option<&'a str>) -> links::Fill<'a> {
        links::Fill {
            password,
            values: Some(&self.form_values),
        }
    }

    pub fn avoids_destructive(&self) -> bool {
        self.avoid_destructive
    }

    /// Whether a request made by the scripts of a page may be sent: the rules
    /// for links, and for what scripts were found to call.
    pub fn allows_page_request(&self, request: &Request) -> bool {
        let safe = match request.parsed().method.to_ascii_uppercase().as_str() {
            "GET" | "HEAD" | "OPTIONS" => true,
            "POST" => self.submit_forms,
            _ => self.submit_forms && !self.avoid_destructive,
        };
        safe && self.allows(&request.url) && self.allows_operation(request)
    }

    /// Whether an imported API operation may be sent as a crawl seed.
    pub fn allows_operation(&self, request: &Request) -> bool {
        let method = request.parsed().method.to_ascii_uppercase();
        let safe = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
        if self.passive && !safe {
            return false;
        }
        !(self.avoid_destructive
            && !safe
            && (method == "DELETE" || looks_destructive(request.url.path())))
    }

    /// Whether `url` may be requested (origin checks happen separately).
    pub fn allows(&self, url: &url::Url) -> bool {
        let s = url.as_str();
        if !self.include.is_empty() && !self.include.iter().any(|r| r.is_match(s)) {
            return false;
        }
        if self.exclude.iter().any(|r| r.is_match(s)) {
            return false;
        }
        if self.avoid_logout && logout_pattern().is_match(url.path()) {
            return false;
        }
        if self.avoid_destructive && looks_destructive(url.path()) {
            return false;
        }
        true
    }
}

/// Two requests with the same key are the same page to the crawler.
pub fn request_key(request: &Request) -> String {
    let method = request.parsed().method.to_ascii_uppercase();
    let url = normalize(&request.url);
    match graphql::document(request) {
        Some(document) => format!("{method} {url} {document}"),
        // Forms that post different fields to one address are different.
        None if method != "GET" => format!("{method} {url} {}", field_names(request)),
        None => format!("{method} {url}"),
    }
}

/// Names of the fields in an urlencoded body.
fn field_names(request: &Request) -> String {
    let is_form = request
        .header("content-type")
        .is_some_and(|c| c.contains("x-www-form-urlencoded"));
    if !is_form {
        return String::new();
    }
    let names: std::collections::BTreeSet<String> = url::form_urlencoded::parse(request.body())
        .map(|(name, _)| name.into_owned())
        .collect();
    names.into_iter().collect::<Vec<_>>().join("&")
}

/// Run a bounded crawl from `start` under `limits`, using `stack` for all I/O.
/// Every fetch (including robots.txt seeding) flows through the scoped stack.
pub async fn crawl(
    start: url::Url,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    on_page: impl FnMut(&CrawledPage),
) -> CrawlResult {
    crawl_with_seeds(start, Vec::new(), stack, policy, limits, on_page).await
}

/// Like [`crawl`], but queues explicit seed requests (for example requests
/// generated from an OpenAPI spec) at depth 0. Each seed keeps its method,
/// target, headers, and body; same-origin scope, page/time limits, robots
/// seeding, link discovery, traffic politeness, and callbacks are shared with
/// URL-based crawling. Request dedup keys are `METHOD URL`, so a POST seed and
/// a GET page for the same URL are both fetched.
pub async fn crawl_with_seeds(
    start: url::Url,
    seeds: Vec<Request>,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    on_page: impl FnMut(&CrawledPage),
) -> CrawlResult {
    let fresh = SiteMap::default();
    crawl_from(start, seeds, fresh, stack, policy, limits, on_page).await
}

/// Go on with a finished crawl from newly found `requests`. The pages in
/// `sitemap` are kept, count towards the page limit, and are not fetched again.
pub async fn crawl_on(
    start: url::Url,
    requests: Vec<Request>,
    sitemap: SiteMap,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    on_page: impl FnMut(&CrawledPage),
) -> CrawlResult {
    crawl_from(start, requests, sitemap, stack, policy, limits, on_page).await
}

async fn crawl_from(
    start: url::Url,
    seeds: Vec<Request>,
    mut sitemap: SiteMap,
    stack: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    mut on_page: impl FnMut(&CrawledPage),
) -> CrawlResult {
    let continued = !sitemap.pages.is_empty();
    let started = Instant::now();
    let start_origin = start.host_str().map(|h| {
        (
            h.to_ascii_lowercase(),
            start.port_or_known_default().unwrap_or(80),
        )
    });
    let scope = &limits.scope;
    let mut errors = Vec::new();
    let mut queue: VecDeque<(Request, usize)> = VecDeque::new();
    // Keys queued or visited: a link discovered on many pages is queued once.
    let mut queued: HashSet<String> = sitemap.seen.clone();
    // Query-string variants seen per `METHOD path`.
    let mut variants: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut enqueue = |queue: &mut VecDeque<(Request, usize)>,
                       queued: &mut HashSet<String>,
                       request: Request,
                       depth: usize,
                       forced: bool| {
        let url = &request.url;
        if !same_origin(url, &start_origin) {
            return;
        }
        if !forced && !scope.allows(url) {
            return;
        }
        let key = request_key(&request);
        if !queued.insert(key) {
            return;
        }
        let shape = format!(
            "{} {} {}",
            request.parsed().method.to_ascii_uppercase(),
            url.path(),
            graphql::document(&request).unwrap_or_default()
        );
        let n = variants.entry(shape).or_insert(0);
        if *n >= scope.max_variants_per_path && !forced {
            return;
        }
        *n += 1;
        queue.push_back((request, depth));
    };
    if !continued {
        enqueue(
            &mut queue,
            &mut queued,
            Request::get(start.clone()),
            0,
            true,
        );
    }
    for seed in seeds {
        enqueue(&mut queue, &mut queued, seed, 0, !continued);
    }

    // Seed from robots.txt: declared sitemaps and Disallow/Allow paths (a
    // classic map of the parts of a site its owner did not want indexed).
    if let Some((host, _port)) = start_origin.as_ref().filter(|_| !continued) {
        if let Ok(robots) = start.join("/robots.txt") {
            if robots
                .host_str()
                .map(|h| h.eq_ignore_ascii_case(host))
                .unwrap_or(false)
            {
                if let Ok(resp) = stack.send(Request::get(robots.clone()), policy).await {
                    if resp.status() < 400 {
                        let body = String::from_utf8_lossy(resp.body()).to_string();
                        for loc in sitemap::sitemap_urls(&robots, &body) {
                            enqueue(&mut queue, &mut queued, Request::get(loc), 0, false);
                        }
                        for path in sitemap::robots_paths(&robots, &body) {
                            enqueue(&mut queue, &mut queued, Request::get(path), 1, false);
                        }
                    }
                }
            }
        }
    }

    // API descriptions at their usual addresses. Unlinked pages are only
    // guessed in active scans.
    if scope.js_discovery && scope.submit_forms && !continued {
        let guesses = API_DESCRIPTIONS
            .iter()
            .filter_map(|path| start.join(path).ok());
        let answers = futures::future::join_all(
            guesses
                .filter(|url| scope.allows(url))
                .map(|url| stack.send(Request::get(url), policy)),
        )
        .await;
        for response in answers.into_iter().flatten() {
            if response.status() == 200 {
                for operation in described_operations(&start, response.body(), scope) {
                    enqueue(&mut queue, &mut queued, operation, 0, false);
                }
            }
        }
    }

    // GraphQL services: the schema lists every operation.
    let mut schemas_read: HashSet<String> = HashSet::new();
    if scope.js_discovery && scope.submit_forms && !continued {
        let guesses: Vec<url::Url> = graphql::USUAL_PATHS
            .iter()
            .filter_map(|path| start.join(path).ok())
            .collect();
        let answers = futures::future::join_all(
            guesses
                .iter()
                .map(|url| graphql_operations(url, stack, policy, scope)),
        )
        .await;
        for (url, operations) in guesses.iter().zip(answers) {
            if !operations.is_empty() {
                schemas_read.insert(url.path().to_string());
            }
            for operation in operations {
                enqueue(&mut queue, &mut queued, operation, 0, false);
            }
        }
    }

    // Sliding window: a new request starts as soon as a slot is free, while
    // results are processed in request order so the site map stays
    // deterministic.
    let mut in_flight = futures::stream::FuturesOrdered::new();
    // Requests that failed, tried again once everything else is done: a slow
    // page can make a small server miss every request sent alongside it.
    let mut failed: VecDeque<(Request, usize)> = VecDeque::new();
    let mut retried: HashSet<String> = HashSet::new();
    loop {
        if queue.is_empty() && in_flight.is_empty() {
            queue.append(&mut failed);
        }
        let out_of_time = limits.time_limit.is_some_and(|l| started.elapsed() > l);
        while !out_of_time
            && in_flight.len() < scope.concurrency
            && sitemap.pages.len() + in_flight.len() < limits.max_pages
        {
            let Some((request, depth)) = queue.pop_front() else {
                break;
            };
            let key = request_key(&request);
            in_flight.push_back(async move {
                let (request, result) = send_accepted(request, stack, policy).await;
                (request, depth, key, result)
            });
        }
        let Some((request, depth, mut key, result)) = in_flight.next().await else {
            break;
        };
        {
            let mut url = request.url.clone();
            match result {
                Ok((response, address)) => {
                    // Links and forms are relative to the page that answered.
                    // Tests go to its address as well: probes do not follow
                    // redirects, so at the old one they would only meet the
                    // redirect.
                    let mut request = request;
                    let moved = normalize(&address) != normalize(&url)
                        && same_origin(&address, &start_origin)
                        && (depth == 0 || scope.allows(&address));
                    if moved {
                        let is_get = request.parsed().method.eq_ignore_ascii_case("GET");
                        let target = Request::get(address.clone());
                        if is_get && same_resource(&url, &address) {
                            sitemap.seen.insert(key);
                            key = request_key(&target);
                            queued.insert(key.clone());
                            if sitemap.visited(&key) {
                                continue;
                            }
                            request = target;
                        } else if !sitemap.visited(&request_key(&target)) {
                            // A redirecting script is an input of its own.
                            enqueue(&mut queue, &mut queued, target, depth, false);
                        }
                        url = address;
                    }
                    let content_type = response
                        .header("content-type")
                        .map(|c| c.to_ascii_lowercase())
                        .unwrap_or_default();
                    let is_html = content_type.contains("html");
                    let is_js = content_type.contains("javascript")
                        || url.path().ends_with(".js")
                        || url.path().ends_with(".mjs");
                    let is_sitemap =
                        content_type.contains("xml") && response.body_contains(b"<loc>");
                    let mut discovered: Vec<Request> = Vec::new();
                    // API calls carry the parameters worth testing: they go
                    // ahead of links, before the page budget runs out.
                    let mut calls: Vec<Request> = Vec::new();
                    let mut menus: Vec<Request> = Vec::new();
                    if scope.js_discovery && !is_html {
                        calls.extend(described_operations(&start, response.body(), scope));
                    }
                    if scope.js_discovery
                        && scope.submit_forms
                        && graphql::is_endpoint(&url)
                        && schemas_read.insert(url.path().to_string())
                    {
                        calls.extend(graphql_operations(&url, stack, policy, scope).await);
                    }
                    let mut read_script = |source: &str, discovered: &mut Vec<Request>| {
                        calls.extend(
                            js_calls::api_calls(&url, source)
                                .into_iter()
                                .filter(|call| scope.allows_call(call))
                                .map(js_calls::ApiCall::into_request),
                        );
                        discovered.extend(
                            links::js_endpoints(&url, source)
                                .into_iter()
                                .map(Request::get),
                        );
                    };
                    if is_html {
                        discovered.extend(
                            links::extract(&url, &response)
                                .into_iter()
                                .map(Request::get),
                        );
                        if scope.submit_forms {
                            discovered.extend(links::read_forms(
                                &url,
                                &response,
                                scope.avoid_destructive,
                                scope.fill(stack.account_password()),
                                &mut menus,
                            ));
                        }
                        if scope.js_discovery {
                            let body = String::from_utf8_lossy(response.body()).to_string();
                            for script in inline_scripts(&body) {
                                read_script(&script, &mut discovered);
                            }
                        }
                    } else if is_js && scope.js_discovery {
                        let body = String::from_utf8_lossy(response.body()).to_string();
                        read_script(&body, &mut discovered);
                    } else if is_sitemap {
                        discovered.extend(
                            sitemap::sitemap_locations(
                                &url,
                                &String::from_utf8_lossy(response.body()),
                            )
                            .into_iter()
                            .map(Request::get),
                        );
                    }
                    let page = CrawledPage {
                        exchange: HttpExchange::observed(request, response),
                        depth,
                    };
                    if depth < limits.max_depth {
                        let mut ahead = VecDeque::new();
                        for next in calls {
                            enqueue(&mut ahead, &mut queued, next, depth + 1, false);
                        }
                        ahead.append(&mut queue);
                        queue = ahead;
                        for next in discovered {
                            if !sitemap.visited(&request_key(&next)) {
                                enqueue(&mut queue, &mut queued, next, depth + 1, false);
                            }
                        }
                        for entry in menus {
                            let body = String::from_utf8_lossy(entry.body()).into_owned();
                            let key = format!("{} {body}", request_key(&entry));
                            if same_origin(&entry.url, &start_origin)
                                && scope.allows(&entry.url)
                                && queued.insert(key)
                            {
                                queue.push_back((entry, depth + 1));
                            }
                        }
                    }
                    // Another entry of a menu: only what it leads to is new.
                    let again = !page
                        .exchange
                        .request
                        .parsed()
                        .method
                        .eq_ignore_ascii_case("GET")
                        && sitemap.visited(&key);
                    if !again {
                        on_page(&page);
                        sitemap.record(key, page);
                    }
                }
                Err(_) if retried.insert(key.clone()) => failed.push_back((request, depth)),
                Err(e) => {
                    errors.push((normalize(&url), e.to_string()));
                    sitemap.record(
                        key,
                        CrawledPage {
                            exchange: HttpExchange::unsent(request),
                            depth,
                        },
                    );
                }
            }
        }
    }

    CrawlResult {
        sitemap,
        errors,
        unvisited: queue.len() + failed.len(),
    }
}

/// Send `request`. If the server refuses the values guessed for its fields,
/// send it with numbers there, and keep that version if it is accepted: probes
/// built on a request that is always refused reach no code of the page.
async fn send_accepted(
    request: Request,
    stack: &HttpStack,
    policy: &SendPolicy,
) -> (Request, Result<(Response, url::Url), SendError>) {
    let refused = |response: &Response| matches!(response.status(), 400 | 422);
    let mut result = stack.send_to(request.clone(), policy).await;
    // Some applications fail when two requests of a session overlap.
    if result.as_ref().is_ok_and(|(r, _)| r.status() == 500) {
        let second = stack.send_to(request.clone(), policy).await;
        if second.as_ref().is_ok_and(|(r, _)| r.status() != 500) {
            result = second;
        }
    }
    if result.as_ref().is_ok_and(|(response, _)| refused(response)) {
        if let Some(other) = links::with_numbers(&request) {
            let second = stack.send_to(other.clone(), policy).await;
            if second
                .as_ref()
                .is_ok_and(|(response, _)| !refused(response))
            {
                return (other, second);
            }
        }
    }
    (request, result)
}

/// The operations of the GraphQL service at `url`; none if there is no such
/// service or it keeps its schema to itself.
async fn graphql_operations(
    url: &url::Url,
    stack: &HttpStack,
    policy: &SendPolicy,
    scope: &Scope,
) -> Vec<Request> {
    if !scope.allows(url) {
        return Vec::new();
    }
    let Ok(response) = stack.send(graphql::introspection(url), policy).await else {
        return Vec::new();
    };
    graphql::operations(url, response.body(), |name| {
        !(scope.avoid_destructive && looks_destructive(name))
    })
}

const API_DESCRIPTIONS: &[&str] = &[
    "/openapi.json",
    "/api-json",
    "/swagger-json",
    "/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/swagger/v1/swagger.json",
];

/// Operations of an OpenAPI/Swagger description the site itself serves, if
/// `body` is one. The same limits apply as for calls found in scripts.
fn described_operations(start: &url::Url, body: &[u8], scope: &Scope) -> Vec<Request> {
    let head = String::from_utf8_lossy(&body[..body.len().min(4096)]);
    let head = head.trim_start();
    let described = if head.starts_with('{') {
        let has = |word: &[u8]| body.windows(word.len()).any(|w| w == word);
        (has(b"\"openapi\"") || has(b"\"swagger\"")) && has(b"\"paths\"")
    } else {
        head.lines()
            .any(|l| l.starts_with("openapi:") || l.starts_with("swagger:"))
    };
    if !described {
        return Vec::new();
    }
    match vane_api::import_openapi_str(&String::from_utf8_lossy(body), start) {
        Ok(operations) => operations
            .into_iter()
            .filter(|operation| {
                let method = operation.parsed().method.to_ascii_uppercase();
                let changes_records = matches!(method.as_str(), "PUT" | "PATCH" | "DELETE");
                scope.allows_operation(operation) && !(changes_records && scope.avoid_destructive)
            })
            .collect(),
        Err(e) => {
            tracing::debug!("ignoring an API description served by the site: {e:#}");
            Vec::new()
        }
    }
}

/// Text of inline `<script>` elements (no `src`).
fn inline_scripts(html: &str) -> Vec<String> {
    let doc = scraper::Html::parse_document(html);
    let sel = scraper::Selector::parse("script:not([src])").expect("static selector");
    doc.select(&sel)
        .map(|s| s.text().collect::<String>())
        .filter(|t| !t.trim().is_empty())
        .collect()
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

    #[test]
    fn a_corrected_address_is_the_same_resource() {
        let same = |a: &str, b: &str| same_resource(&a.parse().unwrap(), &b.parse().unwrap());
        assert!(same("http://t.test/Less-1", "http://t.test/Less-1/"));
        assert!(same("http://t.test/a?id=1", "http://t.test/a/?id=1"));
        assert!(!same("http://t.test/go?url=/x", "http://t.test/x"));
        assert!(!same("http://t.test/", "http://t.test/login"));
        assert!(!same("http://t.test/a?id=1", "http://t.test/a/"));
    }

    #[test]
    fn scope_rules_and_logout_avoidance() {
        let cfg = vane_core::ScopeConfig {
            include: vec![r"^http://t\.test/app/".into()],
            exclude: vec![r"/app/danger".into()],
            ..Default::default()
        };
        let scope = Scope::from_config(&cfg);
        let ok = |u: &str| scope.allows(&u.parse().unwrap());
        assert!(ok("http://t.test/app/home"));
        assert!(!ok("http://t.test/other"));
        assert!(!ok("http://t.test/app/danger/x"));
        assert!(!ok("http://t.test/app/logout"));
        assert!(!ok("http://t.test/app/Sign-Out"));
        assert!(ok("http://t.test/app/logging"));
    }

    #[test]
    fn destructive_actions_are_recognised_as_whole_words() {
        for t in [
            "/account/delete",
            "/users/7/remove",
            "Delete account",
            "/deleteUser",
            "/item_destroy",
            "/api/purge-all",
            "Unsubscribe",
            "/api/deleteEmails",
            "/userRemove?id=1",
        ] {
            assert!(looks_destructive(t), "{t}");
        }
        for t in [
            "/removed-items",
            "/undelete",
            "/dropdown",
            "/droplets",
            "/deleted",
            "/isDeletedItem",
            "/navDropdown",
            "Save",
            "/shop/cart",
        ] {
            assert!(!looks_destructive(t), "{t}");
        }
    }

    #[test]
    fn passive_scans_never_submit_forms() {
        let mut cfg = ScanConfig::default();
        cfg.selection.light_active = true;
        assert!(CrawlLimits::from_config(&cfg).scope.submit_forms);
        cfg.selection.light_active = false;
        cfg.selection.medium_active = false;
        cfg.selection.intrusive_active = false;
        assert!(!CrawlLimits::from_config(&cfg).scope.submit_forms);
    }

    #[test]
    fn api_descriptions_served_by_the_site_are_imported() {
        let start: url::Url = "http://t.test/".parse().unwrap();
        let spec = br#"{"openapi":"3.0.0","paths":{
            "/goto":{"get":{"parameters":[{"name":"url","in":"query","required":true,"schema":{"type":"string"}}],"responses":{}}},
            "/users":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}},"responses":{}}},
            "/users/{id}":{"delete":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}],"responses":{}}}}}"#;
        let methods = |submit_forms: bool, passive: bool| -> Vec<String> {
            let mut scope = Scope::from_config(&vane_core::ScopeConfig::default());
            scope.submit_forms = submit_forms;
            scope.passive = passive;
            let mut out: Vec<String> = described_operations(&start, spec, &scope)
                .iter()
                .map(|r| format!("{} {}", r.parsed().method, r.url.path()))
                .collect();
            out.sort();
            out
        };
        assert_eq!(methods(true, false), ["GET /goto", "POST /users"]);
        assert_eq!(methods(false, true), ["GET /goto"]);
        let scope = Scope::from_config(&vane_core::ScopeConfig::default());
        for other in [
            "{\"paths\":1}",
            "",
            "hello openapi: x",
            "{\"openapi\":\"3\",\"paths\":[",
        ] {
            assert!(described_operations(&start, other.as_bytes(), &scope).is_empty());
        }
    }
}
