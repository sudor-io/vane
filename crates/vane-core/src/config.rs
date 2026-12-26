//! Layered scan configuration.
//!
//! Two axes, mirroring the researched design:
//! - **selection** (`SelectionConfig`): what runs — the tier flags that gate phases.
//! - **execution** (`ExecutionConfig`): how it runs — speed, accuracy, redirects,
//!   throttling, failure budgets, insertion-point derivation knobs.
//!
//! Configs merge layeredly (defaults ⊕ preset ⊕ user): every field is
//! `#[serde(default)]`, so presets are thin diffs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
#[derive(Default)]
pub struct ScanConfig {
    pub selection: SelectionConfig,
    pub execution: ExecutionConfig,
    pub insertion_points: InsertionPointConfig,
    pub failure_budget: FailureBudgetConfig,
    pub oast: OastConfig,
    pub session: SessionConfig,
    pub tls: TlsConfig,
    pub http: HttpConfig,
    pub proxy: ProxyConfig,
    pub rewrite: RewriteConfig,
    pub api: ApiConfig,
    pub scope: ScopeConfig,
    pub browser: BrowserConfig,
    pub access_control: AccessControlConfig,
}

/// A second account, to test whether it can read the first one's pages.
/// The test runs when any credential is set, and only sends GET requests
/// unless `test_changes` is on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AccessControlConfig {
    /// Logs in the way `[session]` describes.
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    /// Session cookies, instead of a login.
    pub cookies: BTreeMap<String, String>,
    /// Headers that identify the account, such as `Authorization`.
    pub headers: BTreeMap<String, String>,
    /// Pages of the first account tested at most.
    pub max_pages: usize,
    /// Also test whether the second account can change the first one's
    /// records. Values are overwritten and then put back.
    pub test_changes: bool,
}

impl Default for AccessControlConfig {
    fn default() -> Self {
        Self {
            username: None,
            password: None,
            totp_secret: None,
            cookies: BTreeMap::new(),
            headers: BTreeMap::new(),
            max_pages: 200,
            test_changes: false,
        }
    }
}

impl AccessControlConfig {
    pub fn is_configured(&self) -> bool {
        self.username.is_some() || !self.cookies.is_empty() || !self.headers.is_empty()
    }
}

/// Optional discovery with an installed Chrome or Chromium.
///
/// Off by default: a browser needs several hundred megabytes of memory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BrowserConfig {
    pub enabled: bool,
    /// Browser executable. Default: the first one found in the usual places.
    pub path: Option<String>,
    /// Pages opened at most.
    pub max_pages: usize,
    /// Pages open at the same time.
    pub tabs: usize,
    /// Longest time spent waiting for one page to settle.
    pub page_timeout_ms: u64,
    /// The browser is closed when it uses more than this (Linux). 0: no limit.
    pub memory_limit_mb: usize,
    /// Other hosts pages may load scripts and data from, such as a CDN the
    /// application needs. Everything else off the target stays blocked.
    pub allow_hosts: Vec<String>,
    /// Local storage entries set before pages run. `{token}` stands for the
    /// token captured at login.
    pub local_storage: BTreeMap<String, String>,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            max_pages: 30,
            tabs: 2,
            page_timeout_ms: 10_000,
            memory_limit_mb: 1500,
            allow_hosts: Vec::new(),
            local_storage: BTreeMap::new(),
        }
    }
}

/// Crawl scope and discovery behaviour.
///
/// `include` / `exclude` are regexes matched against the full URL. When
/// `include` is non-empty a URL must match at least one pattern; any
/// `exclude` match removes it. The start URL is always fetched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ScopeConfig {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Never request URLs that look like logout / sign-out endpoints, which
    /// would destroy the authenticated session mid-scan.
    pub avoid_logout: bool,
    /// Never request links or submit forms that look destructive (delete,
    /// remove, deactivate, unsubscribe, …), judged by URL path and the label
    /// of the button that would be pressed.
    pub avoid_destructive: bool,
    /// Submit discovered HTML forms with type-appropriate values so POST
    /// endpoints and their parameters are discovered and audited. Only
    /// applies when an active tier is selected: passive scans never submit.
    pub submit_forms: bool,
    /// Send only what reads: no forms, no `POST`, `PUT`, `PATCH` or `DELETE`
    /// calls from scripts, API descriptions or imported files, and no GraphQL
    /// mutations. GraphQL queries are sent, although they use `POST`.
    pub read_only: bool,
    /// Look for API descriptions and GraphQL services at their usual
    /// addresses. Active scans only.
    pub find_apis: bool,
    /// Maximum distinct query-string variants crawled per method + path
    /// (calendars, pagination, faceted search otherwise exhaust the budget).
    pub max_variants_per_path: usize,
    /// Extract endpoint paths from JavaScript (files and inline scripts).
    pub js_discovery: bool,
    /// Look for parameters that pages accept but nothing on the site
    /// mentions, by trying common names. Active scans only.
    pub guess_parameters: bool,
    /// Concurrent crawl requests in flight.
    pub crawl_concurrency: usize,
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            avoid_logout: true,
            avoid_destructive: true,
            submit_forms: true,
            read_only: false,
            find_apis: true,
            max_variants_per_path: 20,
            js_discovery: true,
            guess_parameters: true,
            crawl_concurrency: 20,
        }
    }
}

/// API description import settings.
///
/// Each file named here is turned into seed requests before crawling, and
/// their responses are audited like any other page. Requests always go to the
/// scan target. Cookies and `Authorization` headers in the files are left
/// out: the scan's own session is used.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApiConfig {
    /// Path to an OpenAPI 3.x or Swagger 2.0 spec file. None disables API
    /// seeding.
    pub openapi: Option<String>,
    /// Path to a Postman collection (format 2.0 or 2.1).
    pub postman: Option<String>,
    /// Path to a HAR file: traffic saved from a browser or proxy.
    pub har: Option<String>,
    /// Path to a WSDL 1.1 description of a SOAP service.
    pub wsdl: Option<String>,
    /// Path to a GraphQL schema: `.graphql` text, or a saved introspection
    /// answer in JSON.
    pub graphql_schema: Option<String>,
    /// Address of the GraphQL service, absolute or relative to the target.
    /// Default: `/graphql`.
    pub graphql_url: Option<String>,
}

/// Ordered request/response match-replace rules applied by the HTTP stack.
///
/// An empty `rules` list disables rewriting. Rules run in order; request rules
/// see the outbound message before hyper builds it, and response rules see the
/// normalized response before redirects, cookies, checks, and traffic logging.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RewriteConfig {
    /// Rules applied in order (preset rules first, then CLI `--rewrite` files).
    pub rules: Vec<RewriteRule>,
}

/// Which side of an exchange a rewrite rule operates on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RewriteDirection {
    /// Rewrite the request before it is sent.
    #[default]
    Request,
    /// Rewrite the response before it is returned/logged.
    Response,
}

/// Which region of the message a rewrite rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RewritePart {
    /// Request/status line plus headers (everything before the blank line).
    Headers,
    /// Body bytes only.
    Body,
    /// Entire raw message (head + body).
    #[default]
    All,
}

/// One match-replace rule.
///
/// `pattern` is a Rust regex by default and supports capture expansion in
/// `replacement` (`$1`, `${name}`). Set `regex = false` for literal
/// byte-substring replacement. Disabled rules are ignored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RewriteRule {
    /// Request or response direction (default: `request`).
    pub direction: RewriteDirection,
    /// Region to rewrite (default: `all`).
    pub part: RewritePart,
    /// Pattern to find. Empty patterns are rejected at stack init.
    #[serde(alias = "match")]
    pub pattern: String,
    /// Replacement text (empty deletes the match).
    #[serde(alias = "replace")]
    pub replacement: String,
    /// Treat `pattern` as a regex with `$` capture expansion (default: true).
    pub regex: bool,
    /// Set false to keep a rule in the config without running it.
    pub enabled: bool,
}

impl Default for RewriteRule {
    fn default() -> Self {
        Self {
            direction: RewriteDirection::Request,
            part: RewritePart::All,
            pattern: String::new(),
            replacement: String::new(),
            regex: true,
            enabled: true,
        }
    }
}

/// Upstream HTTP proxy settings.
///
/// When `url` is set, `http://` requests are forwarded through the proxy using
/// absolute-form request targets and `https://` requests are tunneled with
/// HTTP `CONNECT` before the normal TLS handshake. Credentials may be embedded
/// as URL userinfo (`http://user:pass@host:port`) and are sent as
/// `Proxy-Authorization: Basic ...` on forward requests and CONNECT.
/// Destinations matching `no_proxy` connect directly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ProxyConfig {
    /// HTTP proxy URL (`http://host[:port]`, optional userinfo). None disables
    /// proxying.
    pub url: Option<String>,
    /// Destination hosts that bypass the proxy: domains (including subdomains),
    /// leading-dot domains, IP addresses, CIDR networks, or `*` for all.
    pub no_proxy: Vec<String>,
}

/// HTTP transport protocol settings.
///
/// By default TLS connections negotiate HTTP/2 via ALPN (falling back to
/// HTTP/1.1 when the server does not offer h2). Cleartext `http://` stays on
/// HTTP/1.1 unless `h2c` enables HTTP/2 prior knowledge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HttpConfig {
    /// Enable HTTP/2 (ALPN h2 over TLS with HTTP/1.1 fallback).
    pub http2: bool,
    /// Send HTTP/2 with prior knowledge (h2c) to cleartext `http://` targets.
    /// Requires `http2 = true`.
    pub h2c: bool,
    /// Headers added to every request that does not already carry them
    /// (API keys, `Authorization: Bearer …`, tenant headers).
    pub headers: BTreeMap<String, String>,
    /// Maximum response body bytes kept per response (after decompression).
    /// Longer bodies are truncated; the read stops at the limit.
    pub max_response_bytes: usize,
    /// Decode `gzip`, `deflate`, and `br` response bodies (bounded by
    /// `max_response_bytes`, so compression bombs cannot exhaust memory).
    pub decompress: bool,
    /// Retries for transport failures and `429`/`503` responses, with
    /// exponential backoff (honouring `Retry-After` up to 30 s).
    pub retries: u32,
    /// Most recent exchanges kept in the in-memory traffic log.
    pub traffic_log_limit: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            http2: true,
            h2c: false,
            headers: BTreeMap::new(),
            max_response_bytes: 10 * 1024 * 1024,
            decompress: true,
            retries: 2,
            traffic_log_limit: 2_000,
        }
    }
}

/// TLS client settings for HTTPS targets.
///
/// The default trusts the bundled Mozilla roots and verifies certificates and
/// hostnames. `ca_file` adds private roots on top (PEM bundle); `client_cert`
/// plus `client_key` enable mutual TLS. `insecure` disables verification for
/// lab/self-signed targets and should never be used against production.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TlsConfig {
    /// Disable certificate and hostname verification (dangerous; lab only).
    pub insecure: bool,
    /// Additional PEM root CA bundle trusted alongside the Mozilla roots.
    pub ca_file: Option<String>,
    /// PEM client certificate chain for mutual TLS.
    pub client_cert: Option<String>,
    /// PEM client private key (PKCS#8, PKCS#1, or SEC1).
    pub client_key: Option<String>,
    /// Minimum protocol version: `"1.2"` (default) or `"1.3"`.
    pub min_version: Option<String>,
    /// Maximum protocol version: `"1.2"` or `"1.3"` (default).
    pub max_version: Option<String>,
}

/// Authenticated-session settings.
///
/// A scan logs in once before crawling, keeps the resulting cookies in a jar
/// owned by the HTTP stack (so crawler, passive, and active traffic all carry
/// them), and can re-authenticate once when a response looks unauthenticated.
/// Checks cannot read the password or send without the session: the stack is
/// still the only I/O gate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SessionConfig {
    /// Perform the login before the scan.
    pub enabled: bool,
    /// Login endpoint. Required when `enabled`.
    pub login_url: Option<String>,
    /// `POST` (form body) or `GET` (query string).
    pub login_method: String,
    pub username_field: String,
    pub password_field: String,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Additional form fields sent with the credentials (CSRF tokens, tenant).
    pub extra_fields: BTreeMap<String, String>,
    /// Cookies to set before the first request (name → value).
    pub cookies: BTreeMap<String, String>,
    /// Expected status for a successful login (default: any < 400).
    pub success_status: Option<u16>,
    /// Body substring that proves login succeeded (checked when set).
    pub success_indicator: Option<String>,
    /// Re-login and retry once when the session looks expired: a `401`, a
    /// redirect to the login URL, or (when set) a response matching
    /// `logged_out_indicator`. A `403` alone is treated as an authorization
    /// decision, not an expired session, unless `check_url` confirms it.
    pub reauth: bool,
    /// Login body encoding: `"form"` (default) or `"json"`.
    pub login_body_format: String,
    /// Fetch the login page first and carry its hidden form fields (CSRF
    /// tokens, view state) and cookies into the login request.
    pub fetch_login_form: bool,
    /// Dot path of a token in a JSON login response (`access_token`,
    /// `data.token`). When set, the token is sent on every request in
    /// `token_header` with `token_prefix`.
    pub token_json_path: Option<String>,
    pub token_header: String,
    pub token_prefix: String,
    /// Substring that only appears when logged out (login form, "Sign in").
    pub logged_out_indicator: Option<String>,
    /// Authenticated page used to verify a suspected logout before
    /// re-authenticating. Paired with `success_indicator` (or a non-401,
    /// non-login-redirect response) to decide the session is still valid.
    pub check_url: Option<String>,
    /// Minimum seconds between automatic re-logins (login storm guard).
    pub reauth_min_interval_secs: u64,
    /// Shared secret of an authenticator app (base32, as shown next to the QR
    /// code). `{totp}` in a field value becomes the current one-time code.
    pub totp_secret: Option<String>,
    pub totp_digits: u32,
    pub totp_period_secs: u64,
    /// Requests that complete the login after the credentials were sent, in
    /// order: a one-time code, a tenant choice, a consent page.
    pub steps: Vec<LoginStep>,
}

/// One further request of a login. Field values may contain `{username}`,
/// `{password}`, `{totp}`, and `{token}` (see `token_json_path`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LoginStep {
    /// Address, absolute or relative to `login_url`. Without one, the form on
    /// the page the previous request led to is submitted.
    pub url: Option<String>,
    /// Default: `POST`, or `GET` for a `url` without `fields`.
    pub method: Option<String>,
    pub fields: BTreeMap<String, String>,
    /// `"form"` (default) or `"json"`.
    pub body_format: Option<String>,
    /// Text the response must contain for the login to go on.
    pub expect: Option<String>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            login_url: None,
            login_method: "POST".into(),
            username_field: "username".into(),
            password_field: "password".into(),
            username: None,
            password: None,
            extra_fields: BTreeMap::new(),
            cookies: BTreeMap::new(),
            success_status: None,
            success_indicator: None,
            reauth: true,
            login_body_format: "form".into(),
            fetch_login_form: true,
            token_json_path: None,
            token_header: "Authorization".into(),
            token_prefix: "Bearer ".into(),
            logged_out_indicator: None,
            check_url: None,
            reauth_min_interval_secs: 10,
            totp_secret: None,
            totp_digits: 6,
            totp_period_secs: 30,
            steps: Vec::new(),
        }
    }
}

/// Out-of-band listener settings.
///
/// Callbacks only work when the target can reach the listener. Defaults bind
/// loopback for local fixtures/tests; point `advertised_host` at an address
/// the target can route to for real remote scans.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OastConfig {
    /// Start the listener and enable blind checks that need it.
    pub enabled: bool,
    /// Base zone; payload names are `<id>.<zone>`.
    pub zone: String,
    /// Public `host[:port]` the target can reach. Empty/None means loopback
    /// (callbacks carry the payload id in the HTTP path instead of the host).
    pub advertised_host: Option<String>,
    /// How long a check waits for in-flight callbacks before returning.
    pub wait_ms: u64,
    /// Listener bind addresses (`host:port`, port 0 = ephemeral).
    pub dns_bind: String,
    pub http_bind: String,
}

impl Default for OastConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            zone: "oast.vane.test".into(),
            advertised_host: None,
            wait_ms: 1200,
            dns_bind: "127.0.0.1:0".into(),
            http_bind: "127.0.0.1:0".into(),
        }
    }
}

/// Selection axis: the tier ladder flags.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SelectionConfig {
    pub passive: bool,
    pub light_active: bool,
    pub medium_active: bool,
    pub intrusive_active: bool,
    /// Explicitly selected issue categories (overrides tier flags when non-empty).
    pub selected_issues: Vec<String>,
}

impl Default for SelectionConfig {
    fn default() -> Self {
        // Defaults mirror a sane "light" profile.
        Self {
            passive: true,
            light_active: true,
            medium_active: false,
            intrusive_active: false,
            selected_issues: Vec::new(),
        }
    }
}

/// Scan pace. `fast` is the default: Vane sends as quickly as the target
/// keeps up and backs off by itself on `429`/`503`, timeouts, and connection
/// failures. The other paces are for fragile or shared targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Speed {
    /// Up to 40 requests in flight, no rate cap.
    #[default]
    #[serde(alias = "thorough")]
    Fast,
    /// Up to 10 requests in flight, at most 50 per second.
    Normal,
    /// Up to 2 requests in flight, at most 10 per second.
    Slow,
}

impl Speed {
    /// (audit parallelism, per-host concurrency, requests/second, crawl
    /// concurrency)
    fn limits(self) -> (usize, usize, Option<f64>, usize) {
        match self {
            Speed::Fast => (40, 40, None, 20),
            Speed::Normal => (10, 10, Some(50.0), 8),
            Speed::Slow => (4, 2, Some(10.0), 2),
        }
    }
}

impl std::str::FromStr for Speed {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast" => Ok(Speed::Fast),
            "normal" => Ok(Speed::Normal),
            "slow" => Ok(Speed::Slow),
            other => Err(format!(
                "invalid speed '{other}' (expected fast|normal|slow)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accuracy {
    MinimiseFalsePositives,
    Balanced,
    MinimiseFalseNegatives,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectPolicy {
    Never,
    Follow,
    /// Follow redirects but audit the pre-redirect response only.
    AuditOnlyFirst,
}

/// Execution axis: how the audit runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ExecutionConfig {
    pub speed: Speed,
    pub accuracy: Accuracy,
    pub redirect: RedirectPolicy,
    pub skip_ineffective_checks: bool,
    pub javascript_analysis: bool,
    /// Concurrent audit items in flight.
    pub parallelism: usize,
    /// Global request rate cap (requests per second). Unset or `0` = no cap.
    pub max_requests_per_second: Option<f64>,
    /// Per-host concurrent request cap. The effective limit adapts below this
    /// when the target shows signs of overload.
    pub per_host_concurrency: usize,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Crawl wall-clock cap.
    pub crawl_time_limit: Option<Duration>,
    /// Maximum crawl depth.
    pub crawl_max_depth: usize,
    /// Maximum distinct pages fetched per scan.
    pub crawl_max_pages: usize,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            speed: Speed::Fast,
            accuracy: Accuracy::Balanced,
            redirect: RedirectPolicy::Follow,
            skip_ineffective_checks: true,
            javascript_analysis: true,
            parallelism: 40,
            max_requests_per_second: None,
            per_host_concurrency: 40,
            request_timeout: Duration::from_secs(20),
            crawl_time_limit: Some(Duration::from_secs(600)),
            crawl_max_depth: 5,
            crawl_max_pages: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct InsertionPointConfig {
    pub max_per_request: usize,
    pub kinds: Vec<String>,
    /// "Quick scan" subset used at low coverage: kinds to keep first.
    pub quick_kinds: Vec<String>,
    pub use_nested: bool,
    pub use_location_swapping: bool,
    /// How many levels of nested derivation to attempt (1 = direct children).
    pub nested_depth: usize,
    /// Parameter names to skip entirely.
    pub skip_parameters: Vec<String>,
}

impl Default for InsertionPointConfig {
    fn default() -> Self {
        Self {
            max_per_request: 120,
            kinds: vec![
                "param_url",
                "param_body",
                "param_cookie",
                "param_json",
                "header",
                "entire_body",
                "url_path_filename",
                "url_path_folder",
                "param_xml",
                "param_xml_attr",
                "param_multipart",
                "graphql",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            quick_kinds: vec!["param_url".into(), "param_body".into()],
            use_nested: false,
            use_location_swapping: false,
            nested_depth: 2,
            skip_parameters: Vec::new(),
        }
    }
}

/// Per-item failure budget (consecutive failures → skip IP → fail item).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FailureBudgetConfig {
    /// Consecutive check runs on one insertion point whose every request
    /// failed at the transport level before that point is abandoned.
    pub skip_insertion_point_after: u32,
    /// Abandoned insertion points on one item before the item is abandoned.
    pub fail_item_after: u32,
    /// Consecutive transport failures across the whole audit after which the
    /// target is considered unresponsive (down, blocking, or rate limiting)
    /// and the remaining active work is skipped. `0` disables the breaker.
    pub abort_after_consecutive_failures: u32,
}

impl Default for FailureBudgetConfig {
    fn default() -> Self {
        Self {
            skip_insertion_point_after: 2,
            fail_item_after: 2,
            abort_after_consecutive_failures: 40,
        }
    }
}

impl ScanConfig {
    /// Layered merge: `self` is the base; `overlay` fields override when they
    /// differ from serde defaults of their own type (i.e. presets are diffs
    /// expressed as sparse TOML; absent keys fall through).
    pub fn overlay(&self, overlay: &ScanConfig) -> ScanConfig {
        // Field-wise overlay for bools/options; for plain values, overlay wins
        // when the overlay was explicitly authored. We approximate "explicit"
        // by overlay differing from its own Default.
        let od = ScanConfig::default();
        let mut out = self.clone();
        macro_rules! pick {
            ($field:expr, $oval:expr, $odef:expr) => {
                if $oval != $odef {
                    $field = $oval.clone();
                }
            };
        }
        let s = &overlay.selection;
        let sd = &od.selection;
        pick!(out.selection.passive, s.passive, sd.passive);
        pick!(out.selection.light_active, s.light_active, sd.light_active);
        pick!(
            out.selection.medium_active,
            s.medium_active,
            sd.medium_active
        );
        pick!(
            out.selection.intrusive_active,
            s.intrusive_active,
            sd.intrusive_active
        );
        if !s.selected_issues.is_empty() {
            out.selection.selected_issues = s.selected_issues.clone();
        }

        let e = &overlay.execution;
        let ed = &od.execution;
        pick!(out.execution.speed, e.speed, ed.speed);
        pick!(out.execution.accuracy, e.accuracy, ed.accuracy);
        pick!(out.execution.redirect, e.redirect, ed.redirect);
        pick!(
            out.execution.skip_ineffective_checks,
            e.skip_ineffective_checks,
            ed.skip_ineffective_checks
        );
        pick!(
            out.execution.javascript_analysis,
            e.javascript_analysis,
            ed.javascript_analysis
        );
        if e.parallelism != ed.parallelism {
            out.execution.parallelism = e.parallelism;
        }
        if e.max_requests_per_second != ed.max_requests_per_second {
            out.execution.max_requests_per_second = e.max_requests_per_second;
        }
        if e.per_host_concurrency != ed.per_host_concurrency {
            out.execution.per_host_concurrency = e.per_host_concurrency;
        }
        if e.request_timeout != ed.request_timeout {
            out.execution.request_timeout = e.request_timeout;
        }
        if e.crawl_time_limit != ed.crawl_time_limit {
            out.execution.crawl_time_limit = e.crawl_time_limit;
        }
        if e.crawl_max_depth != ed.crawl_max_depth {
            out.execution.crawl_max_depth = e.crawl_max_depth;
        }

        let ip = &overlay.insertion_points;
        let ipd = &od.insertion_points;
        if ip.max_per_request != ipd.max_per_request {
            out.insertion_points.max_per_request = ip.max_per_request;
        }
        if !ip.kinds.is_empty() {
            out.insertion_points.kinds = ip.kinds.clone();
        }
        if !ip.quick_kinds.is_empty() {
            out.insertion_points.quick_kinds = ip.quick_kinds.clone();
        }
        pick!(
            out.insertion_points.use_nested,
            ip.use_nested,
            ipd.use_nested
        );
        pick!(
            out.insertion_points.use_location_swapping,
            ip.use_location_swapping,
            ipd.use_location_swapping
        );
        if ip.nested_depth != ipd.nested_depth {
            out.insertion_points.nested_depth = ip.nested_depth;
        }
        if !ip.skip_parameters.is_empty() {
            out.insertion_points.skip_parameters = ip.skip_parameters.clone();
        }

        let f = &overlay.failure_budget;
        let fd = &od.failure_budget;
        if f.skip_insertion_point_after != fd.skip_insertion_point_after {
            out.failure_budget.skip_insertion_point_after = f.skip_insertion_point_after;
        }
        if f.fail_item_after != fd.fail_item_after {
            out.failure_budget.fail_item_after = f.fail_item_after;
        }
        if f.abort_after_consecutive_failures != fd.abort_after_consecutive_failures {
            out.failure_budget.abort_after_consecutive_failures =
                f.abort_after_consecutive_failures;
        }

        let o = &overlay.oast;
        let od_oast = &od.oast;
        pick!(out.oast.enabled, o.enabled, od_oast.enabled);
        if o.zone != od_oast.zone {
            out.oast.zone = o.zone.clone();
        }
        if o.advertised_host != od_oast.advertised_host {
            out.oast.advertised_host = o.advertised_host.clone();
        }
        if o.wait_ms != od_oast.wait_ms {
            out.oast.wait_ms = o.wait_ms;
        }
        if o.dns_bind != od_oast.dns_bind {
            out.oast.dns_bind = o.dns_bind.clone();
        }
        if o.http_bind != od_oast.http_bind {
            out.oast.http_bind = o.http_bind.clone();
        }

        let sess = &overlay.session;
        let sd_sess = &od.session;
        pick!(out.session.enabled, sess.enabled, sd_sess.enabled);
        if sess.login_url != sd_sess.login_url {
            out.session.login_url = sess.login_url.clone();
        }
        if sess.login_method != sd_sess.login_method {
            out.session.login_method = sess.login_method.clone();
        }
        if sess.username_field != sd_sess.username_field {
            out.session.username_field = sess.username_field.clone();
        }
        if sess.password_field != sd_sess.password_field {
            out.session.password_field = sess.password_field.clone();
        }
        if sess.username != sd_sess.username {
            out.session.username = sess.username.clone();
        }
        if sess.password != sd_sess.password {
            out.session.password = sess.password.clone();
        }
        if !sess.extra_fields.is_empty() {
            out.session.extra_fields = sess.extra_fields.clone();
        }
        if !sess.cookies.is_empty() {
            out.session.cookies = sess.cookies.clone();
        }
        if sess.success_status != sd_sess.success_status {
            out.session.success_status = sess.success_status;
        }
        if sess.success_indicator != sd_sess.success_indicator {
            out.session.success_indicator = sess.success_indicator.clone();
        }
        pick!(out.session.reauth, sess.reauth, sd_sess.reauth);
        if sess.login_body_format != sd_sess.login_body_format {
            out.session.login_body_format = sess.login_body_format.clone();
        }
        pick!(
            out.session.fetch_login_form,
            sess.fetch_login_form,
            sd_sess.fetch_login_form
        );
        if sess.token_json_path != sd_sess.token_json_path {
            out.session.token_json_path = sess.token_json_path.clone();
        }
        if sess.token_header != sd_sess.token_header {
            out.session.token_header = sess.token_header.clone();
        }
        if sess.token_prefix != sd_sess.token_prefix {
            out.session.token_prefix = sess.token_prefix.clone();
        }
        if sess.logged_out_indicator != sd_sess.logged_out_indicator {
            out.session.logged_out_indicator = sess.logged_out_indicator.clone();
        }
        if sess.check_url != sd_sess.check_url {
            out.session.check_url = sess.check_url.clone();
        }
        if sess.reauth_min_interval_secs != sd_sess.reauth_min_interval_secs {
            out.session.reauth_min_interval_secs = sess.reauth_min_interval_secs;
        }
        if sess.totp_secret.is_some() {
            out.session.totp_secret = sess.totp_secret.clone();
        }
        pick!(
            out.session.totp_digits,
            sess.totp_digits,
            sd_sess.totp_digits
        );
        pick!(
            out.session.totp_period_secs,
            sess.totp_period_secs,
            sd_sess.totp_period_secs
        );
        if !sess.steps.is_empty() {
            out.session.steps = sess.steps.clone();
        }

        let t = &overlay.tls;
        let td = &od.tls;
        pick!(out.tls.insecure, t.insecure, td.insecure);
        if t.ca_file != td.ca_file {
            out.tls.ca_file = t.ca_file.clone();
        }
        if t.client_cert != td.client_cert {
            out.tls.client_cert = t.client_cert.clone();
        }
        if t.client_key != td.client_key {
            out.tls.client_key = t.client_key.clone();
        }
        if t.min_version != td.min_version {
            out.tls.min_version = t.min_version.clone();
        }
        if t.max_version != td.max_version {
            out.tls.max_version = t.max_version.clone();
        }

        let h = &overlay.http;
        let hd = &od.http;
        pick!(out.http.http2, h.http2, hd.http2);
        pick!(out.http.h2c, h.h2c, hd.h2c);
        if !h.headers.is_empty() {
            out.http.headers = h.headers.clone();
        }
        if h.max_response_bytes != hd.max_response_bytes {
            out.http.max_response_bytes = h.max_response_bytes;
        }
        pick!(out.http.decompress, h.decompress, hd.decompress);
        if h.retries != hd.retries {
            out.http.retries = h.retries;
        }
        if h.traffic_log_limit != hd.traffic_log_limit {
            out.http.traffic_log_limit = h.traffic_log_limit;
        }

        let sc = &overlay.scope;
        let scd = &od.scope;
        if !sc.include.is_empty() {
            out.scope.include = sc.include.clone();
        }
        if !sc.exclude.is_empty() {
            out.scope.exclude = sc.exclude.clone();
        }
        pick!(out.scope.avoid_logout, sc.avoid_logout, scd.avoid_logout);
        pick!(
            out.scope.avoid_destructive,
            sc.avoid_destructive,
            scd.avoid_destructive
        );
        pick!(out.scope.submit_forms, sc.submit_forms, scd.submit_forms);
        pick!(out.scope.read_only, sc.read_only, scd.read_only);
        pick!(out.scope.find_apis, sc.find_apis, scd.find_apis);
        pick!(
            out.scope.max_variants_per_path,
            sc.max_variants_per_path,
            scd.max_variants_per_path
        );
        pick!(out.scope.js_discovery, sc.js_discovery, scd.js_discovery);
        pick!(
            out.scope.guess_parameters,
            sc.guess_parameters,
            scd.guess_parameters
        );
        pick!(
            out.scope.crawl_concurrency,
            sc.crawl_concurrency,
            scd.crawl_concurrency
        );

        if overlay.access_control != od.access_control {
            out.access_control = overlay.access_control.clone();
        }
        if overlay.browser != od.browser {
            let (b, bd) = (&overlay.browser, &od.browser);
            pick!(out.browser.enabled, b.enabled, bd.enabled);
            if b.path.is_some() {
                out.browser.path = b.path.clone();
            }
            pick!(out.browser.max_pages, b.max_pages, bd.max_pages);
            pick!(out.browser.tabs, b.tabs, bd.tabs);
            pick!(
                out.browser.page_timeout_ms,
                b.page_timeout_ms,
                bd.page_timeout_ms
            );
            pick!(
                out.browser.memory_limit_mb,
                b.memory_limit_mb,
                bd.memory_limit_mb
            );
            if !b.allow_hosts.is_empty() {
                out.browser.allow_hosts = b.allow_hosts.clone();
            }
            if !b.local_storage.is_empty() {
                out.browser.local_storage = b.local_storage.clone();
            }
        }

        let px = &overlay.proxy;
        let pxd = &od.proxy;
        if px.url != pxd.url {
            out.proxy.url = px.url.clone();
        }
        if !px.no_proxy.is_empty() {
            out.proxy.no_proxy = px.no_proxy.clone();
        }

        if !overlay.rewrite.rules.is_empty() {
            out.rewrite.rules = overlay.rewrite.rules.clone();
        }

        let (api, file) = (&mut out.api, &overlay.api);
        for (kept, new) in [
            (&mut api.openapi, &file.openapi),
            (&mut api.postman, &file.postman),
            (&mut api.har, &file.har),
            (&mut api.wsdl, &file.wsdl),
            (&mut api.graphql_schema, &file.graphql_schema),
            (&mut api.graphql_url, &file.graphql_url),
        ] {
            if new.is_some() {
                kept.clone_from(new);
            }
        }
        out
    }

    pub fn from_toml_str(s: &str) -> Result<Self, toml::de::Error> {
        let mut cfg: Self = toml::from_str(s)?;
        cfg.fill_pace();
        Ok(cfg)
    }

    /// Set the pace and every limit that belongs to it.
    pub fn set_speed(&mut self, speed: Speed) {
        let (parallelism, per_host, rps, crawl) = speed.limits();
        self.execution.speed = speed;
        self.execution.parallelism = parallelism;
        self.execution.per_host_concurrency = per_host;
        self.execution.max_requests_per_second = rps;
        self.scope.crawl_concurrency = crawl;
    }

    /// Apply `execution.speed` to the limits the file left at their defaults,
    /// so explicitly configured numbers win over the pace.
    fn fill_pace(&mut self) {
        let default = Self::default();
        let mut paced = default.clone();
        paced.set_speed(self.execution.speed);
        let (e, d, pe) = (&mut self.execution, &default.execution, &paced.execution);
        if e.parallelism == d.parallelism {
            e.parallelism = pe.parallelism;
        }
        if e.per_host_concurrency == d.per_host_concurrency {
            e.per_host_concurrency = pe.per_host_concurrency;
        }
        if e.max_requests_per_second.is_none() {
            e.max_requests_per_second = pe.max_requests_per_second;
        }
        if self.scope.crawl_concurrency == default.scope.crawl_concurrency {
            self.scope.crawl_concurrency = paced.scope.crawl_concurrency;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of docs/07-sessions.md, merged over the defaults.
    #[test]
    fn documented_login_and_account_settings_load() {
        let guide = include_str!("../../../docs/07-sessions.md");
        let example = |marker: &str| {
            guide
                .split("```toml\n")
                .filter_map(|part| part.split("```").next())
                .find(|block| block.contains(marker))
                .unwrap_or_else(|| panic!("no example with {marker}"))
        };
        let login: ScanConfig = toml::from_str(example("[[session.steps]]")).unwrap();
        let merged = ScanConfig::default().overlay(&login);
        assert_eq!(merged.session.steps.len(), 2);
        assert_eq!(merged.session.steps[0].fields["code"], "{totp}");
        assert!(merged.session.totp_secret.is_some() && !merged.access_control.is_configured());

        let second: ScanConfig = toml::from_str(example("[access_control]\n")).unwrap();
        let merged = merged.overlay(&second);
        assert!(merged.access_control.is_configured() && merged.session.enabled);
    }

    #[test]
    fn defaults_are_light_profile() {
        let c = ScanConfig::default();
        assert!(c.selection.passive && c.selection.light_active);
        assert!(!c.selection.medium_active && !c.selection.intrusive_active);
    }

    #[test]
    fn overlay_merges_sparse_presets() {
        let base = ScanConfig::default();
        let preset = ScanConfig {
            selection: SelectionConfig {
                medium_active: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let merged = base.overlay(&preset);
        assert!(merged.selection.medium_active, "overlay flips medium");
        assert_eq!(
            merged.selection.passive, base.selection.passive,
            "untouched fields survive"
        );
        assert_eq!(merged.execution.parallelism, base.execution.parallelism);
    }

    #[test]
    fn medium_tier_enables_deeper_insertion_points() {
        let merged = ScanConfig::default().overlay(
            &ScanConfig::from_toml_str(include_str!("../../../presets/tiers/medium.toml")).unwrap(),
        );
        assert!(merged.selection.medium_active);
        assert!(
            merged.insertion_points.use_nested,
            "medium must derive nested points"
        );
        assert!(
            merged.insertion_points.use_location_swapping,
            "medium must swap parameter locations"
        );
        assert_eq!(merged.insertion_points.nested_depth, 2);

        // The light default stays flat so everyday scans do not multiply work.
        let light = ScanConfig::default();
        assert!(!light.insertion_points.use_nested);
        assert!(!light.insertion_points.use_location_swapping);
    }

    #[test]
    fn overlay_of_intrusive_tier() {
        let preset = ScanConfig {
            selection: SelectionConfig {
                passive: true,
                light_active: true,
                medium_active: true,
                intrusive_active: true,
                selected_issues: vec![],
            },
            ..Default::default()
        };
        let merged = ScanConfig::default().overlay(&preset);
        assert!(merged.selection.intrusive_active);
    }

    #[test]
    fn oast_preset_overlays() {
        let preset = ScanConfig::from_toml_str(
            r#"
[oast]
enabled = true
zone = "callbacks.example.test"
wait_ms = 500
"#,
        )
        .unwrap();
        let merged = ScanConfig::default().overlay(&preset);
        assert!(merged.oast.enabled);
        assert_eq!(merged.oast.zone, "callbacks.example.test");
        assert_eq!(merged.oast.wait_ms, 500);
        assert_eq!(merged.oast.dns_bind, "127.0.0.1:0");
    }

    #[test]
    fn session_preset_overlays() {
        let preset = ScanConfig::from_toml_str(
            r#"
[session]
enabled = true
login_url = "http://app.test/login"
username = "ada"
password = "selene"
success_indicator = "Welcome"
reauth = false

[session.extra_fields]
csrf = "tok"
"#,
        )
        .unwrap();
        let merged = ScanConfig::default().overlay(&preset);
        assert!(merged.session.enabled);
        assert_eq!(
            merged.session.login_url.as_deref(),
            Some("http://app.test/login")
        );
        assert_eq!(merged.session.username.as_deref(), Some("ada"));
        assert_eq!(
            merged.session.extra_fields.get("csrf").map(String::as_str),
            Some("tok")
        );
        assert_eq!(merged.session.username_field, "username");
        assert!(!merged.session.reauth);
    }

    #[test]
    fn tls_preset_overlays() {
        let preset = ScanConfig::from_toml_str(
            r#"
[tls]
insecure = true
ca_file = "corp-root.pem"
client_cert = "client.pem"
client_key = "client-key.pem"
min_version = "1.2"
max_version = "1.3"
"#,
        )
        .unwrap();
        let merged = ScanConfig::default().overlay(&preset);
        assert!(merged.tls.insecure);
        assert_eq!(merged.tls.ca_file.as_deref(), Some("corp-root.pem"));
        assert_eq!(merged.tls.client_cert.as_deref(), Some("client.pem"));
        assert_eq!(merged.tls.client_key.as_deref(), Some("client-key.pem"));
        assert_eq!(merged.tls.min_version.as_deref(), Some("1.2"));
        assert_eq!(merged.tls.max_version.as_deref(), Some("1.3"));

        // Defaults never opt into insecure TLS or client certs.
        let defaults = ScanConfig::default();
        assert!(!defaults.tls.insecure);
        assert!(defaults.tls.ca_file.is_none());
        assert!(defaults.tls.client_cert.is_none());
        assert!(defaults.tls.client_key.is_none());
    }

    #[test]
    fn http_preset_overlays() {
        let defaults = ScanConfig::default();
        assert!(defaults.http.http2);
        assert!(!defaults.http.h2c);

        let preset = ScanConfig::from_toml_str(
            r#"
[http]
http2 = false
h2c = false
"#,
        )
        .unwrap();
        let merged = defaults.overlay(&preset);
        assert!(!merged.http.http2);
        assert!(!merged.http.h2c);

        // Enabling h2c alone keeps HTTP/2 enabled and picks up the flag.
        let h2c = ScanConfig::from_toml_str(
            "[http]
h2c = true
",
        )
        .unwrap();
        let merged = defaults.overlay(&h2c);
        assert!(merged.http.http2);
        assert!(merged.http.h2c);
    }

    #[test]
    fn proxy_preset_overlays() {
        let defaults = ScanConfig::default();
        assert!(defaults.proxy.url.is_none());
        assert!(defaults.proxy.no_proxy.is_empty());

        let preset = ScanConfig::from_toml_str(
            r#"
[proxy]
url = "http://proxyuser:proxypass@127.0.0.1:8080"
no_proxy = ["localhost", "127.0.0.1", ".internal.test"]
"#,
        )
        .unwrap();
        let merged = defaults.overlay(&preset);
        assert_eq!(
            merged.proxy.url.as_deref(),
            Some("http://proxyuser:proxypass@127.0.0.1:8080")
        );
        assert_eq!(
            merged.proxy.no_proxy,
            vec!["localhost", "127.0.0.1", ".internal.test"]
        );
    }

    #[test]
    fn rewrite_preset_overlays() {
        let defaults = ScanConfig::default();
        assert!(defaults.rewrite.rules.is_empty());

        let preset = ScanConfig::from_toml_str(
            r#"
[[rewrite.rules]]
direction = "request"
part = "headers"
pattern = '(?m)^User-Agent: .*$'
replacement = "User-Agent: vane"

[[rewrite.rules]]
direction = "response"
part = "body"
pattern = "old"
replacement = "new"
regex = false
enabled = false
"#,
        )
        .unwrap();
        assert_eq!(preset.rewrite.rules.len(), 2);
        assert_eq!(preset.rewrite.rules[0].direction, RewriteDirection::Request);
        assert_eq!(preset.rewrite.rules[0].part, RewritePart::Headers);
        assert!(preset.rewrite.rules[0].regex && preset.rewrite.rules[0].enabled);
        assert_eq!(
            preset.rewrite.rules[1].direction,
            RewriteDirection::Response
        );
        assert_eq!(preset.rewrite.rules[1].part, RewritePart::Body);
        assert!(!preset.rewrite.rules[1].regex);
        assert!(!preset.rewrite.rules[1].enabled);

        let merged = defaults.overlay(&preset);
        assert_eq!(merged.rewrite.rules.len(), 2);
        // A defaulted rule gets request/all defaults and retains empty pattern
        // for stack-init validation to reject.
        let minimal = ScanConfig::from_toml_str(
            r#"
[[rewrite.rules]]
replacement = "x"
"#,
        )
        .unwrap();
        assert_eq!(
            minimal.rewrite.rules[0].direction,
            RewriteDirection::Request
        );
        assert_eq!(minimal.rewrite.rules[0].part, RewritePart::All);
        assert!(minimal.rewrite.rules[0].regex);
        assert!(minimal.rewrite.rules[0].enabled);
        assert!(minimal.rewrite.rules[0].pattern.is_empty());
    }

    #[test]
    fn api_preset_overlays() {
        let defaults = ScanConfig::default();
        assert!(defaults.api.openapi.is_none());

        let preset = ScanConfig::from_toml_str(
            r#"
[api]
openapi = "examples/openapi-demo/openapi.yaml"
"#,
        )
        .unwrap();
        let merged = defaults.overlay(&preset);
        assert_eq!(
            merged.api.openapi.as_deref(),
            Some("examples/openapi-demo/openapi.yaml")
        );
    }

    #[test]
    fn parse_toml_preset() {
        let toml = r#"
[selection]
passive = true
light_active = false
medium_active = true

[execution]
parallelism = 8
"#;
        let c = ScanConfig::from_toml_str(toml).unwrap();
        assert!(c.selection.medium_active);
        assert!(!c.selection.light_active);
        assert_eq!(c.execution.parallelism, 8);
        // untouched defaults survive
        assert_eq!(c.execution.per_host_concurrency, 40);
    }

    #[test]
    fn new_sections_parse_and_overlay() {
        let text = r#"
            [http]
            max_response_bytes = 2048
            retries = 0
            [http.headers]
            Authorization = "Bearer abc"
            [session]
            login_body_format = "json"
            token_json_path = "data.token"
            fetch_login_form = false
            [scope]
            exclude = ["/admin"]
            avoid_logout = false
            crawl_concurrency = 8
            [failure_budget]
            abort_after_consecutive_failures = 5
        "#;
        let preset = ScanConfig::from_toml_str(text).unwrap();
        let merged = ScanConfig::default().overlay(&preset);
        assert_eq!(merged.http.max_response_bytes, 2048);
        assert_eq!(merged.http.retries, 0);
        assert_eq!(merged.http.headers["Authorization"], "Bearer abc");
        assert_eq!(merged.session.login_body_format, "json");
        assert_eq!(
            merged.session.token_json_path.as_deref(),
            Some("data.token")
        );
        assert!(!merged.session.fetch_login_form);
        assert_eq!(merged.scope.exclude, vec!["/admin".to_string()]);
        assert!(!merged.scope.avoid_logout);
        assert_eq!(merged.scope.crawl_concurrency, 8);
        assert_eq!(merged.failure_budget.abort_after_consecutive_failures, 5);
        // Untouched defaults survive.
        assert!(merged.http.decompress);
        assert!(merged.scope.submit_forms);
    }

    #[test]
    fn benchmark_presets_parse() {
        let cfg =
            ScanConfig::from_toml_str(include_str!("../../../bench/presets/dvwa.toml")).unwrap();
        assert!(cfg.session.enabled);
        assert_eq!(cfg.session.cookies["security"], "low");
        assert_eq!(cfg.scope.exclude.len(), 3);
    }

    #[test]
    fn default_pace_is_fast_and_slower_paces_are_opt_in() {
        let d = ScanConfig::default();
        assert_eq!(d.execution.speed, Speed::Fast);
        assert_eq!(d.execution.max_requests_per_second, None);
        let mut fast = d.clone();
        fast.set_speed(Speed::Fast);
        assert_eq!(fast, d, "defaults are exactly the fast pace");

        let slow = ScanConfig::from_toml_str("[execution]\nspeed = \"slow\"").unwrap();
        assert_eq!(slow.execution.max_requests_per_second, Some(10.0));
        assert_eq!(slow.execution.per_host_concurrency, 2);
        // Explicit numbers win over the pace.
        let mixed = ScanConfig::from_toml_str(
            "[execution]\nspeed = \"slow\"\nper_host_concurrency = 5\nmax_requests_per_second = 3.0",
        )
        .unwrap();
        assert_eq!(mixed.execution.per_host_concurrency, 5);
        assert_eq!(mixed.execution.max_requests_per_second, Some(3.0));
        assert!("warp".parse::<Speed>().is_err());
    }
}
