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
}

/// API description import settings.
///
/// When `openapi` points at an OpenAPI 3.x or Swagger 2.0 document (JSON or
/// YAML), scanning turns each operation into a seed request before crawling
/// and audits those responses like any other page.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApiConfig {
    /// Path to an OpenAPI 3.x or Swagger 2.0 spec file. None disables API
    /// seeding.
    pub openapi: Option<String>,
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
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            http2: true,
            h2c: false,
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
    /// Re-login and retry once when a response is 401/403 or redirects to the
    /// login URL.
    pub reauth: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Speed {
    Fast,
    Normal,
    Thorough,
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
    /// Global request rate cap (requests per second), None = uncapped.
    pub max_requests_per_second: Option<f64>,
    /// Per-host concurrent request cap.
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
            speed: Speed::Normal,
            accuracy: Accuracy::Balanced,
            redirect: RedirectPolicy::Follow,
            skip_ineffective_checks: true,
            javascript_analysis: true,
            parallelism: 4,
            max_requests_per_second: Some(10.0),
            per_host_concurrency: 2,
            request_timeout: Duration::from_secs(20),
            crawl_time_limit: Some(Duration::from_secs(600)),
            crawl_max_depth: 5,
            crawl_max_pages: 100,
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
    pub skip_insertion_point_after: u32,
    pub fail_item_after: u32,
}

impl Default for FailureBudgetConfig {
    fn default() -> Self {
        Self {
            skip_insertion_point_after: 2,
            fail_item_after: 2,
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

        if overlay.api.openapi != od.api.openapi {
            out.api.openapi = overlay.api.openapi.clone();
        }
        out
    }

    pub fn from_toml_str(s: &str) -> Result<Self, toml::de::Error> {
        // toml is re-exported via serde only; caller-facing parse helper
        toml::from_str(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(c.execution.per_host_concurrency, 2);
    }
}
