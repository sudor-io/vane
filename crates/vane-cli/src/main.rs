//! vane — Vane web application security assessment engine CLI.
//!
//! Thin command-line adapters over the library crates (`scan`, `send`, `fuzz`,
//! `mcp`, `presets`, `phases`).

mod style;

use anyhow::{Context, Result};
use bytes::Bytes;
use clap::{Args, Parser, Subcommand};
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::time::Instant;
use style::ColorWhen;
use vane_core::active::ActiveCheck;
use vane_core::config::ScanConfig;
use vane_core::http::{Request, Response};
use vane_core::{Catalog, InsertionKind, Phase, RedirectPolicy, Severity};
use vane_fuzz::{AttackType, FuzzOptions, MatchRules, PayloadProcessor, PositionFilter};
use vane_http::{HttpStack, SendPolicy};

#[derive(Parser)]
#[command(
    name = "vane",
    version,
    about = "vane — vulnerability assessment engine",
    before_help = style::LOGO_PLAIN
)]
struct Cli {
    /// Control ANSI true-colour output in the terminal logo banner.
    #[arg(
        long,
        value_enum,
        default_value_t = ColorWhen::Auto,
        value_name = "WHEN",
        global = true
    )]
    color: ColorWhen,
    /// Don't print the logo banner (it is only shown when stderr is a terminal).
    #[arg(long, global = true)]
    no_banner: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Clone, Debug, Default)]
struct TlsArgs {
    /// Skip TLS certificate and hostname verification (dangerous; lab targets only).
    #[arg(long)]
    insecure: bool,
    /// Additional PEM root CA bundle trusted alongside the Mozilla roots.
    #[arg(long, value_name = "PATH")]
    ca_file: Option<String>,
    /// PEM client certificate chain for mutual TLS.
    #[arg(long, value_name = "PATH")]
    client_cert: Option<String>,
    /// PEM client private key for mutual TLS (used with --client-cert).
    #[arg(long, value_name = "PATH")]
    client_key: Option<String>,
    /// Minimum TLS protocol version: 1.2 or 1.3.
    #[arg(long, value_name = "VERSION")]
    tls_min: Option<String>,
    /// Maximum TLS protocol version: 1.2 or 1.3.
    #[arg(long, value_name = "VERSION")]
    tls_max: Option<String>,
}

impl TlsArgs {
    fn apply(&self, cfg: &mut ScanConfig) {
        if self.insecure {
            cfg.tls.insecure = true;
        }
        if let Some(path) = &self.ca_file {
            cfg.tls.ca_file = Some(path.clone());
        }
        if let Some(path) = &self.client_cert {
            cfg.tls.client_cert = Some(path.clone());
        }
        if let Some(path) = &self.client_key {
            cfg.tls.client_key = Some(path.clone());
        }
        if let Some(version) = &self.tls_min {
            cfg.tls.min_version = Some(version.clone());
        }
        if let Some(version) = &self.tls_max {
            cfg.tls.max_version = Some(version.clone());
        }
    }
}

#[derive(Args, Clone, Debug, Default)]
struct HttpArgs {
    /// Force HTTP/1.1 (disable HTTP/2 ALPN negotiation and cleartext h2c).
    #[arg(long, conflicts_with = "h2c")]
    http1: bool,
    /// Use cleartext HTTP/2 prior knowledge (h2c) for http:// targets.
    #[arg(long, conflicts_with = "http1")]
    h2c: bool,
}

impl HttpArgs {
    fn apply(&self, cfg: &mut ScanConfig) -> Result<()> {
        if self.http1 {
            cfg.http.http2 = false;
            cfg.http.h2c = false;
        }
        if self.h2c {
            cfg.http.h2c = true;
        }
        if cfg.http.h2c && !cfg.http.http2 {
            anyhow::bail!("http.h2c requires http.http2 = true");
        }
        Ok(())
    }
}

#[derive(Args, Clone, Debug, Default)]
struct ProxyArgs {
    /// Route HTTP(S) traffic through an upstream HTTP proxy
    /// (http://[user:pass@]host[:port]); http:// requests are forwarded and
    /// https:// requests and raw probes tunnel via CONNECT.
    #[arg(long, value_name = "URL")]
    proxy: Option<String>,
    /// Destination hosts that bypass the proxy: comma-separated domains,
    /// leading-dot domains, IPs, CIDRs, or * (repeatable).
    #[arg(long = "no-proxy", value_name = "HOSTS")]
    no_proxy: Vec<String>,
}

impl ProxyArgs {
    fn apply(&self, cfg: &mut ScanConfig) {
        if let Some(url) = &self.proxy {
            cfg.proxy.url = Some(url.clone());
        }
        for list in &self.no_proxy {
            for entry in list.split(',') {
                let entry = entry.trim();
                if !entry.is_empty() {
                    cfg.proxy.no_proxy.push(entry.to_string());
                }
            }
        }
    }
}

#[derive(Args, Clone, Debug, Default)]
struct RewriteArgs {
    /// TOML file of match-replace rules ([[rules]] direction/part/pattern/
    /// replacement entries); repeatable, rules append in order.
    #[arg(long = "rewrite", value_name = "PATH")]
    rewrite: Vec<String>,
}

impl RewriteArgs {
    fn apply(&self, cfg: &mut ScanConfig) -> Result<()> {
        for path in &self.rewrite {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading rewrite rules '{path}'"))?;
            let parsed: vane_core::config::RewriteConfig =
                toml::from_str(&text).with_context(|| format!("parsing rewrite rules '{path}'"))?;
            if parsed.rules.is_empty() {
                anyhow::bail!(
                    "rewrite rules file '{path}' defines no rules (expected [[rules]] tables)"
                );
            }
            cfg.rewrite.rules.extend(parsed.rules);
        }
        Ok(())
    }
}

#[derive(Args)]
struct FuzzArgs {
    /// Path to a raw HTTP request file.
    file: String,
    /// Override destination URL (scheme://host[:port]).
    #[arg(long)]
    url: Option<String>,
    /// Built-in preset id or TOML path (HTTP policy + insertion derivation).
    #[arg(long)]
    preset: Option<String>,
    /// Request pace options.
    #[command(flatten)]
    pace: PaceArgs,
    /// List derived insertion points and exit (no payloads needed).
    #[arg(long)]
    list_positions: bool,
    /// Position selector: NAME or KIND:NAME (repeatable, case-insensitive).
    #[arg(long = "position", value_name = "SELECTOR")]
    positions: Vec<String>,
    /// Restrict to insertion-point kinds (repeatable, AND with selectors).
    #[arg(long = "kind", value_name = "KIND")]
    kinds: Vec<String>,
    /// Select every derived insertion point (cannot combine with --position/--kind).
    #[arg(long)]
    all_positions: bool,
    /// Attack type: sniper | battering-ram | pitchfork | cluster-bomb.
    #[arg(long, default_value = "sniper")]
    attack: String,
    /// Inline payload value (repeatable; forms one payload set).
    #[arg(short = 'p', long = "payload", value_name = "VALUE")]
    payloads: Vec<String>,
    /// File with one payload per line, blank lines skipped (repeatable; one set per file).
    #[arg(long = "payload-file", value_name = "PATH")]
    payload_files: Vec<String>,
    /// Payload processor, applied in order (repeatable): url-encode, base64,
    /// hex, uppercase, lowercase, prefix=TEXT, suffix=TEXT, replace=FROM=>TO.
    #[arg(long = "processor", value_name = "SPEC")]
    processors: Vec<String>,
    /// Match exact response status (repeatable).
    #[arg(long = "match-status", value_name = "CODE")]
    match_status: Vec<u16>,
    /// Require body to contain this substring (repeatable; ALL must match).
    #[arg(long = "match-body", value_name = "TEXT")]
    match_body: Vec<String>,
    /// Require body to contain at least one of these substrings (repeatable).
    #[arg(long = "match-body-any", value_name = "TEXT")]
    match_body_any: Vec<String>,
    /// Require body to not contain this substring (repeatable).
    #[arg(long = "match-body-not", value_name = "TEXT")]
    match_body_not: Vec<String>,
    /// Require body to match this Rust regex (repeatable; ANY may match).
    #[arg(long = "match-regex", value_name = "REGEX")]
    match_regex: Vec<String>,
    /// Require header contains substring: Name:substring (repeatable).
    #[arg(long = "match-header", value_name = "NAME:VALUE")]
    match_header: Vec<String>,
    /// Match exact response body size in bytes (repeatable).
    #[arg(long = "match-size", value_name = "BYTES")]
    match_size: Vec<usize>,
    /// Follow redirects instead of showing the first response.
    #[arg(long)]
    follow_redirects: bool,
    /// Maximum planned requests (safety cap, default 10000).
    #[arg(long, default_value_t = 10_000)]
    max_cases: usize,
    /// Emit machine-readable JSON instead of the table (also works with --list-positions).
    #[arg(long)]
    json: bool,
    /// TLS client options for HTTPS targets.
    #[command(flatten)]
    tls: TlsArgs,
    /// HTTP protocol options.
    #[command(flatten)]
    http: HttpArgs,
    /// Upstream HTTP proxy options (captured, fuzzing, crawls, raw probes).
    #[command(flatten)]
    proxy: ProxyArgs,
    /// Request/response rewrite rule files.
    #[command(flatten)]
    rewrite: RewriteArgs,
}

/// Scan pace. The default is as fast as the target keeps up; these options
/// only slow it down (or fine-tune it).
#[derive(Args)]
struct PaceArgs {
    /// Scan pace: `fast` (default; 40 requests in flight, no rate cap, backs
    /// off by itself when the target struggles), `normal` (10 in flight, 50
    /// requests/second), or `slow` (2 in flight, 10 requests/second).
    #[arg(long, value_name = "PACE")]
    speed: Option<vane_core::config::Speed>,
    /// Cap the request rate at N requests per second (0 = no cap).
    #[arg(long, value_name = "N")]
    rate: Option<f64>,
    /// Maximum requests in flight.
    #[arg(long, value_name = "N")]
    concurrency: Option<usize>,
}

impl PaceArgs {
    fn apply(&self, cfg: &mut vane_core::ScanConfig) -> anyhow::Result<()> {
        if let Some(speed) = self.speed {
            cfg.set_speed(speed);
        }
        if let Some(rate) = self.rate {
            if !rate.is_finite() || rate < 0.0 {
                anyhow::bail!("--rate must be 0 or a positive number, got {rate}");
            }
            cfg.execution.max_requests_per_second = (rate > 0.0).then_some(rate);
        }
        if let Some(n) = self.concurrency {
            if n == 0 {
                anyhow::bail!("--concurrency must be at least 1");
            }
            cfg.execution.parallelism = n;
            cfg.execution.per_host_concurrency = n;
            cfg.scope.crawl_concurrency = n;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ApiKind {
    Openapi,
    Postman,
    Har,
    Wsdl,
    Graphql,
}

/// Print one JSON object with every request in the file.
fn list_api(file: String, kind: ApiKind, url: &str, graphql_url: Option<String>) -> Result<()> {
    let target: url::Url = url.parse().with_context(|| format!("address '{url}'"))?;
    let mut config = ScanConfig::default();
    config.api.graphql_url = graphql_url;
    let slot = match kind {
        ApiKind::Openapi => &mut config.api.openapi,
        ApiKind::Postman => &mut config.api.postman,
        ApiKind::Har => &mut config.api.har,
        ApiKind::Wsdl => &mut config.api.wsdl,
        ApiKind::Graphql => &mut config.api.graphql_schema,
    };
    *slot = Some(file);
    let found = vane_audit::imports::preview(&config, &target)?;
    let operations: Vec<_> = found
        .iter()
        .map(|request| {
            serde_json::json!({
                "method": request.parsed().method.to_ascii_uppercase(),
                "url": request.url.as_str(),
                "writes": vane_crawl::may_change_records(request),
                "graphql": vane_crawl::graphql::document(request),
            })
        })
        .collect();
    println!("{}", serde_json::json!({ "operations": operations }));
    Ok(())
}

#[derive(Subcommand)]
enum TemplatesAction {
    /// Load every template under the given files/directories (recursively)
    /// and report how many are supported, how many load with ignored
    /// request keys, and the most common reasons the rest are skipped.
    Check {
        /// Template files or directories.
        #[arg(required = true)]
        paths: Vec<String>,
        /// Number of skip reasons / ignored keys to list.
        #[arg(long, default_value_t = 25)]
        top: usize,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Template variable `name=value` (repeatable).
        #[arg(long = "var", value_name = "NAME=VALUE")]
        vars: Vec<String>,
        /// Also print every skipped file with its full reason.
        #[arg(long)]
        list_skipped: bool,
    },
}

/// Parse repeated `--var name=value` arguments.
fn parse_template_vars(
    raw: &[String],
) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    for item in raw {
        let Some((name, value)) = item.split_once('=') else {
            anyhow::bail!("--var expects NAME=VALUE, got '{item}'");
        };
        let name = name.trim();
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_whitespace() || c == '{' || c == '}')
        {
            anyhow::bail!("--var name '{name}' is not a valid variable name");
        }
        out.insert(name.to_string(), value.to_string());
    }
    Ok(out)
}

/// The specific missing capability named in a loader error, e.g.
/// `helper function md5` or `variable body_1`.
fn missing_capability(reason: &str) -> Option<String> {
    const MARKERS: &[(&str, &str)] = &[
        ("unsupported Nuclei helper function '", "helper function"),
        ("unknown placeholder/variable '", "variable"),
        ("unsupported Nuclei template feature '", "template feature"),
        (
            "unsupported Nuclei matcher/extractor part '",
            "matcher/extractor part",
        ),
        ("unsupported Nuclei extractor type '", "extractor type"),
        ("unsupported Nuclei matcher type '", "matcher type"),
    ];
    for (marker, label) in MARKERS {
        if let Some(i) = reason.rfind(marker) {
            let rest = &reason[i + marker.len()..];
            let item: String = rest.chars().take_while(|c| *c != '\'').collect();
            return Some(format!("{label} {item}"));
        }
    }
    None
}

/// Collapse a loader error into a groupable reason: drop the per-file
/// context prefix and replace quoted specifics with `…`.
fn skip_reason_bucket(reason: &str) -> String {
    let core = reason
        .split(": ")
        .skip_while(|part| part.starts_with("loading Nuclei template") || part.starts_with('/'))
        .collect::<Vec<_>>()
        .join(": ");
    let core = if core.is_empty() {
        reason.to_string()
    } else {
        core
    };
    let mut out = String::with_capacity(core.len());
    let mut in_quote: Option<char> = None;
    for ch in core.chars() {
        match in_quote {
            Some(q) if ch == q => {
                out.push('…');
                out.push(ch);
                in_quote = None;
            }
            Some(_) => {}
            None if ch == '\'' || ch == '`' || ch == '"' => {
                out.push(ch);
                in_quote = Some(ch);
            }
            None => out.push(if ch.is_ascii_digit() { '#' } else { ch }),
        }
    }
    let mut collapsed = String::new();
    for ch in out.chars() {
        if !(ch == '#' && collapsed.ends_with('#')) {
            collapsed.push(ch);
        }
    }
    collapsed.chars().take(160).collect()
}

// Parsed once per process; variant size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Commands {
    /// Send one raw HTTP request file through the scoped HTTP stack.
    Send {
        /// Path to a raw HTTP request file.
        /// The destination is taken from the absolute URL, or --url.
        file: String,
        /// Override the destination URL (scheme://host[:port]).
        #[arg(long)]
        url: Option<String>,
        /// Disable redirect following for this send.
        #[arg(long)]
        no_redirect: bool,
        /// TLS client options for HTTPS targets.
        #[command(flatten)]
        tls: TlsArgs,
        /// HTTP protocol options.
        #[command(flatten)]
        http: HttpArgs,
        /// Upstream HTTP proxy options.
        #[command(flatten)]
        proxy: ProxyArgs,
        /// Request/response rewrite rule files.
        #[command(flatten)]
        rewrite: RewriteArgs,
    },
    /// Show which audit phases a preset activates (tier-ladder introspection).
    Phases {
        /// Built-in preset id or a TOML path (defaults to the registry default).
        preset: Option<String>,
    },
    /// Inspect YAML HTTP template libraries without scanning.
    Templates {
        #[command(subcommand)]
        action: TemplatesAction,
    },
    /// List the built-in named presets (metadata, flags, order, tags, phases).
    Presets {
        /// Emit machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// List the requests in an API description or a recorded file. Sends nothing.
    Api {
        /// The file to read.
        file: String,
        /// Kind of file.
        #[arg(long, value_enum)]
        kind: ApiKind,
        /// Address of the service. Only its host and path are used.
        #[arg(long)]
        url: String,
        /// Address of the GraphQL service (default: /graphql).
        #[arg(long, value_name = "URL")]
        graphql_url: Option<String>,
    },
    /// Scan a URL: crawl + passive/active checks → HTML, JSON, and SARIF reports.
    Scan {
        /// Start URL.
        url: String,
        /// Built-in preset id or a TOML path.
        #[arg(long)]
        preset: Option<String>,
        /// Report output base path (writes <base>.html and <base>.json).
        #[arg(long, default_value = "vane-report")]
        out: String,
        /// SQLite store path: persist this run and report the delta against
        /// the target's previous run.
        #[arg(long)]
        store: Option<String>,
        /// Resume the target's unfinished run from stored checkpoints
        /// (requires --store).
        #[arg(long)]
        resume: bool,
        /// Exit with code 2 if any finding is at or above this severity
        /// (high|medium|low|info).
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<String>,
        /// YAML file or directory of declarative checks to add to the
        /// built-in active corpus (repeatable).
        #[arg(long = "checks", value_name = "PATH")]
        checks: Vec<String>,
        /// Nuclei HTTP template file or directory (.yaml/.yml) to run
        /// (repeatable; native Vane YAML templates remain supported via --checks).
        #[arg(long = "nuclei-templates", value_name = "PATH")]
        nuclei_templates: Vec<String>,
        /// Override the Vane active phase gate for loaded Nuclei templates
        /// (default: template x-vane-phase or A2).
        #[arg(long = "nuclei-phase", value_name = "PHASE")]
        nuclei_phase: Option<String>,
        /// Template variable `name=value` (repeatable): supplies inputs such
        /// as credentials or tokens that templates expect from the user.
        #[arg(long = "var", value_name = "NAME=VALUE")]
        template_vars: Vec<String>,
        /// Scan pace options.
        #[command(flatten)]
        pace: PaceArgs,
        /// TLS client options for HTTPS targets.
        #[command(flatten)]
        tls: TlsArgs,
        /// HTTP protocol options.
        #[command(flatten)]
        http: HttpArgs,
        /// Upstream HTTP proxy options.
        #[command(flatten)]
        proxy: ProxyArgs,
        /// Request/response rewrite rule files.
        #[command(flatten)]
        rewrite: RewriteArgs,
        /// OpenAPI 3.x or Swagger 2.0 spec (JSON or YAML) whose operations
        /// become scan seed requests.
        #[arg(long, value_name = "PATH")]
        openapi: Option<String>,
        /// Postman collection (format 2.x) whose requests become scan seeds.
        #[arg(long, value_name = "PATH")]
        postman: Option<String>,
        /// HAR file (saved browser traffic) whose requests to the target
        /// become scan seeds.
        #[arg(long, value_name = "PATH")]
        har: Option<String>,
        /// WSDL 1.1 file whose SOAP operations become scan seeds.
        #[arg(long, value_name = "PATH")]
        wsdl: Option<String>,
        /// GraphQL schema (.graphql text or saved introspection JSON) whose
        /// operations become scan seeds.
        #[arg(long, value_name = "PATH")]
        graphql_schema: Option<String>,
        /// Address of the GraphQL service for --graphql-schema
        /// (default: /graphql).
        #[arg(long, value_name = "URL", requires = "graphql_schema")]
        graphql_url: Option<String>,
        /// Also open pages in an installed Chrome or Chromium: finds what
        /// only scripts show, and tests for DOM XSS. Needs about 1 GB of
        /// memory; settings are in the preset's [browser] section.
        #[arg(long)]
        browser: bool,
    },
    /// Fuzz decoded insertion points with payload sets, attacks, and matchers.
    Fuzz(Box<FuzzArgs>),
    /// Run the Model Context Protocol server over stdio (agent control plane).
    Mcp {
        /// Default built-in preset id or TOML path when a tool call does not
        /// supply one.
        #[arg(long)]
        preset: Option<String>,
    },
}

fn parse_raw_request(raw: &str, url_override: Option<&str>) -> Result<Request> {
    let url = match url_override {
        Some(u) => u.parse()?,
        None => {
            // Derive from the Host header + request target; default scheme is
            // http unless --url supplies an explicit https URL.
            let first_line = raw.lines().next().context("empty request file")?;
            let target = first_line
                .split(' ')
                .nth(1)
                .context("request line has no target")?;
            let host = raw
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .map(|(n, v)| (n.trim().eq_ignore_ascii_case("host"), v.trim()))
                })
                .filter(|(is_host, _)| *is_host)
                .map(|(_, v)| v.to_string())
                .context("no --url given and request has no Host header")?;
            format!(
                "http://{}{}",
                host,
                if target.starts_with('/') { target } else { "/" }
            )
            .parse()?
        }
    };
    // Normalize line endings and ensure the request ends with a blank line.
    let mut normalized = raw.replace("\r\n", "\n").replace('\n', "\r\n");
    if !normalized.ends_with("\r\n\r\n") {
        if normalized.ends_with("\r\n") {
            normalized.push_str("\r\n");
        } else {
            normalized.push_str("\r\n\r\n");
        }
    }
    Ok(Request::from_raw(url, Bytes::from(normalized.into_bytes())))
}

fn print_response(resp: &Response) {
    let parsed = resp.parsed();
    println!("{} {}", parsed.status, parsed.reason);
    for h in &parsed.headers {
        println!("{}: {}", h.name, h.value);
    }
    println!();
    let body = resp.body();
    let preview = String::from_utf8_lossy(&body[..body.len().min(2048)]);
    print!("{}", preview);
    if body.len() > 2048 {
        println!("\n… [{} bytes total]", body.len());
    }
}

fn print_presets_table(presets: &[vane_core::Preset]) {
    let header = [
        "ID",
        "NAME",
        "FLAGS",
        "ORDER",
        "TAGS",
        "UUID",
        "DESCRIPTION",
    ];
    let rows: Vec<[String; 7]> = presets
        .iter()
        .map(|preset| {
            let m = preset.metadata();
            let flags = match (m.default, m.featured) {
                (true, true) => "default,featured".to_string(),
                (true, false) => "default".to_string(),
                (false, true) => "featured".to_string(),
                (false, false) => "-".to_string(),
            };
            let tags = if m.tags.is_empty() {
                "-".to_string()
            } else {
                m.tags.join(",")
            };
            [
                m.id.clone(),
                m.name.clone(),
                flags,
                m.order.to_string(),
                tags,
                m.uuid.clone(),
                m.description.clone(),
            ]
        })
        .collect();
    let mut widths = [0usize; 7];
    for (i, cell) in header.iter().enumerate() {
        widths[i] = cell.len();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }
    let print_row = |cells: &[&str]| {
        let line: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<width$}", c, width = widths[i]))
            .collect();
        println!("{}", line.join("  ").trim_end());
    };
    print_row(&header);
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep.join("  "));
    for row in &rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        print_row(&cells);
    }
}

fn print_positions_table(positions: &[vane_fuzz::PositionInfo]) {
    if positions.is_empty() {
        println!("no insertion points derived");
        return;
    }
    let header = ["#", "KIND", "NAME"];
    let rows: Vec<[String; 3]> = positions
        .iter()
        .enumerate()
        .map(|(i, p)| [(i + 1).to_string(), p.kind.clone(), p.name.clone()])
        .collect();
    let mut widths = [0usize; 3];
    for (i, cell) in header.iter().enumerate() {
        widths[i] = cell.len();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }
    let print_row = |cells: &[&str]| {
        let line: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<width$}", c, width = widths[i]))
            .collect();
        println!("{}", line.join("  ").trim_end());
    };
    print_row(&header);
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep.join("  "));
    for row in &rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        print_row(&cells);
    }
}

fn escape_table_cell(value: &str) -> String {
    value
        .replace('\r', "\\r")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

fn print_fuzz_table(output: &vane_fuzz::FuzzOutput) {
    let header = [
        "#", "POSITION", "PAYLOAD", "STATUS", "SIZE", "TIME(ms)", "MATCH", "ERROR",
    ];
    let rows: Vec<[String; 8]> = output
        .results
        .iter()
        .map(|r| {
            let positions = r
                .assignments
                .iter()
                .map(|a| format!("{}:{}", a.kind, a.position))
                .collect::<Vec<_>>()
                .join(",");
            let payloads = r
                .assignments
                .iter()
                .map(|a| escape_table_cell(&a.payload))
                .collect::<Vec<_>>()
                .join(",");
            [
                r.index.to_string(),
                positions,
                payloads,
                r.status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "ERR".to_string()),
                r.body_len
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                r.elapsed_ms
                    .map(|ms| format!("{ms:.1}"))
                    .unwrap_or_else(|| "-".to_string()),
                if r.matched { "*" } else { "-" }.to_string(),
                r.error.clone().unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    let mut widths = [0usize; 8];
    for (i, cell) in header.iter().enumerate() {
        widths[i] = cell.len();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }
    let print_row = |cells: &[&str]| {
        let line: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<width$}", c, width = widths[i]))
            .collect();
        println!("{}", line.join("  ").trim_end());
    };
    print_row(&header);
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep.join("  "));
    for row in &rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        print_row(&cells);
    }
    println!(
        "fuzz: {}/{} matched (attack={}, positions={})",
        output.matched_count,
        output.request_count,
        output.attack.as_str(),
        output.positions.len()
    );
}

async fn run_fuzz(args: FuzzArgs) -> Result<()> {
    let raw =
        std::fs::read_to_string(&args.file).with_context(|| format!("reading {}", args.file))?;
    let base = parse_raw_request(&raw, args.url.as_deref())?;
    let mut cfg = vane_core::preset::resolve_preset(args.preset.as_deref())?.config;
    if !args.follow_redirects {
        cfg.execution.redirect = RedirectPolicy::Never;
    }
    args.pace.apply(&mut cfg)?;
    args.tls.apply(&mut cfg);
    args.http.apply(&mut cfg)?;
    args.proxy.apply(&mut cfg);
    args.rewrite.apply(&mut cfg)?;

    let points = vane_fuzz::discover_positions(&base, &cfg);
    if args.list_positions {
        let infos = vane_fuzz::describe_positions(&points);
        if args.json {
            let output = serde_json::json!({"count": infos.len(), "positions": infos});
            println!("{}", serde_json::to_string_pretty(&output).unwrap());
        } else {
            print_positions_table(&infos);
        }
        return Ok(());
    }

    if args.all_positions && (!args.positions.is_empty() || !args.kinds.is_empty()) {
        anyhow::bail!("--all-positions cannot be combined with --position/--kind");
    }
    let kinds: Vec<InsertionKind> = args
        .kinds
        .iter()
        .map(|raw| {
            InsertionKind::from_config_name(raw.trim()).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown insertion kind '{raw}' (for example param_url, param_body, param_json, header, entire_body, url_path_filename)"
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let selected = PositionFilter {
        selectors: args.positions,
        kinds,
        all: args.all_positions,
    }
    .apply(&points)?;
    let attack = AttackType::parse(&args.attack).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid attack '{}' (expected sniper|battering-ram|pitchfork|cluster-bomb)",
            args.attack
        )
    })?;

    let mut payload_sets: Vec<Vec<String>> = Vec::new();
    if !args.payloads.is_empty() {
        payload_sets.push(args.payloads.clone());
    }
    for path in &args.payload_files {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading payload file '{path}'"))?;
        let payloads: Vec<String> = text
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        if payloads.is_empty() {
            anyhow::bail!("payload file '{path}' contains no payloads");
        }
        payload_sets.push(payloads);
    }
    if payload_sets.is_empty() {
        anyhow::bail!("no payloads provided; use --payload <VALUE> and/or --payload-file <PATH>");
    }

    let mut header_contains: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for spec in &args.match_header {
        let (name, value) = spec.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("invalid --match-header '{spec}' (expected Name:substring)")
        })?;
        let name = name.trim();
        if name.is_empty() {
            anyhow::bail!("invalid --match-header '{spec}': empty header name");
        }
        header_contains
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.trim().to_string());
    }
    let processors: Vec<PayloadProcessor> = args
        .processors
        .iter()
        .map(|spec| PayloadProcessor::parse(spec))
        .collect::<Result<Vec<_>>>()?;
    let matchers = MatchRules {
        status: args.match_status,
        body_size: args.match_size,
        body_contains: args.match_body,
        body_contains_any: args.match_body_any,
        body_not_contains: args.match_body_not,
        body_regex: args.match_regex,
        header_contains,
    };

    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_signal = cancel.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("· interrupt received; stopping pending fuzz cases");
            cancel_signal.cancel();
        }
    });
    let outcome = vane_fuzz::fuzz(
        base,
        cfg,
        FuzzOptions {
            positions: selected,
            attack,
            payload_sets,
            processors,
            matchers,
            max_cases: Some(args.max_cases),
        },
        cancel,
    )
    .await;
    signal_task.abort();
    let output = outcome?;

    if let Some(session) = &output.session {
        eprintln!("· session: {}", session.message);
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        print_fuzz_table(&output);
    }
    if output.cancelled {
        eprintln!(
            "· fuzz cancelled; showing {} completed result(s)",
            output.request_count
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    let stderr_is_tty = std::io::stderr().is_terminal();
    if !cli.no_banner && stderr_is_tty {
        let _ = style::banner(
            &mut std::io::stderr().lock(),
            cli.color.colors_enabled(stderr_is_tty),
        );
    }

    match cli.command {
        Commands::Send {
            file,
            url,
            no_redirect,
            tls,
            http,
            proxy,
            rewrite,
        } => {
            let raw = std::fs::read_to_string(&file).with_context(|| format!("reading {file}"))?;
            let request = parse_raw_request(&raw, url.as_deref())?;
            println!("▶ {} {}", request.parsed().method, request.url);
            let mut cfg = ScanConfig::default();
            cfg.execution.max_requests_per_second = None; // one-shot, no throttle
            if no_redirect {
                cfg.execution.redirect = RedirectPolicy::Never;
            }
            tls.apply(&mut cfg);
            http.apply(&mut cfg)?;
            proxy.apply(&mut cfg);
            rewrite.apply(&mut cfg)?;
            let stack = HttpStack::new(&cfg)?;
            let mut policy = SendPolicy::from_config(&cfg);
            // One request the user typed: follow it wherever it leads
            // (configured credentials still stay on the original origin).
            policy.follow_off_site = true;
            let started = Instant::now();
            let resp = stack.send(request, &policy).await?;
            let total = started.elapsed();
            print_response(&resp);
            eprintln!(
                "— status {} | server {} | total {:?}",
                resp.status(),
                resp.meta
                    .elapsed
                    .map(|d| format!("{d:?}"))
                    .unwrap_or_else(|| "n/a".into()),
                total
            );
            Ok(())
        }
        Commands::Api {
            file,
            kind,
            url,
            graphql_url,
        } => list_api(file, kind, &url, graphql_url),
        Commands::Phases { preset } => {
            let resolved = vane_core::preset::resolve_preset(preset.as_deref())?;
            let label = resolved.label();
            let cfg = resolved.config;
            println!("preset: {label}");
            println!("selection: {:?}", {
                let s = &cfg.selection;
                (
                    s.passive,
                    s.light_active,
                    s.medium_active,
                    s.intrusive_active,
                )
            });
            println!(
                "oast: enabled={} zone={} advertised={:?}",
                cfg.oast.enabled, cfg.oast.zone, cfg.oast.advertised_host
            );
            println!(
                "session: enabled={} login={:?}",
                cfg.session.enabled, cfg.session.login_url
            );
            println!("active phases:");
            for phase in Phase::enabled_phases(&cfg) {
                println!(
                    "  {}  code={}  {}",
                    phase.label(),
                    phase.code(),
                    if phase.is_passive() {
                        "passive"
                    } else {
                        "active"
                    }
                );
            }
            Ok(())
        }
        Commands::Templates {
            action:
                TemplatesAction::Check {
                    paths,
                    top,
                    json,
                    vars,
                    list_skipped,
                },
        } => {
            let vars = parse_template_vars(&vars)?;
            let audit = vane_dsl::nuclei::audit_templates_with_vars(&paths, &vars)?;
            let total = audit.files.len();
            let loaded = audit.loaded();
            let exact = audit.loaded_exact();
            let mut reasons: std::collections::BTreeMap<String, usize> = Default::default();
            let mut missing: std::collections::BTreeMap<String, usize> = Default::default();
            let mut ignored: std::collections::BTreeMap<String, usize> = Default::default();
            for (_, outcome) in &audit.files {
                match outcome {
                    vane_dsl::nuclei::TemplateOutcome::Skipped { reason } => {
                        *reasons.entry(skip_reason_bucket(reason)).or_default() += 1;
                        if let Some(item) = missing_capability(reason) {
                            *missing.entry(item).or_default() += 1;
                        }
                    }
                    vane_dsl::nuclei::TemplateOutcome::Loaded { ignored_keys } => {
                        for k in ignored_keys {
                            *ignored.entry(k.clone()).or_default() += 1;
                        }
                    }
                }
            }
            let mut reasons: Vec<(String, usize)> = reasons.into_iter().collect();
            reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            if list_skipped {
                for (path, outcome) in &audit.files {
                    if let vane_dsl::nuclei::TemplateOutcome::Skipped { reason } = outcome {
                        eprintln!("{}\t{}", path.display(), reason.replace('\n', " "));
                    }
                }
            }
            let mut missing: Vec<(String, usize)> = missing.into_iter().collect();
            missing.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let mut ignored: Vec<(String, usize)> = ignored.into_iter().collect();
            ignored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let pct = |n: usize| {
                if total == 0 {
                    0.0
                } else {
                    n as f64 * 100.0 / total as f64
                }
            };
            if json {
                let out = serde_json::json!({
                    "files": total,
                    "loaded": loaded,
                    "loaded_exact": exact,
                    "loaded_with_ignored_keys": loaded - exact,
                    "skipped": total - loaded,
                    "skip_reasons": reasons.iter().take(top).map(|(r, n)| serde_json::json!({"reason": r, "count": n})).collect::<Vec<_>>(),
                    "missing_capabilities": missing.iter().take(top).map(|(m, n)| serde_json::json!({"item": m, "count": n})).collect::<Vec<_>>(),
                    "ignored_keys": ignored.iter().take(top).map(|(k, n)| serde_json::json!({"key": k, "count": n})).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("templates: {total}");
                println!(
                    "  loaded, fully supported:      {exact:>6} ({:.1}%)",
                    pct(exact)
                );
                println!(
                    "  loaded, some keys ignored:    {:>6} ({:.1}%)",
                    loaded - exact,
                    pct(loaded - exact)
                );
                println!(
                    "  skipped:                      {:>6} ({:.1}%)",
                    total - loaded,
                    pct(total - loaded)
                );
                if !reasons.is_empty() {
                    println!("\ntop skip reasons:");
                    for (r, n) in reasons.iter().take(top) {
                        println!("  {n:>6}  {r}");
                    }
                }
                if !missing.is_empty() {
                    println!("\nmost-needed missing capabilities (templates blocked):");
                    for (m, n) in missing.iter().take(top) {
                        println!("  {n:>6}  {m}");
                    }
                }
                if !ignored.is_empty() {
                    println!("\ntop ignored request keys:");
                    for (k, n) in ignored.iter().take(top) {
                        println!("  {n:>6}  {k}");
                    }
                }
            }
            Ok(())
        }
        Commands::Presets { json } => {
            let registry = vane_core::preset::PresetRegistry::embedded();
            if json {
                let presets: Vec<serde_json::Value> = registry
                    .list()
                    .iter()
                    .map(|preset| {
                        let m = preset.metadata();
                        let phases: Vec<&str> =
                            preset.enabled_phases().iter().map(|p| p.label()).collect();
                        serde_json::json!({
                            "id": &m.id,
                            "name": &m.name,
                            "uuid": &m.uuid,
                            "description": &m.description,
                            "featured": m.featured,
                            "default": m.default,
                            "order": m.order,
                            "tags": &m.tags,
                            "phases": phases,
                        })
                    })
                    .collect();
                let output = serde_json::json!({
                    "count": presets.len(),
                    "presets": presets,
                });
                println!("{}", serde_json::to_string_pretty(&output).unwrap());
            } else {
                print_presets_table(registry.list());
            }
            Ok(())
        }
        Commands::Scan {
            url,
            preset,
            out,
            store,
            resume,
            fail_on,
            checks,
            nuclei_templates,
            nuclei_phase,
            template_vars,
            pace,
            tls,
            http,
            proxy,
            rewrite,
            openapi,
            postman,
            har,
            wsdl,
            graphql_schema,
            graphql_url,
            browser,
        } => {
            let fail_threshold = match fail_on.as_deref() {
                Some(raw) => Some(Severity::parse(raw).ok_or_else(|| {
                    anyhow::anyhow!(
                        "invalid severity for --fail-on: '{raw}' (expected high|medium|low|info)"
                    )
                })?),
                None => None,
            };
            let mut extra_checks: Vec<Box<dyn vane_core::active::ActiveCheck>> =
                if checks.is_empty() {
                    Vec::new()
                } else {
                    let loaded = vane_dsl::load_checks_paths(&checks)?;
                    let catalog = vane_checks::TomlCatalog::embedded();
                    for check in &loaded {
                        if catalog.lookup(check.definition_id()).is_none() {
                            anyhow::bail!(
                                "declarative check '{}' references unknown issue_def_id {}",
                                check.check_id(),
                                check.definition_id()
                            );
                        }
                    }
                    eprintln!(
                        "· loaded {} declarative check(s) from {} path(s)",
                        loaded.len(),
                        checks.len()
                    );
                    loaded
                        .into_iter()
                        .map(|c| Box::new(c) as Box<dyn vane_core::active::ActiveCheck>)
                        .collect()
                };
            let phase_override = match nuclei_phase.as_deref() {
                Some(raw) => Some(vane_dsl::nuclei::parse_active_phase(raw)?),
                None => None,
            };
            let mut nuclei_oast = false;
            if !nuclei_templates.is_empty() {
                let vars = parse_template_vars(&template_vars)?;
                let report = vane_dsl::nuclei::load_nuclei_templates_lenient_with_vars(
                    &nuclei_templates,
                    &vars,
                )?;
                const SHOWN: usize = 5;
                for (path, reason) in report.skipped.iter().take(SHOWN) {
                    let reason = reason.lines().next().unwrap_or_default();
                    eprintln!("· skipped Nuclei template {}: {reason}", path.display());
                }
                if report.skipped.len() > SHOWN {
                    eprintln!(
                        "· skipped {} more template(s); run `vane templates check --list-skipped` for reasons",
                        report.skipped.len() - SHOWN
                    );
                }
                let loaded = report.checks.len();
                for check in report.checks {
                    if check.uses_oast() {
                        nuclei_oast = true;
                    }
                    let check = match phase_override {
                        Some(phase) => check.with_phase(phase),
                        None => check,
                    };
                    extra_checks.push(Box::new(check));
                }
                eprintln!(
                    "· loaded {loaded} Nuclei template(s) from {} path(s)",
                    nuclei_templates.len()
                );
            }
            let target: url::Url = url.parse().context("parsing start URL")?;
            let mut cfg = vane_core::preset::resolve_preset(preset.as_deref())?.config;
            if nuclei_oast && !cfg.oast.enabled {
                cfg.oast.enabled = true;
                eprintln!("· OAST listener enabled for Nuclei interactsh placeholders");
            }
            pace.apply(&mut cfg)?;
            tls.apply(&mut cfg);
            http.apply(&mut cfg)?;
            proxy.apply(&mut cfg);
            rewrite.apply(&mut cfg)?;
            for (setting, given) in [
                (&mut cfg.api.openapi, openapi),
                (&mut cfg.api.postman, postman),
                (&mut cfg.api.har, har),
                (&mut cfg.api.wsdl, wsdl),
                (&mut cfg.api.graphql_schema, graphql_schema),
                (&mut cfg.api.graphql_url, graphql_url),
            ] {
                if given.is_some() {
                    *setting = given;
                }
            }
            cfg.browser.enabled |= browser;
            let cancel = tokio_util::sync::CancellationToken::new();
            let cancel_signal = cancel.clone();
            let signal_task = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("· interrupt received; leaving the run unfinished");
                    cancel_signal.cancel();
                }
            });
            let (output, recorded, resumed) = match &store {
                Some(path) => {
                    let db = vane_store::Store::open(path)?;
                    let outcome = vane_audit::run_resumable_scan_with_checks(
                        target,
                        cfg,
                        &db,
                        resume,
                        cancel,
                        |msg| eprintln!("· {msg}"),
                        extra_checks,
                    )
                    .await;
                    signal_task.abort();
                    let outcome = outcome?;
                    (outcome.scan, Some(outcome.recorded), outcome.resumed)
                }
                None => {
                    if resume {
                        signal_task.abort();
                        anyhow::bail!("--resume requires --store <path>");
                    }
                    let output = vane_audit::run_scan_with_checks(
                        target,
                        cfg,
                        cancel,
                        |msg| eprintln!("· {msg}"),
                        extra_checks,
                    )
                    .await;
                    signal_task.abort();
                    (output?, None, false)
                }
            };

            let html_path = format!("{out}.html");
            let json_path = format!("{out}.json");
            let sarif_path = format!("{out}.sarif");
            std::fs::write(
                &html_path,
                vane_report::html(&output.target, &output.findings),
            )
            .with_context(|| format!("writing {html_path}"))?;
            std::fs::write(
                &json_path,
                serde_json::to_string_pretty(&vane_report::json(&output.target, &output.findings))
                    .unwrap(),
            )
            .with_context(|| format!("writing {json_path}"))?;
            std::fs::write(
                &sarif_path,
                serde_json::to_string_pretty(&vane_report::sarif(&output.findings)).unwrap(),
            )
            .with_context(|| format!("writing {sarif_path}"))?;

            println!(
                "vane scan: {} pages, {} findings",
                output.sitemap.pages.len(),
                output.findings.len()
            );
            if let Some(session) = &output.session {
                println!("session: {}", session.message);
            }
            if let Some(reason) = &output.incomplete {
                eprintln!("warning: incomplete scan: {reason}");
            }
            for (sev, n) in vane_report::severity_counts(&output.findings) {
                println!("  {sev}: {n}");
            }
            let oast_findings: Vec<_> = output
                .findings
                .iter()
                .filter(|f| !f.oast.is_empty())
                .collect();
            if !oast_findings.is_empty() {
                println!("out-of-band confirmations: {}", oast_findings.len());
                for f in &oast_findings {
                    let callbacks: Vec<&str> = f.oast.iter().map(|i| i.protocol.as_str()).collect();
                    println!(
                        "  [{}] {} — {} (callbacks: {})",
                        f.severity.as_str(),
                        f.name,
                        f.url,
                        callbacks.join(", ")
                    );
                }
            }
            for f in output.findings.iter().filter(|f| f.oast.is_empty()) {
                println!("  [{}] {} — {}", f.severity.as_str(), f.name, f.url);
            }
            if let (Some(rec), Some(db_path)) = (&recorded, &store) {
                println!(
                    "store: run #{} in {db_path} ({} findings){}",
                    rec.run.id,
                    rec.run.findings_count,
                    if resumed { " [resumed]" } else { "" }
                );
                match rec.delta.previous_run {
                    Some(prev) => {
                        println!(
                            "delta vs run #{prev}: {} new, {} persisting, {} resolved",
                            rec.delta.new.len(),
                            rec.delta.persisting.len(),
                            rec.delta.resolved.len()
                        );
                        for f in &rec.delta.new {
                            println!("  [new] [{}] {} — {}", f.severity.as_str(), f.name, f.url);
                        }
                        for f in &rec.delta.resolved {
                            println!(
                                "  [resolved] [{}] {} — {}",
                                f.severity.as_str(),
                                f.name,
                                f.url
                            );
                        }
                    }
                    None => println!("delta: first recorded run for this target"),
                }
            }
            println!("reports: {html_path}, {json_path}, {sarif_path}");
            if let Some(threshold) = fail_threshold {
                let tripped = output
                    .findings
                    .iter()
                    .filter(|f| f.severity.at_or_above(threshold))
                    .count();
                if tripped > 0 {
                    eprintln!(
                        "policy: failing — {tripped} finding(s) at or above '{}'",
                        threshold.as_str()
                    );
                    std::process::exit(2);
                }
            }
            Ok(())
        }
        Commands::Fuzz(args) => run_fuzz(*args).await,
        Commands::Mcp { preset } => {
            let server = vane_mcp::VaneMcp::from_preset(preset.as_deref())?;
            eprintln!("· vane MCP server on stdio");
            server.serve_stdio().await?;
            Ok(())
        }
    }
}
