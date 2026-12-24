//! Nuclei HTTP template compatibility (`vane-dsl::nuclei`).
//!
//! This is an additive compatibility layer next to Vane's native YAML DSL
//! (`vane-dsl` root module). It parses common ProjectDiscovery Nuclei HTTP
//! templates and compiles each template into an `ActiveCheck` executed by the
//! existing scan runner through the scoped HTTP/OAST interfaces.
//!
//! Supported subset:
//! - `id`, `info` (`name`, `severity`, `description`, `remediation`,
//!   `classification.cwe-id`), `variables`, `http`/`requests` blocks
//! - HTTP requests via `method` + `path` (string or list) or `raw` request(s),
//!   `headers`, `body`, and `payloads` + `attack`
//!   (`batteringram`, `pitchfork`, `clusterbomb`)
//! - Matchers: `status`, `size`, `word`, `regex`, `dsl`, `binary` with
//!   `condition`, `part`, `negative`, `case-insensitive`, and
//!   `matchers-condition`
//! - Regex extractors (`type: regex`, `name`, `part`, `group`) feeding later
//!   requests/blocks; sequential multi-block templates
//! - `{{...}}` variables/helpers, `{{interactsh-url}}` OAST callbacks, and the
//!   safe Nuclei matcher DSL subset (`status_code`, `body`, `header`,
//!   `content_length`, `duration`, `interactsh_*`, `contains`, `regex`, ...)
//!
//! Templates may carry an optional `x-vane-phase` active phase override
//! (default `A2`); the CLI can override every loaded template's phase.
//! Non-HTTP protocols (`dns`, `network`, `ssl`, `code`, ...), workflows/flow,
//! and unsupported matcher/extractor types are rejected by the strict loader
//! (or skipped by the lenient directory loader with a reason).

mod expr;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use anyhow::{bail, Context, Result};
use base64::Engine;
use bytes::Bytes;
use regex::bytes::Regex;
use serde::Deserialize;
use url::Url;

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::issue::{Confidence, Finding, OastInteraction, Severity};
use vane_core::oast::OastSpec;
use vane_core::task::CheckScope;
use vane_core::Phase;

use expr::{
    compile_dsl, eval_dsl, interpolate, rand_string, validate_expression_with,
    validate_placeholders, Expr, Value,
};

/// Reserved namespace for synthetic issue ids derived from Nuclei template ids.
/// `0x4E00_0000 | (fnv1a24(template_id))` — documented in `docs/17-nuclei.md`.
pub const NUCLEI_ISSUE_ID_BASE: u32 = 0x4E00_0000;

type YamlValue = serde_yaml::Value;

const BUILTIN_VARS: &[&str] = &[
    "BaseURL",
    "RootURL",
    "Hostname",
    "Host",
    "Port",
    "Scheme",
    "Path",
    "File",
    "interactsh-url",
    "interactsh_domain",
    "interactsh-id",
    "unix_time",
    "randstr",
    "randstr_1",
    "randstr_2",
    "randstr_3",
    "randstr_4",
    "randstr_5",
];

const DSL_FIELDS: &[&str] = &[
    "status_code",
    "content_length",
    "duration",
    "body",
    "header",
    "all_headers",
    "raw",
    "all",
    "response",
    "interactsh_protocol",
    "interactsh_request",
    "interactsh_response",
];

// ---------------------------------------------------------------- raw model

fn yaml_scalar(v: &YamlValue) -> Option<String> {
    match v {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yaml_strings(v: &YamlValue) -> Vec<String> {
    match v {
        YamlValue::Sequence(items) => items.iter().filter_map(yaml_scalar).collect(),
        other => yaml_scalar(other).into_iter().collect(),
    }
}

fn yaml_scalar_display(v: &YamlValue) -> String {
    yaml_scalar(v).unwrap_or_default()
}

fn de_string_list<'de, D>(d: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = YamlValue::deserialize(d)?;
    Ok(yaml_strings(&v))
}

fn de_u16_list<'de, D>(d: D) -> std::result::Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = YamlValue::deserialize(d)?;
    let mut out = Vec::new();
    for item in yaml_strings(&v) {
        let code = item.trim().parse::<u16>().map_err(|_| {
            serde::de::Error::custom(format!("invalid HTTP status '{item}' in matcher"))
        })?;
        out.push(code);
    }
    Ok(out)
}

fn de_usize_list<'de, D>(d: D) -> std::result::Result<Vec<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = YamlValue::deserialize(d)?;
    let mut out = Vec::new();
    for item in yaml_strings(&v) {
        let n = item
            .trim()
            .parse::<usize>()
            .map_err(|_| serde::de::Error::custom(format!("invalid size '{item}' in matcher")))?;
        out.push(n);
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct RawTemplate {
    id: String,
    info: RawInfo,
    #[serde(default, alias = "requests")]
    http: Vec<RawHttpBlock>,
    #[serde(default)]
    variables: BTreeMap<String, YamlValue>,
    #[serde(default, rename = "x-vane-phase")]
    vane_phase: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Deserialize)]
struct RawInfo {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    reference: Option<YamlValue>,
    #[serde(default)]
    tags: Option<YamlValue>,
    #[serde(default)]
    classification: Option<RawClassification>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Debug, Deserialize)]
struct RawClassification {
    #[serde(default, rename = "cwe-id")]
    cwe_id: Option<YamlValue>,
}

#[derive(Debug, Deserialize)]
struct RawHttpBlock {
    #[serde(default)]
    method: Option<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    path: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    raw: Vec<String>,
    #[serde(default)]
    headers: BTreeMap<String, YamlValue>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    payloads: BTreeMap<String, YamlValue>,
    #[serde(default)]
    attack: Option<String>,
    #[serde(default)]
    matchers: Vec<RawMatcher>,
    #[serde(default, rename = "matchers-condition")]
    matchers_condition: Option<String>,
    #[serde(default)]
    extractors: Vec<RawExtractor>,
    #[serde(default, rename = "stop-at-first-match")]
    stop_at_first_match: bool,
    /// Follow redirects on the same host.
    #[serde(default)]
    redirects: bool,
    /// Follow redirects to any host.
    #[serde(default, rename = "host-redirects")]
    host_redirects: bool,
    #[serde(default, rename = "max-redirects")]
    max_redirects: Option<usize>,
    /// Block id, addressable from `flow` as `http('id')`.
    #[serde(default)]
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawMatcher {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, deserialize_with = "de_u16_list")]
    status: Vec<u16>,
    #[serde(default, deserialize_with = "de_usize_list")]
    size: Vec<usize>,
    #[serde(default, deserialize_with = "de_string_list")]
    words: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    regex: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    dsl: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    binary: Vec<String>,
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    negative: bool,
    #[serde(default, rename = "case-insensitive")]
    case_insensitive: bool,
    /// Gate-only matcher: decides whether the block matched (for `flow`)
    /// but never produces a finding on its own.
    #[serde(default)]
    internal: bool,
}

#[derive(Debug, Deserialize)]
struct RawExtractor {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    part: Option<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    regex: Vec<String>,
    #[serde(default)]
    group: Option<usize>,
    #[serde(default, deserialize_with = "de_string_list")]
    kval: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    json: Vec<String>,
    #[serde(default, deserialize_with = "de_string_list")]
    dsl: Vec<String>,
    /// Value is only stored as a variable, never reported.
    #[serde(default)]
    internal: bool,
}

// --------------------------------------------------------------- compiled model

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Logic {
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attack {
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Body,
    Header,
    All,
    Raw,
    StatusCode,
    InteractshProtocol,
    InteractshRequest,
    InteractshResponse,
    /// One response header by normalised name (`content_type`, `location`).
    Named(String),
    /// A part of the N-th response of this template run (`body_2`).
    Numbered(Box<Part>, usize),
}

/// Lowercase snake identifier (`content_type`, `x_powered_by`): the shape
/// of response-header fields and numbered per-request fields.
fn is_field_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Response headers templates refer to by name (besides any `x_…` header).
const HEADER_FIELDS: &[&str] = &[
    "accept_ranges",
    "access_control_allow_credentials",
    "access_control_allow_headers",
    "access_control_allow_methods",
    "access_control_allow_origin",
    "age",
    "allow",
    "alt_svc",
    "cache_control",
    "connection",
    "content_disposition",
    "content_encoding",
    "content_language",
    "content_location",
    "content_range",
    "content_script_type",
    "content_security_policy",
    "content_type",
    "date",
    "etag",
    "expires",
    "last_modified",
    "link",
    "location",
    "permissions_policy",
    "pragma",
    "proxy_authenticate",
    "referrer_policy",
    "refresh",
    "retry_after",
    "server",
    "server_timing",
    "set_cookie",
    "strict_transport_security",
    "transfer_encoding",
    "upgrade",
    "vary",
    "via",
    "warning",
    "www_authenticate",
];

/// DSL identifiers that resolve against the response rather than template
/// variables: the fixed fields, response headers, and numbered fields of
/// earlier requests (`status_code_1`, `body_2`, `content_type_3`).
///
/// Anything else is rejected at load time. Reading an unknown name as empty
/// would let the template load but never match, or, negated, always match.
fn is_response_field(name: &str) -> bool {
    let known = |n: &str| {
        DSL_FIELDS.contains(&n)
            || HEADER_FIELDS.contains(&n)
            || (n.starts_with("x_") && is_field_ident(n))
    };
    known(name)
        || name
            .rsplit_once('_')
            .is_some_and(|(base, n)| known(base) && n.parse::<usize>().is_ok_and(|n| n >= 1))
}

/// Normalised header name: `Content-Type` → `content_type`.
fn header_key(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('-', "_")
}

#[derive(Debug, Clone)]
struct CompiledRegex {
    raw: String,
    fixed: Option<Regex>,
}

/// Compile a template pattern. In the template format `\w`, `\d`, `\s`, and
/// `\b` are ASCII, which also compiles many times faster than their Unicode
/// versions; patterns that need Unicode (non-ASCII classes) fall back to it.
fn template_regex(pattern: &str) -> std::result::Result<Regex, regex::Error> {
    regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .or_else(|_| Regex::new(pattern))
}

impl CompiledRegex {
    fn compile(raw: String, known_vars: &HashSet<String>, what: &str) -> Result<Self> {
        validate_placeholders(&raw, known_vars).with_context(|| format!("{what} placeholder"))?;
        let fixed = if raw.contains("{{") {
            None
        } else {
            Some(template_regex(&raw).with_context(|| format!("invalid regex {what} '{raw}'"))?)
        };
        Ok(Self { raw, fixed })
    }

    fn is_match(&self, text: &str, vars: &BTreeMap<String, String>) -> bool {
        if let Some(re) = &self.fixed {
            return re.is_match(text.as_bytes());
        }
        let Ok(pattern) = interpolate(&self.raw, vars) else {
            return false;
        };
        template_regex(&pattern)
            .map(|re| re.is_match(text.as_bytes()))
            .unwrap_or(false)
    }

    fn captures(
        &self,
        text: &str,
        vars: &BTreeMap<String, String>,
        group: usize,
    ) -> Option<String> {
        let dynamic;
        let re = if let Some(re) = &self.fixed {
            re
        } else {
            let pattern = interpolate(&self.raw, vars).ok()?;
            dynamic = template_regex(&pattern).ok()?;
            &dynamic
        };
        let caps = re.captures(text.as_bytes())?;
        caps.get(group)
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
    }
}

#[derive(Debug, Clone)]
enum MatcherKind {
    Status(Vec<u16>),
    Size(Vec<usize>),
    Word {
        words: Vec<String>,
        case_insensitive: bool,
    },
    Regex(Vec<CompiledRegex>),
    Dsl(Vec<Expr>),
    Binary(Vec<Vec<u8>>),
}

#[derive(Debug, Clone)]
struct CompiledMatcher {
    kind: MatcherKind,
    part: Part,
    negative: bool,
    condition: Logic,
    internal: bool,
}

#[derive(Debug, Clone)]
enum ExtractorKind {
    Regex {
        regexes: Vec<CompiledRegex>,
        group: usize,
    },
    /// Response header (or cookie) values by key.
    Kval(Vec<String>),
    /// JSON body paths in a `jq`-style subset.
    Json(Vec<JsonPath>),
    /// DSL expressions rendered as strings.
    Dsl(Vec<Expr>),
}

#[derive(Debug, Clone)]
struct CompiledExtractor {
    name: Option<String>,
    part: Part,
    kind: ExtractorKind,
    internal: bool,
}

/// One step of a `jq`-style path: `.key`, `["key"]`, `[0]`, or `[]`.
#[derive(Debug, Clone, PartialEq)]
enum JsonStep {
    Key(String),
    Index(usize),
    Each,
}

type JsonPath = Vec<JsonStep>;

/// Parse the `jq` subset used by templates: `.a.b`, `.a[0]`, `.a[]`,
/// `.["odd key"]`, `.a[].b`. Pipes, filters, and functions are rejected.
fn parse_json_path(src: &str) -> Result<JsonPath> {
    // `.a | .b` is the same as `.a.b`; a trailing `?` only suppresses errors,
    // which path evaluation never raises.
    if src.contains('|') {
        let mut out = Vec::new();
        for stage in src.split('|') {
            let stage = stage.trim();
            if stage == "." {
                continue;
            }
            out.extend(parse_json_path(stage)?);
        }
        return Ok(out);
    }
    let cleaned = src.trim().replace('?', "");
    let s = cleaned.as_str();
    if !s.starts_with('.') {
        bail!("unsupported JSON extractor path '{src}' (expected a jq-style '.a.b' path)");
    }
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        match b[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric()
                        || b[i] == b'_'
                        || b[i] == b'-'
                        || b[i] == b'$')
                {
                    i += 1;
                }
                if i > start {
                    out.push(JsonStep::Key(s[start..i].to_string()));
                }
            }
            b'[' => {
                let end = s[i..]
                    .find(']')
                    .map(|e| i + e)
                    .ok_or_else(|| anyhow::anyhow!("unterminated '[' in JSON path '{src}'"))?;
                let inner = s[i + 1..end].trim();
                if inner.is_empty() {
                    out.push(JsonStep::Each);
                } else if let Ok(n) = inner.parse::<usize>() {
                    out.push(JsonStep::Index(n));
                } else if (inner.starts_with('"') && inner.ends_with('"'))
                    || (inner.starts_with('\'') && inner.ends_with('\''))
                {
                    out.push(JsonStep::Key(inner[1..inner.len() - 1].to_string()));
                } else {
                    bail!("unsupported JSON path segment '[{inner}]' in '{src}'");
                }
                i = end + 1;
            }
            _ => {
                bail!("unsupported JSON extractor path '{src}' (pipes/functions are not supported)")
            }
        }
    }
    Ok(out)
}

/// Evaluate a JSON path; scalars are rendered without quotes, objects and
/// arrays as compact JSON.
fn eval_json_path(value: &serde_json::Value, path: &[JsonStep]) -> Vec<String> {
    let Some((step, rest)) = path.split_first() else {
        return vec![match value {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => return vec![],
            other => other.to_string(),
        }];
    };
    match (step, value) {
        (JsonStep::Key(k), serde_json::Value::Object(m)) => m
            .get(k)
            .map(|v| eval_json_path(v, rest))
            .unwrap_or_default(),
        (JsonStep::Index(n), serde_json::Value::Array(a)) => a
            .get(*n)
            .map(|v| eval_json_path(v, rest))
            .unwrap_or_default(),
        (JsonStep::Each, serde_json::Value::Array(a)) => {
            a.iter().flat_map(|v| eval_json_path(v, rest)).collect()
        }
        (JsonStep::Each, serde_json::Value::Object(m)) => {
            m.values().flat_map(|v| eval_json_path(v, rest)).collect()
        }
        _ => vec![],
    }
}

#[derive(Debug, Clone)]
struct CompiledBlock {
    method: String,
    paths: Vec<String>,
    raw_requests: Vec<String>,
    headers: Vec<(String, String)>,
    body: Option<String>,
    payload_combos: Vec<BTreeMap<String, String>>,
    matchers: Vec<CompiledMatcher>,
    matchers_condition: Logic,
    extractors: Vec<CompiledExtractor>,
    stop_at_first_match: bool,
    uses_oast: bool,
    /// Redirect following: (max hops, allow other hosts). `None` = observe
    /// the first response only.
    redirects: Option<(usize, bool)>,
    id: Option<String>,
}

impl CompiledBlock {
    /// Whether a request of this block may contain a value extracted by an
    /// earlier request of the same block (directly or through a variable).
    fn uses_own_extractions(&self, variables: &BTreeMap<String, String>) -> bool {
        let names = self.extractors.iter().filter_map(|x| x.name.as_deref());
        names.into_iter().any(|name| {
            self.paths
                .iter()
                .chain(&self.raw_requests)
                .chain(self.headers.iter().map(|(_, v)| v))
                .chain(&self.body)
                .chain(self.payload_combos.iter().flat_map(BTreeMap::values))
                .chain(variables.values())
                .any(|text| text.contains("{{") && text.contains(name))
        })
    }

    fn mentions_history(&self) -> bool {
        let numbered = |p: &Part| matches!(p, Part::Numbered(..));
        let in_matchers = self.matchers.iter().any(|m| {
            numbered(&m.part)
                || matches!(&m.kind, MatcherKind::Dsl(e) if e.iter().any(mentions_numbered_field))
        });
        let in_extractors = self.extractors.iter().any(|x| {
            numbered(&x.part)
                || matches!(&x.kind, ExtractorKind::Dsl(e) if e.iter().any(mentions_numbered_field))
        });
        in_matchers || in_extractors
    }
}

#[derive(Debug, Clone)]
struct CompiledTemplate {
    id: String,
    name: String,
    severity: Severity,
    description: String,
    remediation: Option<String>,
    cwe: BTreeSet<String>,
    issue_def_id: u32,
    variables: BTreeMap<String, String>,
    blocks: Vec<CompiledBlock>,
    uses_oast: bool,
    flow: Option<Flow>,
    /// No block has a reporting (non-internal) matcher: extracted values are
    /// the template's result (technology/version detection templates).
    reports_extractions: bool,
    /// Some field refers to an earlier response (`body_1`), so every response
    /// of a run has to be kept.
    needs_history: bool,
    /// Requests a run sends if nothing matches early.
    requests: usize,
    /// Products the template is about, from its tags.
    products: Vec<String>,
}

/// Templates that send more requests than this guess names from a word list.
/// They run only on sites that mention the product they are about.
const WORD_LIST: usize = 300;
/// And beyond this one template takes longer than all others together.
const HUGE_WORD_LIST: usize = 5_000;

/// Tags that say what kind of problem a template looks for, not where.
const GENERAL_TAGS: &[&str] = &[
    "auth-bypass",
    "backup",
    "bruteforce",
    "cache",
    "config",
    "cve",
    "default-login",
    "disclosure",
    "discovery",
    "edb",
    "enum",
    "exposure",
    "file",
    "files",
    "fuzz",
    "fuzzing",
    "headers",
    "injection",
    "intrusive",
    "kev",
    "lfi",
    "lfr",
    "login",
    "logs",
    "misconfig",
    "oast",
    "packetstorm",
    "panel",
    "poisoning",
    "rce",
    "sqli",
    "ssrf",
    "tech",
    "unauth",
    "vkev",
    "vuln",
    "xss",
];

fn products(tags: Option<&YamlValue>) -> Vec<String> {
    let tags = tags.map(yaml_strings).unwrap_or_default();
    tags.iter()
        .flat_map(|t| t.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| t.len() > 2 || t == "wp")
        .filter(|t| !GENERAL_TAGS.contains(&t.as_str()))
        .filter(|t| !(t.starts_with("cve") && t[3..].bytes().all(|b| b.is_ascii_digit())))
        .collect()
}

/// The supported `flow` subset: block invocations combined with `&&`,
/// `||`, parentheses, and `;` sequencing.
#[derive(Debug, Clone, PartialEq)]
enum Flow {
    Call(usize),
    And(Box<Flow>, Box<Flow>),
    Or(Box<Flow>, Box<Flow>),
    Seq(Vec<Flow>),
}

/// Parse a `flow:` expression against the template's blocks (1-based
/// indices or block ids).
fn parse_flow(src: &str, block_ids: &[Option<String>]) -> Result<Flow> {
    struct P<'a> {
        s: &'a [u8],
        i: usize,
        src: &'a str,
        ids: &'a [Option<String>],
    }
    impl P<'_> {
        fn ws(&mut self) {
            while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
                self.i += 1;
            }
        }
        fn eat(&mut self, t: &str) -> bool {
            self.ws();
            if self.s[self.i..].starts_with(t.as_bytes()) {
                self.i += t.len();
                true
            } else {
                false
            }
        }
        fn unsupported(&self) -> anyhow::Error {
            anyhow::anyhow!(
                "unsupported Nuclei template feature 'flow' script (only http(N)/http('id') combined with &&, ||, parentheses, and ';' is supported): '{}'",
                self.src.trim()
            )
        }
        fn seq(&mut self) -> Result<Flow> {
            let mut items = vec![self.or()?];
            while self.eat(";") {
                self.ws();
                if self.i >= self.s.len() {
                    break;
                }
                items.push(self.or()?);
            }
            Ok(if items.len() == 1 {
                items.remove(0)
            } else {
                Flow::Seq(items)
            })
        }
        fn or(&mut self) -> Result<Flow> {
            let mut left = self.and()?;
            while self.eat("||") {
                left = Flow::Or(Box::new(left), Box::new(self.and()?));
            }
            Ok(left)
        }
        fn and(&mut self) -> Result<Flow> {
            let mut left = self.atom()?;
            while self.eat("&&") {
                left = Flow::And(Box::new(left), Box::new(self.atom()?));
            }
            Ok(left)
        }
        fn atom(&mut self) -> Result<Flow> {
            if self.eat("(") {
                let inner = self.or()?;
                if !self.eat(")") {
                    return Err(self.unsupported());
                }
                return Ok(inner);
            }
            if !self.eat("http(") {
                return Err(self.unsupported());
            }
            self.ws();
            let start = self.i;
            let close = self.s[start..]
                .iter()
                .position(|c| *c == b')')
                .map(|p| start + p)
                .ok_or_else(|| self.unsupported())?;
            let arg = self.src[start..close].trim();
            self.i = close + 1;
            let index = if let Ok(n) = arg.parse::<usize>() {
                if n == 0 || n > self.ids.len() {
                    bail!(
                        "flow references http({n}) but the template has {} block(s)",
                        self.ids.len()
                    );
                }
                n - 1
            } else {
                let name = arg.trim_matches(|c| c == '\'' || c == '"');
                self.ids
                    .iter()
                    .position(|id| id.as_deref() == Some(name))
                    .ok_or_else(|| anyhow::anyhow!("flow references unknown block id '{name}'"))?
            };
            Ok(Flow::Call(index))
        }
    }
    let mut p = P {
        s: src.as_bytes(),
        i: 0,
        src,
        ids: block_ids,
    };
    let flow = p.seq()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.unsupported());
    }
    Ok(flow)
}

/// One compiled Nuclei HTTP template usable as an active check.
#[derive(Debug, Clone)]
pub struct NucleiCheck {
    template: CompiledTemplate,
    phase: Phase,
    always: bool,
}

impl NucleiCheck {
    pub fn template_id(&self) -> &str {
        &self.template.id
    }

    pub fn template_name(&self) -> &str {
        &self.template.name
    }

    /// Override the Vane phase gate for this template.
    pub fn with_phase(mut self, phase: Phase) -> Self {
        self.phase = phase;
        self
    }

    /// Run on every site, however many requests it takes.
    pub fn always(mut self) -> Self {
        self.always = true;
        self
    }
}

/// Result of a lenient directory load (unsupported templates are reported
/// instead of failing the whole load).
#[derive(Debug, Default)]
pub struct NucleiLoadReport {
    pub checks: Vec<NucleiCheck>,
    pub skipped: Vec<(PathBuf, String)>,
}

fn synthetic_issue_id(template_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in template_id.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    NUCLEI_ISSUE_ID_BASE | (hash & 0x00ff_ffff)
}

fn parse_logic(value: Option<&str>, default: Logic, what: &str) -> Result<Logic> {
    match value.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok(default),
        Some(s) if s == "and" => Ok(Logic::And),
        Some(s) if s == "or" => Ok(Logic::Or),
        Some(other) => bail!("invalid {what} '{other}' (expected and|or)"),
    }
}

fn parse_part(value: Option<&str>) -> Result<Part> {
    let Some(raw) = value else {
        return Ok(Part::Body);
    };
    let lowered = raw.trim().to_ascii_lowercase();
    Ok(match lowered.as_str() {
        "body" => Part::Body,
        "header" | "all_headers" | "headers" => Part::Header,
        "all" | "response" => Part::All,
        "raw" => Part::Raw,
        "status_code" | "status" => Part::StatusCode,
        "interactsh_protocol" => Part::InteractshProtocol,
        "interactsh_request" => Part::InteractshRequest,
        "interactsh_response" => Part::InteractshResponse,
        other => {
            if let Some((base, n)) = other.rsplit_once('_') {
                if let Ok(index) = n.parse::<usize>() {
                    if index >= 1 && !base.is_empty() {
                        return Ok(Part::Numbered(Box::new(parse_part(Some(base))?), index));
                    }
                }
            }
            if is_field_ident(other) {
                Part::Named(other.to_string())
            } else {
                bail!("unsupported Nuclei matcher/extractor part '{other}'")
            }
        }
    })
}

fn parse_severity(value: Option<&str>) -> Severity {
    match value.unwrap_or("info").trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn parse_attack(value: Option<&str>, payload_keys: usize) -> Result<Attack> {
    let Some(raw) = value else {
        return Ok(if payload_keys <= 1 {
            Attack::BatteringRam
        } else {
            Attack::ClusterBomb
        });
    };
    match raw.trim().to_ascii_lowercase().replace('-', "").as_str() {
        "batteringram" => Ok(Attack::BatteringRam),
        "pitchfork" => Ok(Attack::Pitchfork),
        "clusterbomb" => Ok(Attack::ClusterBomb),
        other => bail!("unsupported Nuclei attack type '{other}' (expected batteringram|pitchfork|clusterbomb)"),
    }
}

fn payload_combinations(
    payloads: &BTreeMap<String, Vec<String>>,
    attack: Attack,
) -> Result<Vec<BTreeMap<String, String>>> {
    const MAX_COMBOS: usize = 10_000;
    if payloads.is_empty() {
        return Ok(vec![BTreeMap::new()]);
    }
    if payloads.values().any(|v| v.is_empty()) {
        bail!("payload set must not be empty");
    }
    let keys: Vec<String> = payloads.keys().cloned().collect();
    let mut combos = Vec::new();
    match attack {
        Attack::BatteringRam => {
            if payloads.len() != 1 {
                bail!(
                    "attack: batteringram requires one payload set (got {}); use pitchfork or clusterbomb",
                    payloads.len()
                );
            }
            let key = &keys[0];
            for value in &payloads[key] {
                let mut map = BTreeMap::new();
                map.insert(key.clone(), value.clone());
                combos.push(map);
            }
        }
        Attack::Pitchfork => {
            let len = payloads.values().map(Vec::len).min().unwrap_or(0);
            for index in 0..len {
                let mut map = BTreeMap::new();
                for key in &keys {
                    let value = payloads
                        .get(key)
                        .and_then(|values| values.get(index))
                        .cloned()
                        .unwrap_or_default();
                    map.insert(key.clone(), value);
                }
                combos.push(map);
            }
        }
        Attack::ClusterBomb => {
            let mut total = 1usize;
            for set in payloads.values() {
                total = total
                    .checked_mul(set.len())
                    .ok_or_else(|| anyhow::anyhow!("payload combination count overflows"))?;
            }
            if total > MAX_COMBOS {
                bail!("Nuclei payload combination count {total} exceeds safety cap {MAX_COMBOS}");
            }
            let mut indices = vec![0usize; keys.len()];
            loop {
                let mut map = BTreeMap::new();
                for (i, key) in keys.iter().enumerate() {
                    map.insert(key.clone(), payloads[key][indices[i]].clone());
                }
                combos.push(map);
                let mut k = keys.len();
                let mut done = true;
                while k > 0 {
                    k -= 1;
                    indices[k] += 1;
                    if indices[k] < payloads[&keys[k]].len() {
                        done = false;
                        break;
                    }
                    indices[k] = 0;
                }
                if done {
                    break;
                }
            }
        }
    }
    Ok(combos)
}

/// Binary needles are hex (`504B0304`), the template format's encoding. Text
/// that is not hex is accepted as base64, which earlier Vane releases used.
fn decode_binary_needle(encoded: &str) -> Result<Vec<u8>> {
    let hex: Vec<u8> = encoded
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !hex.is_empty() && hex.len().is_multiple_of(2) && hex.iter().all(u8::is_ascii_hexdigit) {
        let digit = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
        return Ok(hex
            .chunks(2)
            .map(|p| digit(p[0]) << 4 | digit(p[1]))
            .collect());
    }
    base64::engine::general_purpose::STANDARD
        .decode(encoded.trim().as_bytes())
        .with_context(|| format!("binary matcher '{encoded}' is neither hex nor base64"))
}

/// Replace payload lists given as a file path with the file's lines, which is
/// what a scalar path means in the template format. Runs before compilation,
/// where the template's own location is known.
///
/// Templates are third-party input and payloads are sent to the target, so
/// only relative paths inside the template library resolve: next to the
/// template or in a parent folder up to `root`, plus the library's shared
/// `helpers/` folder when only a subfolder of the library was passed.
fn load_payload_files(raw: &mut RawTemplate, file: &Path, root: &Path) -> Result<()> {
    for payloads in raw.http.iter_mut().map(|b| &mut b.payloads) {
        for (name, value) in payloads.iter_mut() {
            let YamlValue::String(spec) = &*value else {
                continue;
            };
            if spec.contains('\n') {
                let lines = spec.lines().filter(|l| !l.is_empty());
                *value = YamlValue::Sequence(lines.map(YamlValue::from).collect());
                continue;
            }
            let is_list = Path::new(spec.trim())
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "txt" | "csv" | "lst"));
            if !is_list {
                continue;
            }
            let path = find_payload_file(spec.trim(), file, root)
                .with_context(|| format!("payload '{name}'"))?;
            let text = std::fs::read(&path)
                .with_context(|| format!("payload '{name}': reading {}", path.display()))?;
            let text = String::from_utf8_lossy(&text);
            let lines = text.lines().filter(|l| !l.is_empty());
            *value = YamlValue::Sequence(lines.map(YamlValue::from).collect());
        }
    }
    Ok(())
}

fn find_payload_file(spec: &str, file: &Path, root: &Path) -> Result<PathBuf> {
    let relative = Path::new(spec);
    let plain = relative
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)));
    if !plain {
        bail!("payload file '{spec}' must be a relative path inside the template library");
    }
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let start = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
    let mut inside = true;
    for dir in start.ancestors().skip(1) {
        if !inside && !relative.starts_with("helpers") {
            break;
        }
        // A symlink must not lead out of the folder it was found through.
        if let Ok(found) = dir.join(relative).canonicalize() {
            if found.is_file() && found.starts_with(dir) {
                return Ok(found);
            }
        }
        inside &= dir != root;
    }
    bail!("payload file '{spec}' not found in the template library")
}

fn compile_matcher(
    raw: RawMatcher,
    known_vars: &HashSet<String>,
    index: usize,
) -> Result<CompiledMatcher> {
    let kind = raw.kind.trim().to_ascii_lowercase();
    let condition = parse_logic(raw.condition.as_deref(), Logic::Or, "matcher condition")
        .with_context(|| format!("matcher #{index}"))?;
    let part = parse_part(raw.part.as_deref()).with_context(|| format!("matcher #{index}"))?;
    let mkind = match kind.as_str() {
        "status" => {
            if raw.status.is_empty() {
                bail!("status matcher requires a non-empty `status` list");
            }
            MatcherKind::Status(raw.status)
        }
        "size" => {
            if raw.size.is_empty() {
                bail!("size matcher requires a non-empty `size` list");
            }
            MatcherKind::Size(raw.size)
        }
        "word" => {
            if raw.words.is_empty() {
                bail!("word matcher requires a non-empty `words` list");
            }
            validate_strings(&raw.words, known_vars, "word matcher")?;
            MatcherKind::Word {
                words: raw.words,
                case_insensitive: raw.case_insensitive,
            }
        }
        "regex" => {
            if raw.regex.is_empty() {
                bail!("regex matcher requires a non-empty `regex` list");
            }
            let mut compiled = Vec::with_capacity(raw.regex.len());
            for pattern in raw.regex {
                compiled.push(CompiledRegex::compile(
                    pattern,
                    known_vars,
                    "regex matcher",
                )?);
            }
            MatcherKind::Regex(compiled)
        }
        "dsl" => {
            if raw.dsl.is_empty() {
                bail!("dsl matcher requires a non-empty `dsl` list");
            }
            let mut exprs = Vec::with_capacity(raw.dsl.len());
            for source in &raw.dsl {
                let ast = compile_dsl(source)?;
                validate_expression_with(&ast, known_vars, &is_response_field)
                    .with_context(|| format!("DSL matcher '{source}'"))?;
                exprs.push(ast);
            }
            MatcherKind::Dsl(exprs)
        }
        "binary" => {
            if raw.binary.is_empty() {
                bail!("binary matcher requires a non-empty `binary` list");
            }
            let mut needles = Vec::with_capacity(raw.binary.len());
            for encoded in &raw.binary {
                needles.push(decode_binary_needle(encoded)?);
            }
            MatcherKind::Binary(needles)
        }
        other => bail!("unsupported Nuclei matcher type '{other}'"),
    };
    Ok(CompiledMatcher {
        kind: mkind,
        part,
        negative: raw.negative,
        condition,
        internal: raw.internal,
    })
}

fn compile_extractors(
    raw: Vec<RawExtractor>,
    known_vars: &HashSet<String>,
) -> Result<Vec<CompiledExtractor>> {
    let mut out = Vec::new();
    for (index, extractor) in raw.into_iter().enumerate() {
        let kind = extractor.kind.trim().to_ascii_lowercase();
        let default_part = if kind == "kval" { Some("header") } else { None };
        let part = parse_part(extractor.part.as_deref().or(default_part))
            .with_context(|| format!("extractor #{index}"))?;
        let compiled = match kind.as_str() {
            "regex" => {
                if extractor.regex.is_empty() {
                    bail!("regex extractor at index {index} has no `regex` list");
                }
                let group = extractor.group.unwrap_or(0);
                let mut regexes = Vec::new();
                for pattern in extractor.regex {
                    let compiled = CompiledRegex::compile(pattern, known_vars, "regex extractor")
                        .with_context(|| format!("extractor #{index}"))?;
                    if let Some(re) = &compiled.fixed {
                        if group >= re.captures_len() {
                            bail!(
                                "extractor group {group} exceeds capture groups in regex '{}'",
                                compiled.raw
                            );
                        }
                    }
                    regexes.push(compiled);
                }
                ExtractorKind::Regex { regexes, group }
            }
            "kval" => {
                if extractor.kval.is_empty() {
                    bail!("kval extractor at index {index} has no `kval` list");
                }
                ExtractorKind::Kval(extractor.kval.iter().map(|k| header_key(k)).collect())
            }
            "json" => {
                if extractor.json.is_empty() {
                    bail!("json extractor at index {index} has no `json` list");
                }
                let mut paths = Vec::new();
                for p in &extractor.json {
                    paths.push(parse_json_path(p).with_context(|| format!("extractor #{index}"))?);
                }
                ExtractorKind::Json(paths)
            }
            "dsl" => {
                if extractor.dsl.is_empty() {
                    bail!("dsl extractor at index {index} has no `dsl` list");
                }
                let mut exprs = Vec::new();
                for source in &extractor.dsl {
                    let ast = compile_dsl(source)?;
                    validate_expression_with(&ast, known_vars, &is_response_field)
                        .with_context(|| format!("DSL extractor '{source}'"))?;
                    exprs.push(ast);
                }
                ExtractorKind::Dsl(exprs)
            }
            _ => bail!(
                "unsupported Nuclei extractor type '{}' at index {index}",
                extractor.kind
            ),
        };
        out.push(CompiledExtractor {
            name: extractor.name,
            part,
            kind: compiled,
            internal: extractor.internal,
        });
    }
    Ok(out)
}

fn string_mentions_interactsh(value: &str) -> bool {
    value.to_ascii_lowercase().contains("interactsh")
}

fn matcher_mentions_interactsh(raw: &RawMatcher) -> bool {
    raw.part
        .as_deref()
        .map(string_mentions_interactsh)
        .unwrap_or(false)
        || raw
            .dsl
            .iter()
            .chain(raw.words.iter())
            .chain(raw.regex.iter())
            .any(|s| string_mentions_interactsh(s))
}

fn validate_strings(strings: &[String], known_vars: &HashSet<String>, what: &str) -> Result<()> {
    for value in strings {
        validate_placeholders(value, known_vars).with_context(|| format!("{what}: '{value}'"))?;
    }
    Ok(())
}

fn compile_template(
    raw: RawTemplate,
    phase_override: Option<Phase>,
    external_vars: &BTreeMap<String, String>,
) -> Result<NucleiCheck> {
    let id = raw.id.trim().to_string();
    if id.is_empty() {
        bail!("Nuclei template id must not be empty");
    }
    if id.chars().any(char::is_whitespace) {
        bail!("Nuclei template id '{id}' must not contain whitespace");
    }
    let unsupported = [
        "dns",
        "network",
        "tcp",
        "ssl",
        "websocket",
        "file",
        "code",
        "javascript",
        "headless",
        "whois",
        "workflows",
    ];
    if let Some(key) = unsupported.iter().find(|k| raw.extra.contains_key(**k)) {
        bail!("unsupported Nuclei template feature '{key}' (HTTP templates only)");
    }
    if raw.http.is_empty() {
        bail!("Nuclei template '{id}' contains no HTTP request blocks (http/requests)");
    }

    let phase = if let Some(phase) = phase_override {
        phase
    } else if let Some(raw_phase) = raw.vane_phase.as_deref() {
        parse_active_phase(raw_phase)
            .with_context(|| format!("template '{id}': invalid x-vane-phase '{raw_phase}'"))?
    } else {
        Phase::A2
    };

    let mut variables = BTreeMap::new();
    for (name, value) in &raw.variables {
        let scalar = yaml_scalar(value)
            .ok_or_else(|| anyhow::anyhow!("template '{id}': variables.{name} must be a scalar"))?;
        variables.insert(name.clone(), scalar);
    }
    // Runtime inputs (`--var name=value`) override template defaults.
    for (name, value) in external_vars {
        variables.insert(name.clone(), value.clone());
    }

    let mut known_vars: HashSet<String> = BUILTIN_VARS.iter().map(|s| s.to_string()).collect();
    known_vars.extend(variables.keys().cloned());
    known_vars.extend(external_vars.keys().cloned());
    for block in &raw.http {
        known_vars.extend(block.payloads.keys().cloned());
        for extractor in &block.extractors {
            if let Some(name) = &extractor.name {
                known_vars.insert(name.clone());
            }
        }
    }
    validate_strings(
        &variables.values().cloned().collect::<Vec<_>>(),
        &known_vars,
        "template variables",
    )?;

    let mut blocks = Vec::new();
    let mut uses_oast = false;
    let mut has_matchers = false;
    let mut has_reporting_extractors = false;
    for (block_index, mut block) in raw.http.into_iter().enumerate() {
        let block_ctx =
            |msg: &str| format!("template '{id}' http block #{}: {msg}", block_index + 1);
        let method = block
            .method
            .take()
            .unwrap_or_else(|| "GET".to_string())
            .trim()
            .to_ascii_uppercase();
        if method.is_empty() {
            bail!("{}", block_ctx("empty HTTP method"));
        }
        if block.path.is_empty() && block.raw.is_empty() {
            bail!("{}", block_ctx("no path or raw request"));
        }
        validate_strings(&block.path, &known_vars, "request path")?;
        validate_strings(&block.raw, &known_vars, "raw request")?;
        if let Some(body) = &block.body {
            validate_placeholders(body, &known_vars).context("request body placeholder")?;
        }
        let mut headers = Vec::new();
        for (name, value) in &block.headers {
            let value = yaml_scalar_display(value);
            if name.trim().is_empty() {
                bail!("{}", block_ctx("empty header name"));
            }
            validate_placeholders(&value, &known_vars)
                .with_context(|| format!("header '{name}' placeholder"))?;
            headers.push((name.trim().to_string(), value));
        }
        let mut payloads = BTreeMap::new();
        for (name, values) in &block.payloads {
            let list = yaml_strings(values);
            if list.is_empty() {
                bail!("{}", block_ctx(&format!("payload '{name}' has no values")));
            }
            payloads.insert(name.clone(), list);
        }
        let attack = parse_attack(block.attack.as_deref(), payloads.len())
            .with_context(|| block_ctx("attack type"))?;
        let payload_combos =
            payload_combinations(&payloads, attack).with_context(|| block_ctx("payloads"))?;
        let mut block_uses_oast = block
            .path
            .iter()
            .chain(block.raw.iter())
            .chain(headers.iter().map(|(_, v)| v))
            .chain(block.body.iter())
            .chain(variables.values())
            .chain(payloads.values().flatten())
            .any(|s| string_mentions_interactsh(s))
            || block.matchers.iter().any(matcher_mentions_interactsh);
        let matchers_condition = parse_logic(
            block.matchers_condition.as_deref(),
            Logic::Or,
            "matchers-condition",
        )
        .with_context(|| block_ctx("matchers-condition"))?;
        let mut matchers = Vec::with_capacity(block.matchers.len());
        for (i, raw_matcher) in block.matchers.into_iter().enumerate() {
            if matcher_mentions_interactsh(&raw_matcher) {
                block_uses_oast = true;
            }
            matchers.push(
                compile_matcher(raw_matcher, &known_vars, i)
                    .with_context(|| block_ctx(&format!("matcher #{}", i + 1)))?,
            );
        }
        has_matchers |= !matchers.is_empty();
        let extractors = compile_extractors(block.extractors, &known_vars)
            .with_context(|| block_ctx("extractors"))?;
        has_reporting_extractors |= extractors.iter().any(|e| !e.internal);
        uses_oast |= block_uses_oast;
        let redirects = if block.redirects || block.host_redirects {
            Some((
                block.max_redirects.unwrap_or(10).min(20),
                block.host_redirects,
            ))
        } else {
            None
        };
        blocks.push(CompiledBlock {
            method,
            paths: block.path,
            raw_requests: block.raw,
            headers,
            body: block.body,
            payload_combos,
            matchers,
            matchers_condition,
            extractors,
            stop_at_first_match: block.stop_at_first_match,
            uses_oast: block_uses_oast,
            redirects,
            id: block.id.clone(),
        });
    }
    if !has_matchers && !has_reporting_extractors {
        bail!("Nuclei template '{id}' has no matchers");
    }
    let flow = match raw.extra.get("flow") {
        None => None,
        Some(value) => {
            let src = yaml_scalar(value)
                .ok_or_else(|| anyhow::anyhow!("template '{id}': flow must be a string"))?;
            let ids: Vec<Option<String>> = blocks.iter().map(|b| b.id.clone()).collect();
            Some(parse_flow(&src, &ids).with_context(|| format!("template '{id}'"))?)
        }
    };

    let name = raw
        .info
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&id)
        .to_string();
    let severity = parse_severity(raw.info.severity.as_deref());
    let description = raw.info.description.unwrap_or_default();
    let remediation = raw
        .info
        .remediation
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut cwe = BTreeSet::new();
    if let Some(cwe_value) = raw
        .info
        .classification
        .as_ref()
        .and_then(|c| c.cwe_id.as_ref())
    {
        for item in yaml_strings(cwe_value) {
            let item = item.trim().to_ascii_uppercase();
            if !item.is_empty() {
                if item.starts_with("CWE-") {
                    cwe.insert(item);
                } else if item.chars().all(|c| c.is_ascii_digit()) {
                    cwe.insert(format!("CWE-{item}"));
                } else {
                    cwe.insert(item);
                }
            }
        }
    }
    // `info.reference`, `info.tags`, and unknown benign info fields are parsed
    // for compatibility but not carried into Finding metadata yet.
    let _ = (&raw.info.reference, &raw.info.tags, &raw.info.extra);

    let template = CompiledTemplate {
        requests: blocks
            .iter()
            .map(|b| (b.paths.len() + b.raw_requests.len()) * b.payload_combos.len())
            .sum(),
        products: products(raw.info.tags.as_ref()),
        issue_def_id: synthetic_issue_id(&id),
        id,
        name,
        severity,
        description,
        remediation,
        cwe,
        variables,
        needs_history: blocks.iter().any(CompiledBlock::mentions_history),
        reports_extractions: !blocks
            .iter()
            .any(|b| b.matchers.iter().any(|m| !m.internal)),
        blocks,
        uses_oast,
        flow,
    };
    Ok(NucleiCheck {
        template,
        phase,
        always: false,
    })
}

// ------------------------------------------------------------------ loading

fn parse_yaml_docs(yaml: &str) -> Result<Vec<NucleiCheck>> {
    parse_yaml_docs_with(yaml, &BTreeMap::new(), None)
}

/// `source` is the template file and the library root it was loaded from;
/// inline YAML has neither and cannot refer to payload files.
fn parse_yaml_docs_with(
    yaml: &str,
    vars: &BTreeMap<String, String>,
    source: Option<(&Path, &Path)>,
) -> Result<Vec<NucleiCheck>> {
    let mut out = Vec::new();
    for document in serde_yaml::Deserializer::from_str(yaml) {
        let mut raw = RawTemplate::deserialize(document).context("parsing Nuclei template YAML")?;
        if let Some((file, root)) = source {
            load_payload_files(&mut raw, file, root)?;
        }
        out.push(compile_template(raw, None, vars)?);
    }
    if out.is_empty() {
        bail!("no Nuclei templates found in YAML input");
    }
    Ok(out)
}

/// Parse one YAML string (single or multi-document) into Nuclei checks.
pub fn load_nuclei_templates(yaml: &str) -> Result<Vec<NucleiCheck>> {
    let checks = parse_yaml_docs(yaml)?;
    check_unique(&checks)?;
    Ok(checks)
}

fn check_unique(checks: &[NucleiCheck]) -> Result<()> {
    let mut ids: HashSet<String> = HashSet::new();
    let mut synthetic: HashSet<u32> = HashSet::new();
    for check in checks {
        if !ids.insert(check.template.id.clone()) {
            bail!("duplicate Nuclei template id '{}'", check.template.id);
        }
        if !synthetic.insert(check.template.issue_def_id) {
            bail!(
                "Nuclei template id '{}' collides with another template's synthetic issue id {}",
                check.template.id,
                check.template.issue_def_id
            );
        }
    }
    Ok(())
}

/// Every `.yaml`/`.yml` file under `dir`, recursively (template libraries
/// are organised in nested folders). Hidden directories such as `.git` are
/// skipped. Sorted for deterministic load order.
fn yaml_files_in_dir(dir: &Path) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<()> {
        if depth > 32 {
            return Ok(());
        }
        let entries = std::fs::read_dir(dir)
            .with_context(|| format!("reading Nuclei template directory {}", dir.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let hidden = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'));
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                if !hidden {
                    walk(&path, out, depth + 1)?;
                }
            } else if ft.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| matches!(e.to_ascii_lowercase().as_str(), "yaml" | "yml"))
                    .unwrap_or(false)
            {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, &mut files, 0)?;
    files.sort();
    if files.is_empty() {
        bail!("no .yaml/.yml Nuclei templates in {}", dir.display());
    }
    Ok(files)
}

fn load_template_file(path: &Path) -> Result<Vec<NucleiCheck>> {
    let root = path.parent().unwrap_or(Path::new("."));
    load_template_file_with(path, root, &BTreeMap::new())
}

fn load_template_file_with(
    path: &Path,
    root: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<NucleiCheck>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading Nuclei template {}", path.display()))?;
    parse_yaml_docs_with(&text, vars, Some((path, root)))
        .with_context(|| format!("loading Nuclei template {}", path.display()))
}

/// Map `items` on all cores, keeping their order.
fn parallel_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut results: Vec<(usize, R)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(items.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(item) = items.get(i) else {
                            return out;
                        };
                        out.push((i, f(item)));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("template loader panicked"))
            .collect()
    });
    results.sort_by_key(|(i, _)| *i);
    results.into_iter().map(|(_, r)| r).collect()
}

/// Strictly load one file or every `.yaml`/`.yml` file in a directory.
pub fn load_nuclei_templates_path(path: &Path) -> Result<Vec<NucleiCheck>> {
    let files = if path.is_dir() {
        yaml_files_in_dir(path)?
    } else {
        vec![path.to_path_buf()]
    };
    let mut all = Vec::new();
    for file in files {
        all.extend(load_template_file(&file)?);
    }
    check_unique(&all)?;
    Ok(all)
}

/// Strictly load every file/directory in `paths`; duplicate template ids fail.
pub fn load_nuclei_templates_paths<P: AsRef<Path>>(paths: &[P]) -> Result<Vec<NucleiCheck>> {
    let mut all = Vec::new();
    for path in paths {
        all.extend(load_nuclei_templates_path(path.as_ref())?);
    }
    check_unique(&all)?;
    Ok(all)
}

/// Load paths leniently: explicit files must parse; unsupported/broken files
/// inside directories are returned in `skipped` instead of aborting the load.
pub fn load_nuclei_templates_lenient<P: AsRef<Path>>(paths: &[P]) -> Result<NucleiLoadReport> {
    load_nuclei_templates_lenient_with_vars(paths, &BTreeMap::new())
}

/// [`load_nuclei_templates_lenient`] with runtime variables (`--var`), which
/// satisfy template placeholders that expect user input (credentials,
/// tokens, usernames).
pub fn load_nuclei_templates_lenient_with_vars<P: AsRef<Path>>(
    paths: &[P],
    vars: &BTreeMap<String, String>,
) -> Result<NucleiLoadReport> {
    let mut report = NucleiLoadReport::default();
    let mut loaded: Vec<(NucleiCheck, PathBuf)> = Vec::new();
    for path in paths {
        let path = path.as_ref();
        if path.is_dir() {
            let files = yaml_files_in_dir(path)?;
            let results = parallel_map(&files, |file| load_template_file_with(file, path, vars));
            for (file, result) in files.into_iter().zip(results) {
                match result {
                    Ok(checks) => loaded.extend(checks.into_iter().map(|c| (c, file.clone()))),
                    Err(err) => report.skipped.push((file, format!("{err:#}"))),
                }
            }
        } else {
            let checks =
                load_template_file_with(path, path.parent().unwrap_or(Path::new(".")), vars)?;
            // Named one by one, a template is wanted.
            let checks = checks.into_iter().map(NucleiCheck::always);
            loaded.extend(checks.map(|c| (c, path.to_path_buf())));
        }
    }
    // Libraries contain the occasional duplicate id: keep the first and skip
    // the rest instead of rejecting the whole load.
    let mut ids: HashSet<String> = HashSet::new();
    let mut synthetic: HashSet<u32> = HashSet::new();
    let mut kept = Vec::with_capacity(loaded.len());
    for (check, file) in loaded {
        if !ids.insert(check.template.id.clone()) {
            report.skipped.push((
                file,
                format!("duplicate template id '{}'", check.template.id),
            ));
        } else if !synthetic.insert(check.template.issue_def_id) {
            report.skipped.push((
                file,
                format!(
                    "template id '{}' collides with another template's synthetic issue id",
                    check.template.id
                ),
            ));
        } else {
            kept.push((check, file));
        }
    }
    Ok(NucleiLoadReport {
        checks: kept.into_iter().map(|(c, _)| c).collect(),
        skipped: report.skipped,
    })
}

/// Request-block keys the runtime implements. Anything else in a block is
/// accepted by the parser but has no effect.
const IMPLEMENTED_BLOCK_KEYS: &[&str] = &[
    "redirects",
    "host-redirects",
    "max-redirects",
    // Numbered per-request fields (`body_1`) are always available.
    "req-condition",
    // The scan's cookie jar already carries cookies across requests.
    "cookie-reuse",
    "method",
    "path",
    "raw",
    "headers",
    "body",
    "payloads",
    "attack",
    "matchers",
    "matchers-condition",
    "extractors",
    "stop-at-first-match",
    "id",
    "name",
];

/// Per-file compatibility outcome for a template library.
#[derive(Debug, Clone)]
pub enum TemplateOutcome {
    /// Loaded; lists request-block keys that are accepted but ignored, so the
    /// template may behave differently than its author intended.
    Loaded { ignored_keys: Vec<String> },
    /// Not loadable, with the reason.
    Skipped { reason: String },
}

/// Compatibility audit of one or more template files/directories without
/// running anything.
#[derive(Debug, Default)]
pub struct TemplateAudit {
    pub files: Vec<(PathBuf, TemplateOutcome)>,
}

impl TemplateAudit {
    pub fn loaded(&self) -> usize {
        self.files
            .iter()
            .filter(|(_, o)| matches!(o, TemplateOutcome::Loaded { .. }))
            .count()
    }

    pub fn loaded_exact(&self) -> usize {
        self.files
            .iter()
            .filter(|(_, o)| matches!(o, TemplateOutcome::Loaded { ignored_keys } if ignored_keys.is_empty()))
            .count()
    }
}

/// Load every template under `paths` (recursively) and classify each file.
pub fn audit_templates<P: AsRef<Path>>(paths: &[P]) -> Result<TemplateAudit> {
    audit_templates_with_vars(paths, &BTreeMap::new())
}

/// [`audit_templates`] with runtime variables.
pub fn audit_templates_with_vars<P: AsRef<Path>>(
    paths: &[P],
    vars: &BTreeMap<String, String>,
) -> Result<TemplateAudit> {
    let mut audit = TemplateAudit::default();
    let mut ids: HashSet<String> = HashSet::new();
    for path in paths {
        let path = path.as_ref();
        let files = if path.is_dir() {
            yaml_files_in_dir(path)?
        } else {
            vec![path.to_path_buf()]
        };
        let root = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(Path::new("."))
        };
        let results = parallel_map(&files, |file| {
            let text = std::fs::read_to_string(file).context("unreadable")?;
            let checks = parse_yaml_docs_with(&text, vars, Some((file, root)))?;
            anyhow::Ok((checks, ignored_block_keys(&text)))
        });
        for (file, result) in files.into_iter().zip(results) {
            let outcome = match result {
                Ok((checks, ignored_keys)) => {
                    if let Some(dup) = checks.iter().find(|c| !ids.insert(c.template.id.clone())) {
                        TemplateOutcome::Skipped {
                            reason: format!("duplicate template id '{}'", dup.template.id),
                        }
                    } else {
                        TemplateOutcome::Loaded { ignored_keys }
                    }
                }
                Err(e) => TemplateOutcome::Skipped {
                    reason: format!("{e:#}"),
                },
            };
            audit.files.push((file, outcome));
        }
    }
    Ok(audit)
}

/// Request-block keys present in `yaml` that the runtime does not implement.
fn ignored_block_keys(yaml: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(yaml) {
        let Ok(value) = YamlValue::deserialize(doc) else {
            continue;
        };
        for section in ["http", "requests"] {
            let Some(YamlValue::Sequence(blocks)) = value.get(section) else {
                continue;
            };
            for block in blocks {
                let Some(map) = block.as_mapping() else {
                    continue;
                };
                for key in map.keys().filter_map(|k| k.as_str()) {
                    if !IMPLEMENTED_BLOCK_KEYS.contains(&key) && !out.iter().any(|k| k == key) {
                        out.push(key.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out
}

// ------------------------------------------------------------------ runtime

fn builtin_vars(url: &Url) -> BTreeMap<String, String> {
    let scheme = url.scheme().to_string();
    let host = url.host_str().unwrap_or("").to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let origin = format!("{scheme}://{authority}");
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let file = path.rsplit('/').next().unwrap_or("");
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());
    let mut vars = BTreeMap::new();
    vars.insert("BaseURL".into(), origin.clone());
    vars.insert("RootURL".into(), origin);
    vars.insert("Hostname".into(), authority);
    vars.insert("Host".into(), host);
    vars.insert("Port".into(), port.to_string());
    vars.insert("Scheme".into(), scheme);
    vars.insert("Path".into(), path.to_string());
    vars.insert("File".into(), file.to_string());
    vars.insert("unix_time".into(), unix);
    vars.insert("randstr".into(), rand_string(8, "alnum"));
    // Numbered random strings stay stable for the whole template run, so a
    // value sent in one request can be matched in a later one.
    for n in 1..=5 {
        vars.insert(format!("randstr_{n}"), rand_string(12, "alnum"));
    }
    vars
}

fn resolve_vars(
    template: &CompiledTemplate,
    base: &BTreeMap<String, String>,
    extracted: &BTreeMap<String, String>,
    combo: &BTreeMap<String, String>,
    oast_vars: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut vars = base.clone();
    for (k, v) in oast_vars {
        vars.insert(k.clone(), v.clone());
    }
    for (k, v) in extracted {
        vars.insert(k.clone(), v.clone());
    }
    for _ in 0..16 {
        let mut changed = false;
        for (key, raw) in &template.variables {
            if let Ok(value) = interpolate(raw, &vars) {
                if vars.get(key) != Some(&value) {
                    vars.insert(key.clone(), value);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (key, raw) in combo {
        let value = interpolate(raw, &vars).unwrap_or_else(|_| raw.clone());
        vars.insert(key.clone(), value);
    }
    vars
}

fn origin_of(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn authority_of(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn normalize_raw_request(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let normalized = normalized.trim_start_matches('\n');
    let with_crlf = normalized.replace('\n', "\r\n");
    if with_crlf.contains("\r\n\r\n") {
        with_crlf
    } else if with_crlf.ends_with("\r\n") {
        format!("{with_crlf}\r\n")
    } else {
        format!("{with_crlf}\r\n\r\n")
    }
}

fn request_line_target(raw: &str) -> Option<(String, String)> {
    let first = raw.split("\r\n").next()?;
    let (method, rest) = first.split_once(' ')?;
    let (target, _version) = rest.rsplit_once(' ')?;
    Some((method.to_string(), target.to_string()))
}

fn parse_probe_url(full: &str, fallback: &Url) -> Url {
    Url::parse(full).unwrap_or_else(|_| fallback.clone())
}

/// Origin-form target for a Nuclei path/raw target. Absolute URLs are reduced
/// to their path+query so templates stay bound to the scanned target origin.
fn origin_form_target(path: &str) -> String {
    for scheme in ["http://", "https://"] {
        if let Some(rest) = path.strip_prefix(scheme) {
            return match rest.find('/') {
                Some(index) => rest[index..].to_string(),
                None => "/".to_string(),
            };
        }
    }
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn build_path_request(
    base: &Url,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Request {
    let origin = origin_of(base);
    let target = origin_form_target(path);
    let url = parse_probe_url(&format!("{origin}{target}"), base);
    let authority = authority_of(&url);
    let template_has_host = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"));
    let mut raw = format!("{method} {target} HTTP/1.1\r\n");
    if !template_has_host {
        raw.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in headers {
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    let template_has_length = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    if let Some(b) = body {
        if !template_has_length {
            raw.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    }
    raw.push_str("\r\n");
    if let Some(b) = body {
        raw.push_str(b);
    }
    Request::from_raw(url, Bytes::from(raw.into_bytes()))
}

fn build_raw_request(base: &Url, raw: &str) -> Request {
    let normalized = normalize_raw_request(raw);
    let url = request_line_target(&normalized)
        .map(|(_, target)| {
            let route_target = origin_form_target(&target);
            parse_probe_url(&format!("{}{}", origin_of(base), route_target), base)
        })
        .unwrap_or_else(|| base.clone());
    Request::from_raw(url, Bytes::from(normalized.into_bytes()))
}

/// Header values for normalised key `key` (`content_type`) in a raw head.
fn head_header(head: &str, key: &str) -> String {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| header_key(name) == key)
        .map(|(_, value)| value.trim())
        .collect::<Vec<_>>()
        .join(" ")
}

/// One response kept for numbered per-request fields (`body_1`).
#[derive(Debug, Clone)]
struct Snapshot {
    status: u16,
    body: String,
    head: String,
    raw: String,
    duration_ms: f64,
}

impl Snapshot {
    fn of(response: &Response) -> Self {
        let raw = response.raw();
        let head_end = response.parsed().body.start.min(raw.len());
        Self {
            status: response.status(),
            body: String::from_utf8_lossy(response.body()).into_owned(),
            head: String::from_utf8_lossy(&raw[..head_end]).into_owned(),
            raw: String::from_utf8_lossy(raw).into_owned(),
            duration_ms: response
                .meta
                .elapsed
                .map(|d| d.as_secs_f64() * 1000.0)
                .unwrap_or(0.0),
        }
    }

    /// The DSL value of field `name` (`status_code`, `body`, a header, …).
    fn dsl_value(&self, name: &str) -> Value {
        match name {
            "status_code" => Value::Num(self.status as f64),
            "content_length" => Value::Num(self.body.len() as f64),
            "duration" => Value::Num(self.duration_ms),
            _ => Value::Str(
                parse_part(Some(name))
                    .map(|part| self.field(&part))
                    .unwrap_or_default(),
            ),
        }
    }

    fn field(&self, part: &Part) -> String {
        match part {
            Part::Body => self.body.clone(),
            Part::Header => self.head.clone(),
            Part::All | Part::Raw => self.raw.clone(),
            Part::StatusCode => self.status.to_string(),
            Part::Named(key) => head_header(&self.head, key),
            _ => String::new(),
        }
    }
}

struct ResponseCtx<'a> {
    status: u16,
    body: &'a [u8],
    raw: &'a [u8],
    head: String,
    duration_ms: f64,
    interactions: &'a [OastInteraction],
    vars: &'a BTreeMap<String, String>,
    /// Every response of this template run so far, in order (1-based in
    /// field names).
    history: &'a [Snapshot],
}

impl ResponseCtx<'_> {
    fn text_part(&self, part: &Part) -> String {
        match part {
            Part::Body => String::from_utf8_lossy(self.body).into_owned(),
            Part::Header => self.head.clone(),
            Part::All => String::from_utf8_lossy(self.raw).into_owned(),
            Part::Raw => String::from_utf8_lossy(self.raw).into_owned(),
            Part::StatusCode => self.status.to_string(),
            Part::Named(key) => head_header(&self.head, key),
            Part::Numbered(inner, n) => self
                .history
                .get(n.saturating_sub(1))
                .map(|snap| snap.field(inner))
                .unwrap_or_default(),
            Part::InteractshProtocol => {
                let protocols: BTreeSet<&str> = self
                    .interactions
                    .iter()
                    .map(|i| i.protocol.as_str())
                    .collect();
                protocols.into_iter().collect::<Vec<_>>().join(" ")
            }
            Part::InteractshRequest => {
                let details: Vec<&str> = self
                    .interactions
                    .iter()
                    .map(|i| i.detail.as_str())
                    .collect();
                details.join(" ")
            }
            Part::InteractshResponse => {
                let remotes: Vec<&str> = self
                    .interactions
                    .iter()
                    .map(|i| i.remote.as_str())
                    .collect();
                remotes.join(" ")
            }
        }
    }

    fn bytes_part(&self, part: &Part) -> Vec<u8> {
        match part {
            Part::Body => self.body.to_vec(),
            Part::Header => self.head.as_bytes().to_vec(),
            Part::All | Part::Raw => self.raw.to_vec(),
            Part::StatusCode => self.status.to_string().into_bytes(),
            _ => self.text_part(part).into_bytes(),
        }
    }

    fn dsl_vars(&self) -> BTreeMap<String, Value> {
        let mut map = BTreeMap::new();
        // Response headers first, so explicit fields below take precedence.
        for line in self.head.split("\r\n").skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                let key = header_key(name);
                if !key.is_empty() {
                    map.entry(key)
                        .and_modify(|v: &mut Value| {
                            if let Value::Str(s) = v {
                                s.push(' ');
                                s.push_str(value.trim());
                            }
                        })
                        .or_insert_with(|| Value::Str(value.trim().to_string()));
                }
            }
        }
        for (k, v) in self.vars {
            map.insert(k.clone(), Value::Str(v.clone()));
        }
        map.insert("status_code".into(), Value::Num(self.status as f64));
        map.insert("content_length".into(), Value::Num(self.body.len() as f64));
        map.insert("duration".into(), Value::Num(self.duration_ms));
        map.insert(
            "body".into(),
            Value::Str(String::from_utf8_lossy(self.body).into_owned()),
        );
        map.insert("header".into(), Value::Str(self.head.clone()));
        map.insert("all_headers".into(), Value::Str(self.head.clone()));
        map.insert(
            "raw".into(),
            Value::Str(String::from_utf8_lossy(self.raw).into_owned()),
        );
        map.insert(
            "response".into(),
            Value::Str(String::from_utf8_lossy(self.raw).into_owned()),
        );
        map.insert(
            "all".into(),
            Value::Str(String::from_utf8_lossy(self.raw).into_owned()),
        );
        map.insert(
            "interactsh_protocol".into(),
            Value::Str(self.text_part(&Part::InteractshProtocol)),
        );
        map.insert(
            "interactsh_request".into(),
            Value::Str(self.text_part(&Part::InteractshRequest)),
        );
        map.insert(
            "interactsh_response".into(),
            Value::Str(self.text_part(&Part::InteractshResponse)),
        );
        map
    }
}

/// Split `body_2` into (`body`, 2).
fn numbered_field(name: &str) -> Option<(&str, usize)> {
    let (base, n) = name.rsplit_once('_')?;
    let n = n.parse().ok().filter(|n| *n >= 1)?;
    is_response_field(base).then_some((base, n))
}

/// Add the response fields `expr` refers to that `vars` lacks: fields of
/// earlier responses (`body_1`), and an empty string for whatever the response
/// does not carry (an absent header, a request that was not reached).
fn add_response_fields(expr: &Expr, view: &ResponseCtx<'_>, vars: &mut BTreeMap<String, Value>) {
    let mut names = Vec::new();
    collect_vars(expr, &mut names);
    for name in names {
        if vars.contains_key(&name) || !is_response_field(&name) {
            continue;
        }
        let value = match numbered_field(&name) {
            Some((base, n)) => match view.history.get(n - 1) {
                Some(snap) => snap.dsl_value(base),
                // Left undefined: `status_code_2 != status_code_1` must not
                // match because there was no second answer.
                None => continue,
            },
            None => Value::Str(String::new()),
        };
        vars.insert(name, value);
    }
}

fn mentions_numbered_field(expr: &Expr) -> bool {
    let mut names = Vec::new();
    collect_vars(expr, &mut names);
    names.iter().any(|n| numbered_field(n).is_some())
}

fn collect_vars(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Var(name) => out.push(name.clone()),
        Expr::Call(_, args) => args.iter().for_each(|a| collect_vars(a, out)),
        Expr::Not(inner) => collect_vars(inner, out),
        Expr::Binary(_, l, r) => {
            collect_vars(l, out);
            collect_vars(r, out);
        }
        _ => {}
    }
}

fn eval_matcher(matcher: &CompiledMatcher, ctx: &ResponseCtx<'_>) -> bool {
    let matched = match &matcher.kind {
        MatcherKind::Status(codes) => codes.contains(&ctx.status),
        MatcherKind::Size(sizes) => sizes.contains(&ctx.body.len()),
        MatcherKind::Word {
            words,
            case_insensitive,
        } => {
            let source = ctx.text_part(&matcher.part);
            let test = |word: &str| -> bool {
                let Ok(word) = interpolate(word, ctx.vars) else {
                    return false;
                };
                if *case_insensitive {
                    source.to_lowercase().contains(&word.to_lowercase())
                } else {
                    source.contains(&word)
                }
            };
            combine(words.iter().map(|w| test(w)), matcher.condition)
        }
        MatcherKind::Regex(regexes) => {
            let source = ctx.text_part(&matcher.part);
            combine(
                regexes.iter().map(|re| re.is_match(&source, ctx.vars)),
                matcher.condition,
            )
        }
        MatcherKind::Dsl(exprs) => {
            let mut vars = ctx.dsl_vars();
            let results: Vec<bool> = exprs
                .iter()
                .map(|expr| {
                    add_response_fields(expr, ctx, &mut vars);
                    eval_dsl(expr, &vars).unwrap_or(false)
                })
                .collect();
            combine(results.into_iter(), matcher.condition)
        }
        MatcherKind::Binary(needles) => {
            let source = ctx.bytes_part(&matcher.part);
            let test = |needle: &Vec<u8>| {
                !needle.is_empty()
                    && source
                        .windows(needle.len())
                        .any(|window| window == needle.as_slice())
            };
            combine(needles.iter().map(test), matcher.condition)
        }
    };
    if matcher.negative {
        !matched
    } else {
        matched
    }
}

fn combine(mut values: impl Iterator<Item = bool>, condition: Logic) -> bool {
    match condition {
        Logic::And => values.all(|v| v),
        Logic::Or => values.any(|v| v),
    }
}

fn eval_matchers(matchers: &[CompiledMatcher], condition: Logic, ctx: &ResponseCtx<'_>) -> bool {
    combine(
        matchers.iter().map(|matcher| eval_matcher(matcher, ctx)),
        condition,
    )
}

/// Values produced by one extractor over one response.
fn run_extractor(extractor: &CompiledExtractor, view: &ResponseCtx<'_>) -> Vec<String> {
    match &extractor.kind {
        ExtractorKind::Regex { regexes, group } => {
            let source = view.text_part(&extractor.part);
            regexes
                .iter()
                .find_map(|re| re.captures(&source, view.vars, *group))
                .into_iter()
                .collect()
        }
        ExtractorKind::Kval(keys) => {
            let mut out = Vec::new();
            for key in keys {
                let value = head_header(&view.head, key);
                if !value.is_empty() {
                    out.push(value);
                    continue;
                }
                // Cookies set by the response, by cookie name.
                for line in view.head.split("\r\n").skip(1) {
                    let Some((name, value)) = line.split_once(':') else {
                        continue;
                    };
                    if !name.trim().eq_ignore_ascii_case("set-cookie") {
                        continue;
                    }
                    if let Some((cname, cval)) = value
                        .trim()
                        .split(';')
                        .next()
                        .and_then(|c| c.split_once('='))
                    {
                        if header_key(cname) == *key {
                            out.push(cval.trim().to_string());
                        }
                    }
                }
            }
            out
        }
        ExtractorKind::Json(paths) => {
            let source = view.text_part(&extractor.part);
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(source.trim()) else {
                return vec![];
            };
            paths.iter().flat_map(|p| eval_json_path(&doc, p)).collect()
        }
        ExtractorKind::Dsl(exprs) => {
            let mut vars = view.dsl_vars();
            let mut out = Vec::new();
            for expr in exprs {
                add_response_fields(expr, view, &mut vars);
                if let Ok(v) = expr::eval_expression(expr, &vars) {
                    let s = v.into_string();
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
            out
        }
    }
}

/// Payload requests of one block in flight at a time.
const PAYLOAD_WINDOW: usize = 40;

/// What every request of one block run has in common.
struct ProbeTarget<'a> {
    ctx: &'a ActiveCheckContext<'a>,
    builtins: &'a BTreeMap<String, String>,
    base_url: &'a Url,
    block: &'a CompiledBlock,
}

/// A request ready to send, with the values it was built from.
struct PreparedProbe {
    request: Request,
    vars: BTreeMap<String, String>,
    payload_id: Option<String>,
}

struct ProbeRecord {
    request: Request,
    response: Response,
    payload_id: Option<String>,
    interactions: Vec<OastInteraction>,
    vars: BTreeMap<String, String>,
    /// Reportable (non-internal) extracted values.
    extracted: Vec<String>,
}

impl ProbeRecord {
    fn view<'a>(&'a self, history: &'a [Snapshot]) -> ResponseCtx<'a> {
        let raw = self.response.raw();
        let head_end = self.response.parsed().body.start.min(raw.len());
        ResponseCtx {
            status: self.response.status(),
            body: self.response.body(),
            raw,
            head: String::from_utf8_lossy(&raw[..head_end]).into_owned(),
            duration_ms: self
                .response
                .meta
                .elapsed
                .map(|d| d.as_secs_f64() * 1000.0)
                .unwrap_or(0.0),
            interactions: &self.interactions,
            vars: &self.vars,
            history,
        }
    }
}

/// Mutable state of one template run (shared by `flow` block calls).
struct RunState {
    extracted: BTreeMap<String, String>,
    history: Vec<Snapshot>,
    findings: Vec<Finding>,
}

impl NucleiCheck {
    /// Send `request`, following redirects when the block asks for it.
    async fn send_following(
        &self,
        ctx: &ActiveCheckContext<'_>,
        block: &CompiledBlock,
        mut request: Request,
    ) -> Option<(Request, Response)> {
        let mut response = ctx.http.send(request.clone()).await.ok()?;
        let Some((max, any_host)) = block.redirects else {
            return Some((request, response));
        };
        for _ in 0..max {
            if !(300..400).contains(&response.status()) {
                break;
            }
            let Some(next) = response
                .header("location")
                .and_then(|loc| request.url.join(loc.trim()).ok())
            else {
                break;
            };
            if !matches!(next.scheme(), "http" | "https") {
                break;
            }
            if !any_host && next.host_str() != request.url.host_str() {
                break;
            }
            let follow = Request::get(next);
            match ctx.http.send(follow.clone()).await {
                Ok(r) => {
                    request = follow;
                    response = r;
                }
                Err(_) => break,
            }
        }
        Some((request, response))
    }

    /// Build the request for one payload combination. `None` when a value it
    /// needs is not available.
    fn build_probe(
        &self,
        target: &ProbeTarget<'_>,
        template: &RequestTemplate<'_>,
        combo: &BTreeMap<String, String>,
        extracted: &BTreeMap<String, String>,
    ) -> Option<PreparedProbe> {
        let ProbeTarget {
            ctx,
            builtins,
            base_url,
            block,
        } = target;
        let mut oast_vars = BTreeMap::new();
        let mut payload_id = None;
        if block.uses_oast {
            let payload = ctx.oast?.mint(OastSpec {
                issue_def_id: self.template.issue_def_id,
                url: base_url.to_string(),
                parameter: None,
                detail: format!(
                    "Nuclei template '{}' out-of-band callback",
                    self.template.id
                ),
            });
            oast_vars.insert("interactsh-url".to_string(), payload.url);
            oast_vars.insert("interactsh_domain".to_string(), payload.domain);
            oast_vars.insert("interactsh-id".to_string(), payload.id.clone());
            payload_id = Some(payload.id);
        }
        let vars = resolve_vars(&self.template, builtins, extracted, combo, &oast_vars);
        let request = match template {
            RequestTemplate::Path { method, path } => {
                let path = interpolate(path, &vars).ok()?;
                let mut headers = Vec::with_capacity(block.headers.len());
                for (name, value) in &block.headers {
                    headers.push((name.clone(), interpolate(value, &vars).ok()?));
                }
                let body = match &block.body {
                    Some(body) => Some(interpolate(body, &vars).ok()?),
                    None => None,
                };
                build_path_request(base_url, method, &path, &headers, body.as_deref())
            }
            RequestTemplate::Raw(raw) => {
                build_raw_request(base_url, &interpolate(raw, &vars).ok()?)
            }
        };
        Some(PreparedProbe {
            request,
            vars,
            payload_id,
        })
    }

    /// Execute one block; returns whether it matched (the `http(N)` value
    /// in a flow).
    async fn exec_block(
        &self,
        ctx: &ActiveCheckContext<'_>,
        builtins: &BTreeMap<String, String>,
        base_url: &Url,
        block: &CompiledBlock,
        st: &mut RunState,
    ) -> bool {
        let mut probes: Vec<ProbeRecord> = Vec::new();
        let request_templates: Vec<RequestTemplate<'_>> = block
            .paths
            .iter()
            .map(|path| RequestTemplate::Path {
                method: &block.method,
                path,
            })
            .chain(
                block
                    .raw_requests
                    .iter()
                    .map(|raw| RequestTemplate::Raw(raw)),
            )
            .collect();
        // The payloads of one request are independent of each other and are
        // sent in parallel (the per-host limit still applies), and so are
        // plain GET paths. Raw requests and writes keep their order: every
        // payload of the first is answered before the second is sent. Requests
        // built from values this same block extracts run one by one.
        let ordered =
            !block.raw_requests.is_empty() || !matches!(block.method.as_str(), "GET" | "HEAD");
        let window = if block.uses_own_extractions(&self.template.variables) {
            1
        } else {
            PAYLOAD_WINDOW
        };
        let jobs: Vec<(&RequestTemplate<'_>, &BTreeMap<String, String>)> = request_templates
            .iter()
            .flat_map(|template| block.payload_combos.iter().map(move |c| (template, c)))
            .collect();
        let target = ProbeTarget {
            ctx,
            builtins,
            base_url,
            block,
        };
        // Without callbacks to wait for or responses to look back at, a probe
        // is judged on arrival: only hits are kept, and the block can stop at
        // the first one.
        let judge_now = !block.uses_oast && !self.template.needs_history;
        let mut answered = false;
        let steps = jobs
            .chunk_by(|a, b| !ordered || std::ptr::eq(a.0, b.0))
            .flat_map(|step| step.chunks(window));
        'send: for jobs in steps {
            let prepared: Vec<PreparedProbe> = jobs
                .iter()
                .filter_map(|(template, combo)| {
                    self.build_probe(&target, template, combo, &st.extracted)
                })
                .collect();
            let sent = futures::future::join_all(prepared.into_iter().map(|p| async move {
                let answer = self.send_following(ctx, block, p.request).await?;
                Some((answer, p.vars, p.payload_id))
            }))
            .await;
            for ((request, response), vars, payload_id) in sent.into_iter().flatten() {
                answered = true;
                if self.template.needs_history {
                    st.history.push(Snapshot::of(&response));
                }
                let mut probe = ProbeRecord {
                    request,
                    response,
                    payload_id,
                    interactions: Vec::new(),
                    vars,
                    extracted: Vec::new(),
                };
                let mut reportable = Vec::new();
                let mut named = Vec::new();
                let view = probe.view(&st.history);
                for extractor in &block.extractors {
                    let values = run_extractor(extractor, &view);
                    if let (Some(name), Some(first)) = (&extractor.name, values.first()) {
                        named.push((name.clone(), first.clone()));
                    }
                    if !extractor.internal {
                        reportable.extend(values);
                    }
                }
                let hit = if block.matchers.is_empty() {
                    !reportable.is_empty()
                } else {
                    judge_now && eval_matchers(&block.matchers, block.matchers_condition, &view)
                };
                drop(view);
                st.extracted.extend(named);
                probe.extracted = reportable;
                if hit || !judge_now {
                    probes.push(probe);
                }
                if hit && judge_now && block.stop_at_first_match {
                    break 'send;
                }
            }
        }
        if !answered {
            return false;
        }
        if block.uses_oast {
            if let Some(oast) = ctx.oast {
                let ids: Vec<String> = probes.iter().filter_map(|p| p.payload_id.clone()).collect();
                if !ids.is_empty() {
                    let hits = oast.wait_any(&ids, oast.timeout()).await;
                    let mut by_id: BTreeMap<String, Vec<OastInteraction>> =
                        hits.into_iter().collect();
                    for probe in &mut probes {
                        if let Some(id) = &probe.payload_id {
                            if let Some(interactions) = by_id.remove(id) {
                                probe.interactions = interactions;
                            }
                        }
                    }
                }
            }
        }

        let detail_base = if self.template.description.trim().is_empty() {
            format!("Nuclei template '{}' matched.", self.template.id)
        } else {
            format!(
                "{} (Nuclei template '{}')",
                self.template.description.trim(),
                self.template.id
            )
        };
        let remediation = self.template.remediation.clone().unwrap_or_else(|| {
            "Review the matched request and apply the remediation guidance for this Nuclei template."
                .to_string()
        });
        let finding_for = |probe: &ProbeRecord| {
            let detail = if probe.extracted.is_empty() {
                detail_base.clone()
            } else {
                let mut values = probe.extracted.clone();
                values.dedup();
                values.truncate(10);
                format!("{detail_base} Extracted: {}.", values.join(", "))
            };
            Finding {
                issue_def_id: self.template.issue_def_id,
                name: self.template.name.clone(),
                severity: self.template.severity,
                confidence: Confidence::Firm,
                detail,
                remediation: remediation.clone(),
                url: probe.request.url.clone(),
                parameter: None,
                evidence: vec![HttpExchange::observed(
                    probe.request.clone(),
                    probe.response.clone(),
                )],
                oast: probe.interactions.clone(),
                cwe: self.template.cwe.clone(),
            }
        };

        // Extractor-only blocks: the block "matches" when a reportable
        // extractor produced a value. Values are findings only for templates
        // without reporting matchers; elsewhere they are helper variables.
        if block.matchers.is_empty() {
            let mut any = false;
            for probe in &probes {
                if !probe.extracted.is_empty() {
                    any = true;
                    if self.template.reports_extractions {
                        st.findings.push(finding_for(probe));
                    }
                    if block.stop_at_first_match {
                        break;
                    }
                }
            }
            return any || block.extractors.iter().all(|e| e.internal);
        }

        let reports = block.matchers.iter().any(|m| !m.internal);
        let mut matched_any = false;
        for probe in &probes {
            // Matchers see every response of the run so far, so a block can
            // compare its own requests (`body_1` vs `body_2`).
            let view = probe.view(&st.history);
            if !eval_matchers(&block.matchers, block.matchers_condition, &view) {
                continue;
            }
            matched_any = true;
            if reports {
                st.findings.push(finding_for(probe));
            }
            if block.stop_at_first_match {
                break;
            }
        }
        matched_any
    }

    /// Evaluate a `flow` expression with short-circuiting.
    fn eval_flow<'b>(
        &'b self,
        ctx: &'b ActiveCheckContext<'b>,
        builtins: &'b BTreeMap<String, String>,
        base_url: &'b Url,
        flow: &'b Flow,
        st: &'b mut RunState,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'b>> {
        Box::pin(async move {
            match flow {
                Flow::Call(i) => {
                    self.exec_block(ctx, builtins, base_url, &self.template.blocks[*i], st)
                        .await
                }
                Flow::And(l, r) => {
                    self.eval_flow(ctx, builtins, base_url, l, st).await
                        && self.eval_flow(ctx, builtins, base_url, r, st).await
                }
                Flow::Or(l, r) => {
                    self.eval_flow(ctx, builtins, base_url, l, st).await
                        || self.eval_flow(ctx, builtins, base_url, r, st).await
                }
                Flow::Seq(items) => {
                    let mut last = false;
                    for item in items {
                        last = self.eval_flow(ctx, builtins, base_url, item, st).await;
                    }
                    last
                }
            }
        })
    }
}

impl ActiveCheck for NucleiCheck {
    fn id(&self) -> &str {
        &self.template.id
    }
    fn phase(&self) -> Phase {
        self.phase
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Host
    }
    fn issue_def_id(&self) -> u32 {
        self.template.issue_def_id
    }
    fn uses_oast(&self) -> bool {
        self.template.uses_oast
    }
    fn relevant(&self, mentions: &dyn Fn(&str) -> bool) -> bool {
        let CompiledTemplate {
            requests, products, ..
        } = &self.template;
        if self.always {
            return true;
        }
        let about_wordpress = products
            .iter()
            .any(|p| matches!(p.as_str(), "wordpress" | "wp" | "wp-plugin" | "wp-theme"));
        if about_wordpress
            && !["wordpress", "wp-content", "wp-includes", "wp-json"]
                .iter()
                .any(|word| mentions(word))
        {
            return false;
        }
        match *requests {
            0..=WORD_LIST => true,
            n if n > HUGE_WORD_LIST => false,
            _ => about_wordpress || products.is_empty() || products.iter().any(|p| mentions(p)),
        }
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            if self.template.uses_oast && ctx.oast.is_none() {
                return vec![];
            }
            let base_url = ctx.exchange.request.url.clone();
            let builtins = builtin_vars(&base_url);
            let mut st = RunState {
                extracted: BTreeMap::new(),
                history: Vec::new(),
                findings: Vec::new(),
            };
            match &self.template.flow {
                Some(flow) => {
                    self.eval_flow(ctx, &builtins, &base_url, flow, &mut st)
                        .await;
                }
                None => {
                    for block in &self.template.blocks {
                        self.exec_block(ctx, &builtins, &base_url, block, &mut st)
                            .await;
                    }
                }
            }
            st.findings
        })
    }
}

enum RequestTemplate<'a> {
    Path { method: &'a str, path: &'a str },
    Raw(&'a str),
}

/// Parse an active Vane phase name for `--nuclei-phase` / `x-vane-phase`.
pub fn parse_active_phase(s: &str) -> Result<Phase> {
    let phase = match s.trim().to_ascii_uppercase().as_str() {
        "A1" => Phase::A1,
        "A2" => Phase::A2,
        "A3" => Phase::A3,
        "A4" => Phase::A4,
        "A5" => Phase::A5,
        "S2" => Phase::S2,
        "S3" => Phase::S3,
        other => {
            bail!("invalid Nuclei phase '{other}' (expected an active phase A1|A2|A3|A4|A5|S2|S3)")
        }
    };
    Ok(phase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_word_lists_run_only_where_the_product_is() {
        let relevant = |tags: &str, names: usize, page: &str| {
            let list: Vec<String> = (0..names).map(|n| format!("n{n}")).collect();
            let yaml = format!(
                "id: t\ninfo:\n  name: t\n  tags: {tags}\nhttp:\n  - path: ['{{{{BaseURL}}}}/{{{{n}}}}']\n    payloads:\n      n: [{}]\n    matchers:\n      - type: status\n        status: [200]\n",
                list.join(",")
            );
            let check = load_nuclei_templates(&yaml).unwrap().remove(0);
            assert!(check.clone().always().relevant(&|_| false));
            check.relevant(&|word| page.contains(word))
        };
        assert!(relevant("cve,cve2021,grafana", 2, ""));
        assert!(!relevant("cve,cve2021,grafana", 400, ""));
        assert!(relevant("cve,cve2021,grafana", 400, "grafana v8"));
        assert!(
            relevant("exposure,backup", 400, ""),
            "no product to look for"
        );
        assert!(!relevant("wordpress,wp-plugin", 1, "a shop"));
        assert!(relevant("wordpress,wp-plugin", 1, "/wp-content/x.css"));
        assert!(!relevant("wordpress", 5001, "/wp-content/x.css"));
    }

    const BASIC: &str = r#"
id: basic-sqli-signature
info:
  name: Basic SQL signature check
  severity: high
  description: Matches the synthetic SQL error marker.
  classification:
    cwe-id: CWE-89
variables:
  marker: VANE_SQL_SIGNATURE
http:
  - method: GET
    path:
      - "{{BaseURL}}/sqli?q={{payload}}"
    payloads:
      payload:
        - hello
        - "'"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words:
          - "{{marker}}"
        part: body
"#;

    #[test]
    fn parses_basic_template_and_payload_combos() {
        let checks = load_nuclei_templates(BASIC).unwrap();
        assert_eq!(checks.len(), 1);
        let check = &checks[0];
        assert_eq!(check.template_id(), "basic-sqli-signature");
        assert_eq!(check.template_name(), "Basic SQL signature check");
        assert_eq!(check.phase(), Phase::A2);
        assert_eq!(check.scope(), CheckScope::Host);
        assert!(!check.uses_oast());
        assert_eq!(
            check.issue_def_id(),
            synthetic_issue_id("basic-sqli-signature")
        );
        assert!(check.issue_def_id() >= NUCLEI_ISSUE_ID_BASE);
        assert_eq!(check.template.severity, Severity::High);
        assert!(check.template.cwe.contains("CWE-89"));
        assert_eq!(check.template.blocks[0].payload_combos.len(), 2);
        assert_eq!(check.template.blocks[0].matchers.len(), 2);
    }

    #[test]
    fn phase_extension_and_validation() {
        let with_phase = BASIC.replace("id: basic-sqli-signature", "id: x\nx-vane-phase: A3");
        let check = load_nuclei_templates(&with_phase).unwrap().remove(0);
        assert_eq!(check.phase(), Phase::A3);
        assert_eq!(check.with_phase(Phase::A5).phase(), Phase::A5);

        let bad_phase = BASIC.replace("id: basic-sqli-signature", "id: x\nx-vane-phase: P1");
        assert!(load_nuclei_templates(&bad_phase).is_err());
        assert!(parse_active_phase("a4").is_ok());
        assert!(parse_active_phase("nope").is_err());
    }

    #[test]
    fn rejects_unsupported_protocols_matchers_and_extractors() {
        let dns = "id: dns-one\ninfo:\n  name: dns\ndns:\n  - name: \"{{FQDN}}\"\n  - type: A\n";
        let err = load_nuclei_templates(dns).unwrap_err();
        assert!(format!("{err:#}").contains("unsupported Nuclei template feature 'dns'"));

        let no_http = "id: x\ninfo:\n  name: x\n";
        assert!(format!("{:#}", load_nuclei_templates(no_http).unwrap_err())
            .contains("no HTTP request blocks"));

        let bad_matcher = "id: x\ninfo:\n  name: x\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: xpath\n        xpath: [\"//x\"]\n";
        assert!(
            format!("{:#}", load_nuclei_templates(bad_matcher).unwrap_err())
                .contains("unsupported Nuclei matcher type 'xpath'")
        );

        let bad_extractor = "id: x\ninfo:\n  name: x\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n    extractors:\n      - type: xpath\n        xpath: [\"//a\"]\n";
        assert!(
            format!("{:#}", load_nuclei_templates(bad_extractor).unwrap_err())
                .contains("unsupported Nuclei extractor type 'xpath'")
        );

        let bad_placeholder = BASIC.replace("{{BaseURL}}/sqli", "{{BaseURL}}/{{missing}}");
        assert!(
            format!("{:#}", load_nuclei_templates(&bad_placeholder).unwrap_err())
                .contains("unknown placeholder")
        );
    }

    #[test]
    fn attack_types_and_raw_requests_parse() {
        let yaml = r#"
id: attack-template
info:
  name: Attack template
  severity: medium
http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    headers:
      Content-Type: application/json
    body: '{"u":"{{user}}","p":"{{pass}}"}'
    payloads:
      user: [admin, bob]
      pass: [one, two]
    attack: pitchfork
    matchers:
      - type: word
        words: ["ok"]
---
id: raw-template
info:
  name: Raw template
http:
  - raw:
      - |
        GET /raw?q={{word}} HTTP/1.1
        Host: {{Hostname}}
        X-Test: {{to_upper('yes')}}
    payloads:
      word: [abc]
    matchers:
      - type: regex
        regex: ["raw-ok"]
"#;
        let checks = load_nuclei_templates(yaml).unwrap();
        assert_eq!(checks.len(), 2);
        let attack = &checks[0].template.blocks[0];
        assert_eq!(attack.payload_combos.len(), 2);
        assert_eq!(attack.payload_combos[0]["user"], "admin");
        assert_eq!(attack.payload_combos[1]["pass"], "two");
        let raw = &checks[1].template.blocks[0];
        assert_eq!(raw.raw_requests.len(), 1);
        assert_eq!(raw.matchers.len(), 1);
    }

    #[test]
    fn batteringram_rejects_multiple_payload_sets() {
        let yaml = r#"
id: bad-attack
info:
  name: bad attack
http:
  - path: ["{{BaseURL}}/?a={{a}}&b={{b}}"]
    payloads:
      a: [1]
      b: [2]
    attack: batteringram
    matchers:
      - type: status
        status: [200]
"#;
        let err = load_nuclei_templates(yaml).unwrap_err();
        assert!(format!("{err:#}").contains("batteringram requires one payload set"));
    }

    #[test]
    fn directory_loading_is_sorted_and_lenient_skips_unsupported() {
        let dir = std::env::temp_dir().join(format!(
            "vane-nuclei-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("b.yaml"),
            BASIC.replace("basic-sqli-signature", "b-check"),
        )
        .unwrap();
        std::fs::write(
            dir.join("a.yml"),
            BASIC.replace("basic-sqli-signature", "a-check"),
        )
        .unwrap();
        std::fs::write(
            dir.join("bad.yaml"),
            "id: dns-one\ninfo:\n  name: dns\ndns:\n  - name: x\n",
        )
        .unwrap();
        std::fs::write(dir.join("ignore.txt"), "not yaml").unwrap();

        let err = load_nuclei_templates_path(&dir).unwrap_err();
        assert!(format!("{err:#}").contains("unsupported Nuclei template feature"));

        let report = load_nuclei_templates_lenient(&[&dir]).unwrap();
        let ids: Vec<&str> = report.checks.iter().map(|c| c.template_id()).collect();
        assert_eq!(ids, ["a-check", "b-check"]);
        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].0.ends_with("bad.yaml"));

        let dup = dir.join("dup.yaml");
        std::fs::write(&dup, BASIC).unwrap();
        std::fs::write(dir.join("a.yml"), BASIC).unwrap();
        // Lenient loads keep the first template for an id and skip the rest;
        // strict loads still reject duplicates.
        let dup_report = load_nuclei_templates_lenient(&[&dir]).unwrap();
        assert!(dup_report
            .skipped
            .iter()
            .any(|(p, r)| p.ends_with("dup.yaml") && r.contains("duplicate template id")));
        assert!(load_nuclei_templates_paths(&[dir.join("a.yml"), dup.clone()]).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn request_building_and_response_matching_helpers() {
        let base: Url = "http://127.0.0.1:8080/base".parse().unwrap();
        let req = build_path_request(
            &base,
            "POST",
            "/login?x={{v}}",
            &[("Content-Type".into(), "application/json".into())],
            Some("{\"a\":1}"),
        );
        let text = String::from_utf8_lossy(req.raw()).to_string();
        assert!(text.starts_with("POST /login?x={{v}} HTTP/1.1\r\n"));
        assert!(text.contains("Host: 127.0.0.1:8080\r\n"));
        assert!(text.contains("Content-Length: 7\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"a\":1}"));

        let raw = build_raw_request(&base, "GET /raw HTTP/1.1\nHost: x\n\n");
        let text = String::from_utf8_lossy(raw.raw()).to_string();
        assert!(text.starts_with("GET /raw HTTP/1.1\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn response_views_and_matchers() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: vane\r\nContent-Length: 9\r\n\r\nbody-here";
        let response = Response::from_raw(
            Bytes::from_static(raw),
            vane_core::http::ResponseMeta::unmeasured(),
        );
        let head_end = response.parsed().body.start.min(response.raw().len());
        let vars: BTreeMap<String, String> = BTreeMap::from([("token".into(), "vane".into())]);
        let ctx = ResponseCtx {
            status: response.status(),
            body: response.body(),
            raw: response.raw(),
            head: String::from_utf8_lossy(&response.raw()[..head_end]).into_owned(),
            duration_ms: 5.0,
            interactions: &[],
            vars: &vars,
            history: &[],
        };
        let status = CompiledMatcher {
            kind: MatcherKind::Status(vec![200]),
            part: Part::Body,
            negative: false,
            condition: Logic::Or,
            internal: false,
        };
        assert!(eval_matcher(&status, &ctx));
        let word = CompiledMatcher {
            kind: MatcherKind::Word {
                words: vec!["body-here".into()],
                case_insensitive: false,
            },
            part: Part::Body,
            negative: false,
            condition: Logic::Or,
            internal: false,
        };
        assert!(eval_matcher(&word, &ctx));
        let header = CompiledMatcher {
            kind: MatcherKind::Word {
                words: vec!["server: vane".into()],
                case_insensitive: true,
            },
            part: Part::Header,
            negative: false,
            condition: Logic::Or,
            internal: false,
        };
        assert!(eval_matcher(&header, &ctx));
        let dsl = CompiledMatcher {
            kind: MatcherKind::Dsl(vec![compile_dsl(
                "status_code == 200 && contains(header, token)",
            )
            .unwrap()]),
            part: Part::Body,
            negative: false,
            condition: Logic::And,
            internal: false,
        };
        assert!(eval_matcher(&dsl, &ctx));
        let negative = CompiledMatcher {
            kind: MatcherKind::Status(vec![404]),
            part: Part::Body,
            negative: true,
            condition: Logic::Or,
            internal: false,
        };
        assert!(eval_matcher(&negative, &ctx));
    }

    fn temp_library() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vane-tpl-lib-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("cves/2024")).unwrap();
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join("cves/2024/basic.yaml"), BASIC).unwrap();
        // Same id in another folder.
        std::fs::write(dir.join("dup.yaml"), BASIC).unwrap();
        // Loads, but with a request key the runtime ignores.
        std::fs::write(
            dir.join("cves/redir.yaml"),
            BASIC
                .replace("basic-sqli-signature", "redir-template")
                .replace(
                    "  - method: GET\n",
                    "  - method: GET\n    unsafe: true\n    threads: 5\n",
                ),
        )
        .unwrap();
        std::fs::write(
            dir.join("cves/dns.yaml"),
            "id: dns-one\ninfo:\n  name: d\n  severity: info\ndns:\n  - name: \"{{FQDN}}\"\n",
        )
        .unwrap();
        std::fs::write(dir.join(".git/ignored.yaml"), "not: a template").unwrap();
        dir
    }

    #[test]
    fn directories_load_recursively_and_skip_duplicates() {
        let dir = temp_library();
        let report = load_nuclei_templates_lenient(&[&dir]).unwrap();
        let ids: Vec<&str> = report.checks.iter().map(|c| c.template_id()).collect();
        assert_eq!(ids, vec!["basic-sqli-signature", "redir-template"]);
        let reasons: Vec<&str> = report.skipped.iter().map(|(_, r)| r.as_str()).collect();
        assert!(
            reasons.iter().any(|r| r.contains("duplicate template id")),
            "{reasons:?}"
        );
        assert!(reasons.iter().any(|r| r.contains("'dns'")), "{reasons:?}");
        assert_eq!(report.skipped.len(), 2, "the .git folder is not walked");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn audit_classifies_supported_ignored_and_skipped() {
        let dir = temp_library();
        let audit = audit_templates(&[&dir]).unwrap();
        assert_eq!(audit.files.len(), 4);
        assert_eq!(audit.loaded(), 2);
        assert_eq!(audit.loaded_exact(), 1);
        let ignored = audit
            .files
            .iter()
            .find_map(|(p, o)| match o {
                TemplateOutcome::Loaded { ignored_keys } if p.ends_with("redir.yaml") => {
                    Some(ignored_keys.clone())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(ignored, vec!["threads", "unsafe"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ------------------------------------------------ runtime test doubles

    struct NoCatalog;
    impl vane_core::check::Catalog for NoCatalog {
        fn lookup(&self, _id: u32) -> Option<vane_core::check::IssueDef> {
            None
        }
        fn all(&self) -> Vec<vane_core::check::IssueDef> {
            Vec::new()
        }
    }

    /// Serves canned raw responses by request path and records the paths.
    struct MockHttp {
        routes: BTreeMap<String, String>,
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl MockHttp {
        fn new(routes: &[(&str, &str)]) -> Self {
            Self {
                routes: routes
                    .iter()
                    .map(|(p, r)| (p.to_string(), r.to_string()))
                    .collect(),
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl vane_core::active::AuditHttp for MockHttp {
        fn send<'a>(
            &'a self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response>> + Send + 'a>> {
            Box::pin(async move {
                let path = request.url.path().to_string();
                self.seen.lock().unwrap().push(path.clone());
                let raw = self.routes.get(&path).cloned().unwrap_or_else(|| {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into()
                });
                Ok(Response::from_raw(
                    Bytes::from(raw),
                    vane_core::http::ResponseMeta::unmeasured(),
                ))
            })
        }
    }

    async fn run_template(yaml: &str, http: &MockHttp) -> Vec<Finding> {
        let check = load_nuclei_templates(yaml).unwrap().remove(0);
        let base = Request::get("http://t.test/".parse().unwrap());
        let exchange = HttpExchange::unsent(base);
        let catalog = NoCatalog;
        let ctx = ActiveCheckContext {
            exchange: &exchange,
            insertion_point: None,
            insertion_points: &[],
            catalog: &catalog,
            http,
            oast: None,
            stored: None,
        };
        check.run(&ctx).await
    }

    const FLOW_TEMPLATE: &str = r#"
id: flow-demo
info:
  name: Flow demo
  severity: high
flow: http(1) && http('final')
http:
  - method: GET
    path: ["{{BaseURL}}/version"]
    matchers:
      - type: dsl
        internal: true
        dsl:
          - "contains(content_type, 'json') && status_code == 200"
    extractors:
      - type: json
        name: ver
        internal: true
        json: [".app.version"]
      - type: kval
        name: srv
        internal: true
        kval: [X-App-Server]
  - id: final
    method: GET
    path: ["{{BaseURL}}/go"]
    redirects: true
    max-redirects: 3
    matchers-condition: and
    matchers:
      - type: dsl
        condition: and
        dsl:
          - "compare_versions(ver, '< 2.0.0', '>= 1.0')"
          - "status_code_2 == 200 && contains(body_2, srv) && status_code_1 == 200"
      - type: word
        part: location
        negative: true
        words: ["/final"]
"#;

    fn version_routes(version: &str) -> Vec<(&'static str, String)> {
        let body = format!(r#"{{"app":{{"version":"{version}"}}}}"#);
        vec![
            (
                "/version",
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-App-Server: alpha\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            ),
            ("/go", "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_string()),
            ("/final", "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nalpha ok".to_string()),
        ]
    }

    fn mock(routes: &[(&'static str, String)]) -> MockHttp {
        let pairs: Vec<(&str, &str)> = routes.iter().map(|(p, r)| (*p, r.as_str())).collect();
        MockHttp::new(&pairs)
    }

    #[tokio::test]
    async fn an_answer_that_never_came_matches_nothing() {
        const TEMPLATE: &str = r#"
id: one-answer
info: { name: One answer, author: vane, severity: high }
http:
  - raw:
      - |
        GET /go HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: dsl
        dsl: ["status_code_2 != status_code_1"]
"#;
        let http = mock(&version_routes("1.4.2"));
        let findings = run_template(TEMPLATE, &http).await;
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(http.seen(), vec!["/go"]);
    }

    #[tokio::test]
    async fn flow_internal_matchers_extractors_redirects_and_numbered_fields() {
        let http = mock(&version_routes("1.4.2"));
        let findings = run_template(FLOW_TEMPLATE, &http).await;
        assert_eq!(findings.len(), 1, "{findings:?}");
        // The redirect was followed and the final response is the evidence.
        assert_eq!(findings[0].url.path(), "/final");
        assert_eq!(http.seen(), vec!["/version", "/go", "/final"]);

        // Fixed version: the comparison fails, so nothing is reported.
        let http = mock(&version_routes("2.1.0"));
        assert!(run_template(FLOW_TEMPLATE, &http).await.is_empty());
    }

    #[tokio::test]
    async fn flow_short_circuits_and_internal_gate_never_reports() {
        // /version missing: the internal gate fails and block 2 never runs.
        let http = MockHttp::new(&[]);
        assert!(run_template(FLOW_TEMPLATE, &http).await.is_empty());
        assert_eq!(http.seen(), vec!["/version"]);
    }

    #[tokio::test]
    async fn extractor_only_templates_report_extracted_values() {
        let yaml = r#"
id: tech-version
info:
  name: Tech version
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    extractors:
      - type: regex
        group: 1
        regex: ["Powered by Widget ([0-9.]+)"]
"#;
        let http = MockHttp::new(&[(
            "/",
            "HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nPowered by Widget 3.2.1 x",
        )]);
        let findings = run_template(yaml, &http).await;
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].detail.contains("Extracted: 3.2.1"),
            "{}",
            findings[0].detail
        );
        let http = MockHttp::new(&[("/", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno")]);
        assert!(run_template(yaml, &http).await.is_empty());
    }

    #[test]
    fn flow_parser_subset() {
        let ids = vec![None, Some("b".to_string()), None];
        assert_eq!(
            parse_flow("http(1) && (http('b') || http(3))", &ids).unwrap(),
            Flow::And(
                Box::new(Flow::Call(0)),
                Box::new(Flow::Or(Box::new(Flow::Call(1)), Box::new(Flow::Call(2))))
            )
        );
        assert_eq!(
            parse_flow("http(1); http(2)", &ids).unwrap(),
            Flow::Seq(vec![Flow::Call(0), Flow::Call(1)])
        );
        assert!(parse_flow("http(4)", &ids).is_err());
        assert!(parse_flow("for (let x of iterate()) { http(1) }", &ids).is_err());
        assert!(parse_flow("javascript(1) && http(1)", &ids).is_err());
    }

    #[test]
    fn json_paths() {
        let doc: serde_json::Value =
            serde_json::from_str(r#"{"a":{"b":[{"c":1},{"c":"x"}]},"k y":true}"#).unwrap();
        let eval = |p: &str| eval_json_path(&doc, &parse_json_path(p).unwrap());
        assert_eq!(eval(".a.b[1].c"), vec!["x"]);
        assert_eq!(eval(".a.b[].c"), vec!["1", "x"]);
        assert_eq!(eval(".a | .b | .[0] | .c"), vec!["1"]);
        assert_eq!(eval(".[\"k y\"]"), vec!["true"]);
        assert_eq!(eval(".missing?"), Vec::<String>::new());
        assert!(parse_json_path("to_entries").is_err());
    }

    #[test]
    fn header_and_numbered_parts() {
        assert_eq!(
            parse_part(Some("content_type")).unwrap(),
            Part::Named("content_type".into())
        );
        assert_eq!(
            parse_part(Some("body_2")).unwrap(),
            Part::Numbered(Box::new(Part::Body), 2)
        );
        assert_eq!(parse_part(Some("response")).unwrap(), Part::All);
        assert!(parse_part(Some("Bad Part!")).is_err());
    }

    #[test]
    fn binary_needles_are_hex() {
        assert_eq!(decode_binary_needle("504B0304").unwrap(), b"PK\x03\x04");
        assert_eq!(decode_binary_needle("50 4b 03 04").unwrap(), b"PK\x03\x04");
        assert_eq!(decode_binary_needle("aGVsbG8=").unwrap(), b"hello");
        assert!(decode_binary_needle("not binary!").is_err());
    }

    #[test]
    fn unknown_dsl_names_are_rejected_not_read_as_empty() {
        for ok in [
            "content_type",
            "x_powered_by",
            "body_2",
            "location_1",
            "status_code",
        ] {
            assert!(is_response_field(ok), "{ok}");
        }
        for bad in ["cname", "ip", "http_2_body", "bodyy", "body_0"] {
            assert!(!is_response_field(bad), "{bad}");
        }
        let yaml = "id: t\ninfo: {name: t, severity: info}\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers:\n      - type: dsl\n        dsl: [\"!contains(cname, 'x')\"]\n";
        let err = format!("{:#}", load_nuclei_templates(yaml).unwrap_err());
        assert!(err.contains("cname"), "{err}");
    }

    #[test]
    fn payload_files_load_only_from_the_library() {
        let base = temp_library();
        let lib = base.join("lib");
        std::fs::create_dir_all(lib.join("http/cms")).unwrap();
        std::fs::create_dir_all(lib.join("helpers")).unwrap();
        std::fs::write(lib.join("helpers/users.txt"), "admin\r\n\nroot\n").unwrap();
        std::fs::write(base.join("secret.txt"), "private").unwrap();
        let load = |payload: &str| {
            let yaml = format!("id: t\ninfo: {{name: t, severity: info}}\nhttp:\n  - path: ['{{{{BaseURL}}}}/{{{{user}}}}']\n    payloads:\n      user: {payload}\n    matchers:\n      - type: status\n        status: [200]\n");
            let file = lib.join("http/cms/t.yaml");
            std::fs::write(&file, yaml).unwrap();
            load_template_file_with(&file, &lib.join("http"), &BTreeMap::new()).map(|checks| {
                checks[0].template.blocks[0]
                    .payload_combos
                    .iter()
                    .map(|c| c["user"].clone())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(load("helpers/users.txt").unwrap(), ["admin", "root"]);
        assert_eq!(load("[a, b]").unwrap(), ["a", "b"]);
        // Third-party templates must not read (and send) the user's files.
        for outside in [
            "secret.txt",
            "../../../secret.txt",
            "helpers/../../secret.txt",
            "/etc/hosts.txt",
        ] {
            assert!(load(outside).is_err(), "{outside}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("secret.txt"), lib.join("helpers/link.txt"))
                .unwrap();
            assert!(
                load("helpers/link.txt").is_err(),
                "symlink out of the library"
            );
        }
    }

    #[tokio::test]
    async fn payload_lists_stop_early_and_report_every_match_otherwise() {
        let list: Vec<String> = (0..200).map(|n| format!("p{n}")).collect();
        let yaml = |stop: bool| {
            format!("id: t\ninfo: {{name: t, severity: info}}\nhttp:\n  - path: ['{{{{BaseURL}}}}/{{{{x}}}}']\n    payloads:\n      x: [{}]\n    stop-at-first-match: {stop}\n    matchers:\n      - type: status\n        status: [200]\n", list.join(", "))
        };
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let routes = [("/p3", ok), ("/p7", ok), ("/p150", ok)];
        let http = MockHttp::new(&routes);
        let found = run_template(&yaml(true), &http).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url.path(), "/p3", "first in list order");
        assert!(
            http.seen().len() <= PAYLOAD_WINDOW,
            "rest of the list not sent"
        );

        let http = MockHttp::new(&routes);
        let found = run_template(&yaml(false), &http).await;
        let paths: Vec<&str> = found.iter().map(|f| f.url.path()).collect();
        assert_eq!(paths, ["/p3", "/p7", "/p150"]);
        assert_eq!(http.seen().len(), 200);
    }

    #[tokio::test]
    async fn requests_using_an_extracted_value_stay_in_sequence() {
        let yaml = "id: t\ninfo: {name: t, severity: info}\nhttp:\n  - path: ['{{BaseURL}}/token', '{{BaseURL}}/use/{{tok}}']\n    extractors:\n      - {type: regex, name: tok, internal: true, regex: ['T[0-9]+']}\n    matchers:\n      - {type: word, words: ['welcome']}\n";
        let http = MockHttp::new(&[
            ("/token", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nT42"),
            (
                "/use/T42",
                "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nwelcome",
            ),
        ]);
        let found = run_template(yaml, &http).await;
        assert_eq!(http.seen(), ["/token", "/use/T42"]);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn patterns_use_ascii_classes_with_a_unicode_fallback() {
        assert!(!template_regex(r"^\w+$").unwrap().is_match("é".as_bytes()));
        assert!(template_regex("caf[é]")
            .unwrap()
            .is_match("café".as_bytes()));
        assert!(template_regex("(?i)ADMIN").unwrap().is_match(b"admin"));
        assert!(template_regex("(").is_err());
    }

    #[tokio::test]
    async fn raw_requests_keep_their_order_across_a_payload_list() {
        let yaml = "id: t\ninfo: {name: t, severity: info}\nhttp:\n  - raw:\n      - |\n        GET /first/{{x}} HTTP/1.1\n        Host: {{Hostname}}\n      - |\n        GET /second/{{x}} HTTP/1.1\n        Host: {{Hostname}}\n    payloads:\n      x: [a, b, c]\n    matchers:\n      - {type: status, status: [200]}\n";
        let http = MockHttp::new(&[]);
        run_template(yaml, &http).await;
        let seen = http.seen();
        assert_eq!(seen.len(), 6);
        assert!(
            seen[..3].iter().all(|p| p.starts_with("/first/")),
            "{seen:?}"
        );
        assert!(
            seen[3..].iter().all(|p| p.starts_with("/second/")),
            "{seen:?}"
        );
    }
}
