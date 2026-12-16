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
use regex::Regex;
use serde::Deserialize;
use url::Url;

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::issue::{Confidence, Finding, OastInteraction, Severity};
use vane_core::oast::OastSpec;
use vane_core::task::CheckScope;
use vane_core::Phase;

use expr::{
    compile_dsl, eval_dsl, interpolate, rand_string, validate_expression, validate_placeholders,
    Expr, Value,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Body,
    Header,
    All,
    Raw,
    StatusCode,
    InteractshProtocol,
    InteractshRequest,
    InteractshResponse,
}

#[derive(Debug, Clone)]
struct CompiledRegex {
    raw: String,
    fixed: Option<Regex>,
}

impl CompiledRegex {
    fn compile(raw: String, known_vars: &HashSet<String>, what: &str) -> Result<Self> {
        validate_placeholders(&raw, known_vars).with_context(|| format!("{what} placeholder"))?;
        let fixed = if raw.contains("{{") {
            None
        } else {
            Some(Regex::new(&raw).with_context(|| format!("invalid regex {what} '{raw}'"))?)
        };
        Ok(Self { raw, fixed })
    }

    fn is_match(&self, text: &str, vars: &BTreeMap<String, String>) -> bool {
        if let Some(re) = &self.fixed {
            return re.is_match(text);
        }
        let Ok(pattern) = interpolate(&self.raw, vars) else {
            return false;
        };
        Regex::new(&pattern)
            .map(|re| re.is_match(text))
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
            dynamic = Regex::new(&pattern).ok()?;
            &dynamic
        };
        let caps = re.captures(text)?;
        caps.get(group).map(|m| m.as_str().to_string())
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
}

#[derive(Debug, Clone)]
struct CompiledExtractor {
    name: Option<String>,
    part: Part,
    regexes: Vec<CompiledRegex>,
    group: usize,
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
}

/// One compiled Nuclei HTTP template usable as an active check.
#[derive(Debug, Clone)]
pub struct NucleiCheck {
    template: CompiledTemplate,
    phase: Phase,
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
    Ok(match raw.trim().to_ascii_lowercase().as_str() {
        "body" => Part::Body,
        "header" | "all_headers" | "headers" => Part::Header,
        "all" => Part::All,
        "raw" => Part::Raw,
        "status_code" | "status" => Part::StatusCode,
        "interactsh_protocol" => Part::InteractshProtocol,
        "interactsh_request" => Part::InteractshRequest,
        "interactsh_response" => Part::InteractshResponse,
        other => bail!("unsupported Nuclei matcher/extractor part '{other}'"),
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
                validate_expression(&ast, known_vars, DSL_FIELDS)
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
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(encoded.trim().as_bytes())
                    .with_context(|| format!("invalid base64 in binary matcher '{encoded}'"))?;
                needles.push(decoded);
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
    })
}

fn compile_extractors(
    raw: Vec<RawExtractor>,
    known_vars: &HashSet<String>,
) -> Result<Vec<CompiledExtractor>> {
    let mut out = Vec::new();
    for (index, extractor) in raw.into_iter().enumerate() {
        let kind = extractor.kind.trim().to_ascii_lowercase();
        if kind != "regex" {
            bail!(
                "unsupported Nuclei extractor type '{}' at index {index}",
                extractor.kind
            );
        }
        if extractor.regex.is_empty() {
            bail!("regex extractor at index {index} has no `regex` list");
        }
        let part =
            parse_part(extractor.part.as_deref()).with_context(|| format!("extractor #{index}"))?;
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
        out.push(CompiledExtractor {
            name: extractor.name,
            part,
            regexes,
            group,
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

fn compile_template(raw: RawTemplate, phase_override: Option<Phase>) -> Result<NucleiCheck> {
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
        "flow",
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

    let mut known_vars: HashSet<String> = BUILTIN_VARS.iter().map(|s| s.to_string()).collect();
    known_vars.extend(variables.keys().cloned());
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
        uses_oast |= block_uses_oast;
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
        });
    }
    if !has_matchers {
        bail!("Nuclei template '{id}' has no matchers");
    }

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
        issue_def_id: synthetic_issue_id(&id),
        id,
        name,
        severity,
        description,
        remediation,
        cwe,
        variables,
        blocks,
        uses_oast,
    };
    Ok(NucleiCheck { template, phase })
}

// ------------------------------------------------------------------ loading

fn parse_yaml_docs(yaml: &str) -> Result<Vec<NucleiCheck>> {
    let mut out = Vec::new();
    for document in serde_yaml::Deserializer::from_str(yaml) {
        let raw = RawTemplate::deserialize(document).context("parsing Nuclei template YAML")?;
        out.push(compile_template(raw, None)?);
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

fn yaml_files_in_dir(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading Nuclei template directory {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| matches!(e.to_ascii_lowercase().as_str(), "yaml" | "yml"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    if files.is_empty() {
        bail!("no .yaml/.yml Nuclei templates in {}", dir.display());
    }
    Ok(files)
}

fn load_template_file(path: &Path) -> Result<Vec<NucleiCheck>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading Nuclei template {}", path.display()))?;
    parse_yaml_docs(&text).with_context(|| format!("loading Nuclei template {}", path.display()))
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
    let mut report = NucleiLoadReport::default();
    for path in paths {
        let path = path.as_ref();
        if path.is_dir() {
            let files = yaml_files_in_dir(path)?;
            for file in files {
                match load_template_file(&file) {
                    Ok(checks) => report.checks.extend(checks),
                    Err(err) => report.skipped.push((file, format!("{err:#}"))),
                }
            }
        } else {
            report.checks.extend(load_template_file(path)?);
        }
    }
    check_unique(&report.checks)?;
    Ok(report)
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

struct ResponseCtx<'a> {
    status: u16,
    body: &'a [u8],
    raw: &'a [u8],
    head: String,
    duration_ms: f64,
    interactions: &'a [OastInteraction],
    vars: &'a BTreeMap<String, String>,
}

impl ResponseCtx<'_> {
    fn text_part(&self, part: Part) -> String {
        match part {
            Part::Body => String::from_utf8_lossy(self.body).into_owned(),
            Part::Header => self.head.clone(),
            Part::All => String::from_utf8_lossy(self.raw).into_owned(),
            Part::Raw => String::from_utf8_lossy(self.raw).into_owned(),
            Part::StatusCode => self.status.to_string(),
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

    fn bytes_part(&self, part: Part) -> Vec<u8> {
        match part {
            Part::Body => self.body.to_vec(),
            Part::Header => self.head.as_bytes().to_vec(),
            Part::All | Part::Raw => self.raw.to_vec(),
            Part::StatusCode => self.status.to_string().into_bytes(),
            Part::InteractshProtocol | Part::InteractshRequest | Part::InteractshResponse => {
                self.text_part(part).into_bytes()
            }
        }
    }

    fn dsl_vars(&self) -> BTreeMap<String, Value> {
        let mut map = BTreeMap::new();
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
            "all".into(),
            Value::Str(String::from_utf8_lossy(self.raw).into_owned()),
        );
        map.insert(
            "interactsh_protocol".into(),
            Value::Str(self.text_part(Part::InteractshProtocol)),
        );
        map.insert(
            "interactsh_request".into(),
            Value::Str(self.text_part(Part::InteractshRequest)),
        );
        map.insert(
            "interactsh_response".into(),
            Value::Str(self.text_part(Part::InteractshResponse)),
        );
        map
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
            let source = ctx.text_part(matcher.part);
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
            let source = ctx.text_part(matcher.part);
            combine(
                regexes.iter().map(|re| re.is_match(&source, ctx.vars)),
                matcher.condition,
            )
        }
        MatcherKind::Dsl(exprs) => {
            let vars = ctx.dsl_vars();
            combine(
                exprs
                    .iter()
                    .map(|expr| eval_dsl(expr, &vars).unwrap_or(false)),
                matcher.condition,
            )
        }
        MatcherKind::Binary(needles) => {
            let source = ctx.bytes_part(matcher.part);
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

struct ProbeRecord {
    request: Request,
    response: Response,
    payload_id: Option<String>,
    interactions: Vec<OastInteraction>,
    vars: BTreeMap<String, String>,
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
            let mut extracted: BTreeMap<String, String> = BTreeMap::new();
            let mut findings = Vec::new();

            for block in &self.template.blocks {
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
                for template in &request_templates {
                    for combo in &block.payload_combos {
                        let oast_vars = if block.uses_oast {
                            let Some(oast) = ctx.oast else {
                                continue;
                            };
                            let payload = oast.mint(OastSpec {
                                issue_def_id: self.template.issue_def_id,
                                url: base_url.to_string(),
                                parameter: None,
                                detail: format!(
                                    "Nuclei template '{}' out-of-band callback",
                                    self.template.id
                                ),
                            });
                            let mut vars = BTreeMap::new();
                            vars.insert("interactsh-url".to_string(), payload.url.clone());
                            vars.insert("interactsh_domain".to_string(), payload.domain.clone());
                            vars.insert("interactsh-id".to_string(), payload.id.clone());
                            Some((payload.id, vars))
                        } else {
                            None
                        };
                        let oast_payload_id = oast_vars.as_ref().map(|(id, _)| id.clone());
                        let oast_map = oast_vars
                            .as_ref()
                            .map(|(_, map)| map.clone())
                            .unwrap_or_default();
                        let vars =
                            resolve_vars(&self.template, &builtins, &extracted, combo, &oast_map);
                        let request = match template {
                            RequestTemplate::Path { method, path } => {
                                let Ok(path) = interpolate(path, &vars) else {
                                    continue;
                                };
                                let mut headers = Vec::with_capacity(block.headers.len());
                                let mut failed = false;
                                for (name, value) in &block.headers {
                                    match interpolate(value, &vars) {
                                        Ok(v) => headers.push((name.clone(), v)),
                                        Err(_) => {
                                            failed = true;
                                            break;
                                        }
                                    }
                                }
                                if failed {
                                    continue;
                                }
                                let body = match &block.body {
                                    Some(body) => match interpolate(body, &vars) {
                                        Ok(v) => Some(v),
                                        Err(_) => continue,
                                    },
                                    None => None,
                                };
                                build_path_request(
                                    &base_url,
                                    method,
                                    &path,
                                    &headers,
                                    body.as_deref(),
                                )
                            }
                            RequestTemplate::Raw(raw) => {
                                let Ok(raw) = interpolate(raw, &vars) else {
                                    continue;
                                };
                                build_raw_request(&base_url, &raw)
                            }
                        };
                        let Ok(response) = ctx.http.send(request.clone()).await else {
                            continue;
                        };
                        let body = response.body();
                        let raw = response.raw();
                        let head_end = response.parsed().body.start.min(raw.len());
                        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                        let view = ResponseCtx {
                            status: response.status(),
                            body,
                            raw,
                            head,
                            duration_ms: response
                                .meta
                                .elapsed
                                .map(|d| d.as_secs_f64() * 1000.0)
                                .unwrap_or(0.0),
                            interactions: &[],
                            vars: &vars,
                        };
                        for extractor in &block.extractors {
                            let Some(name) = &extractor.name else {
                                continue;
                            };
                            let source = view.text_part(extractor.part);
                            let vars = resolve_vars(
                                &self.template,
                                &builtins,
                                &extracted,
                                combo,
                                &oast_map,
                            );
                            for re in &extractor.regexes {
                                if let Some(value) = re.captures(&source, &vars, extractor.group) {
                                    extracted.insert(name.clone(), value);
                                    break;
                                }
                            }
                        }
                        probes.push(ProbeRecord {
                            request,
                            response,
                            payload_id: oast_payload_id,
                            interactions: Vec::new(),
                            vars,
                        });
                    }
                }
                if probes.is_empty() {
                    continue;
                }
                if block.uses_oast {
                    if let Some(oast) = ctx.oast {
                        let ids: Vec<String> =
                            probes.iter().filter_map(|p| p.payload_id.clone()).collect();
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
                if block.matchers.is_empty() {
                    continue;
                }
                for probe in &probes {
                    let raw = probe.response.raw();
                    let head_end = probe.response.parsed().body.start.min(raw.len());
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    let view = ResponseCtx {
                        status: probe.response.status(),
                        body: probe.response.body(),
                        raw,
                        head,
                        duration_ms: probe
                            .response
                            .meta
                            .elapsed
                            .map(|d| d.as_secs_f64() * 1000.0)
                            .unwrap_or(0.0),
                        interactions: &probe.interactions,
                        vars: &probe.vars,
                    };
                    if !eval_matchers(&block.matchers, block.matchers_condition, &view) {
                        continue;
                    }
                    let detail = if self.template.description.trim().is_empty() {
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
                    findings.push(Finding {
                        issue_def_id: self.template.issue_def_id,
                        name: self.template.name.clone(),
                        severity: self.template.severity,
                        confidence: Confidence::Firm,
                        detail,
                        remediation,
                        url: probe.request.url.clone(),
                        parameter: None,
                        evidence: vec![HttpExchange::observed(
                            probe.request.clone(),
                            probe.response.clone(),
                        )],
                        oast: probe.interactions.clone(),
                        cwe: self.template.cwe.clone(),
                    });
                    if block.stop_at_first_match {
                        break;
                    }
                }
            }
            findings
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

        let bad_extractor = "id: x\ninfo:\n  name: x\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n    extractors:\n      - type: json\n        json: [\".

\"]
";
        assert!(
            format!("{:#}", load_nuclei_templates(bad_extractor).unwrap_err())
                .contains("unsupported Nuclei extractor type 'json'")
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
        let dup_report = load_nuclei_templates_lenient(&[&dir]).unwrap_err();
        assert!(format!("{dup_report:#}").contains("duplicate Nuclei template id"));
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
        };
        let status = CompiledMatcher {
            kind: MatcherKind::Status(vec![200]),
            part: Part::Body,
            negative: false,
            condition: Logic::Or,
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
        };
        assert!(eval_matcher(&dsl, &ctx));
        let negative = CompiledMatcher {
            kind: MatcherKind::Status(vec![404]),
            part: Part::Body,
            negative: true,
            condition: Logic::Or,
        };
        assert!(eval_matcher(&negative, &ctx));
    }
}
