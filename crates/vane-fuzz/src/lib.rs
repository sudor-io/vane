//! vane-fuzz — reusable fuzzing engine for the vane VA engine.
//!
//! Reuses the engine's insertion-point algebra and scoped HTTP stack: callers
//! supply a base [`Request`], derive positions with [`discover_positions`]
//! (using `ScanConfig`'s insertion-point config), select a subset with
//! [`PositionFilter`], then drive one of four Burp-Intruder-style attacks over
//! payload sets and match responses with Nuclei-inspired rules.
//!
//! The engine never opens sockets itself: every probe goes through
//! `vane_http::HttpStack` so redirects, rate limiting, per-host concurrency,
//! timeouts, traffic logging, and optional session login/re-auth remain
//! centrally enforced.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use vane_core::http::{Request, Response};
use vane_core::{derive_insertion_points, InsertionKind, InsertionPoint, ScanConfig};
use vane_http::{HttpStack, SendPolicy};

// ------------------------------------------------------------------ positions

/// Derive every insertion point from `request` under `config`'s
/// `insertion_points` settings (kinds, nested derivation, swapping, skip list,
/// and per-request cap).
pub fn discover_positions(request: &Request, config: &ScanConfig) -> Vec<InsertionPoint> {
    derive_insertion_points(request, &config.insertion_points)
}

/// Display label for a position (`kind:name`).
pub fn position_label(point: &InsertionPoint) -> String {
    format!("{}:{}", point.kind.as_str(), point.name)
}

/// Public metadata for one selected position.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PositionInfo {
    pub kind: String,
    pub name: String,
}

/// Build position metadata rows from selected insertion points.
pub fn describe_positions(points: &[InsertionPoint]) -> Vec<PositionInfo> {
    points
        .iter()
        .map(|p| PositionInfo {
            kind: p.kind.as_str().to_string(),
            name: p.name.clone(),
        })
        .collect()
}

/// Parse a position selector: `NAME` or `KIND:NAME` (where `KIND` is a known
/// insertion-point kind; otherwise the whole string is treated as a name).
pub fn parse_position_selector(raw: &str) -> Result<(Option<InsertionKind>, String)> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty position selector");
    }
    if let Some((prefix, name)) = raw.split_once(':') {
        if let Some(kind) = InsertionKind::from_config_name(prefix.trim()) {
            let name = name.trim();
            if name.is_empty() {
                bail!("position selector '{raw}' has an empty name");
            }
            return Ok((Some(kind), name.to_string()));
        }
    }
    Ok((None, raw.to_string()))
}

/// Which derived positions to fuzz.
#[derive(Debug, Clone, Default)]
pub struct PositionFilter {
    /// `NAME` or `KIND:NAME` selectors (OR across selectors; case-insensitive
    /// name match).
    pub selectors: Vec<String>,
    /// Restrict to these insertion-point kinds (AND with selectors).
    pub kinds: Vec<InsertionKind>,
    /// Select every derived position (cannot be combined with selectors/kinds).
    pub all: bool,
}

impl PositionFilter {
    pub fn is_empty(&self) -> bool {
        !self.all && self.selectors.is_empty() && self.kinds.is_empty()
    }

    /// Apply the filter to derived positions. Rejects an empty filter and
    /// selections that match nothing, with the available positions in the
    /// error.
    pub fn apply(&self, points: &[InsertionPoint]) -> Result<Vec<InsertionPoint>> {
        if self.all {
            if !self.selectors.is_empty() || !self.kinds.is_empty() {
                bail!("position filter: `all` cannot be combined with selectors or kinds");
            }
            if points.is_empty() {
                bail!("no insertion points derived from the request");
            }
            return Ok(points.to_vec());
        }
        if self.is_empty() {
            let available: Vec<String> = points.iter().map(position_label).collect();
            bail!(
                "no positions selected; choose position selectors or kinds (available: {})",
                if available.is_empty() {
                    "(none)".to_string()
                } else {
                    available.join(", ")
                }
            );
        }
        let parsed = self
            .selectors
            .iter()
            .map(|raw| parse_position_selector(raw))
            .collect::<Result<Vec<_>>>()?;
        let selected: Vec<InsertionPoint> = points
            .iter()
            .filter(|point| {
                let kind_ok = self.kinds.is_empty() || self.kinds.contains(&point.kind);
                let selector_ok = parsed.is_empty()
                    || parsed.iter().any(|(kind, name)| {
                        kind.is_none_or(|k| k == point.kind)
                            && point.name.eq_ignore_ascii_case(name)
                    });
                kind_ok && selector_ok
            })
            .cloned()
            .collect();
        if selected.is_empty() {
            let available: Vec<String> = points.iter().map(position_label).collect();
            bail!(
                "no insertion points match the selection (available: {})",
                if available.is_empty() {
                    "(none)".to_string()
                } else {
                    available.join(", ")
                }
            );
        }
        Ok(selected)
    }
}

// ------------------------------------------------------------------- attacks

/// Burp-Intruder-style attack types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AttackType {
    /// One position at a time; every payload is tried against every selected
    /// position (the other positions keep their base values).
    #[default]
    Sniper,
    /// The same payload is placed into every selected position simultaneously;
    /// one request per payload.
    BatteringRam,
    /// One payload set per position iterated in lockstep (stops at the
    /// shortest set). A single payload set is shared by every position.
    Pitchfork,
    /// Cartesian product over payload sets, one set per position. A single
    /// payload set is reused for every position.
    ClusterBomb,
}

impl AttackType {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "sniper" => Some(Self::Sniper),
            "battering-ram" | "batteringram" => Some(Self::BatteringRam),
            "pitchfork" => Some(Self::Pitchfork),
            "cluster-bomb" | "clusterbomb" => Some(Self::ClusterBomb),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sniper => "sniper",
            Self::BatteringRam => "battering-ram",
            Self::Pitchfork => "pitchfork",
            Self::ClusterBomb => "cluster-bomb",
        }
    }
}

// --------------------------------------------------------------- processors

/// One payload processor applied to every payload in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadProcessor {
    /// Percent-encode every non-unreserved byte (space → `%20`).
    UrlEncode,
    /// Standard padded Base64.
    Base64,
    /// Lowercase hexadecimal bytes.
    Hex,
    Uppercase,
    Lowercase,
    Prefix(String),
    Suffix(String),
    Replace {
        from: String,
        to: String,
    },
}

impl PayloadProcessor {
    /// Parse a CLI/library spec: `url-encode`, `base64`, `hex`, `uppercase`,
    /// `lowercase`, `prefix=TEXT`, `suffix=TEXT`, or `replace=FROM=>TO`.
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            bail!("empty payload processor");
        }
        if let Some((key, value)) = spec.split_once('=') {
            return Ok(match key.trim().to_ascii_lowercase().as_str() {
                "prefix" => Self::Prefix(value.to_string()),
                "suffix" => Self::Suffix(value.to_string()),
                "replace" => {
                    let (from, to) = value.split_once("=>").ok_or_else(|| {
                        anyhow::anyhow!(
                            "invalid replace processor '{spec}' (expected replace=FROM=>TO)"
                        )
                    })?;
                    if from.is_empty() {
                        bail!("invalid replace processor '{spec}': FROM must not be empty");
                    }
                    Self::Replace {
                        from: from.to_string(),
                        to: to.to_string(),
                    }
                }
                other => bail!(
                    "unknown payload processor '{other}' (expected url-encode|base64|hex|uppercase|lowercase|prefix=TEXT|suffix=TEXT|replace=FROM=>TO)"
                ),
            });
        }
        Ok(match spec.to_ascii_lowercase().replace('_', "-").as_str() {
            "url-encode" | "urlencode" => Self::UrlEncode,
            "base64" => Self::Base64,
            "hex" => Self::Hex,
            "uppercase" | "upper" => Self::Uppercase,
            "lowercase" | "lower" => Self::Lowercase,
            other => bail!(
                "unknown payload processor '{other}' (expected url-encode|base64|hex|uppercase|lowercase|prefix=TEXT|suffix=TEXT|replace=FROM=>TO)"
            ),
        })
    }

    pub fn apply(&self, payload: &str) -> String {
        match self {
            Self::UrlEncode => url_encode(payload),
            Self::Base64 => base64_encode(payload),
            Self::Hex => hex_encode(payload),
            Self::Uppercase => payload.to_uppercase(),
            Self::Lowercase => payload.to_lowercase(),
            Self::Prefix(prefix) => format!("{prefix}{payload}"),
            Self::Suffix(suffix) => format!("{payload}{suffix}"),
            Self::Replace { from, to } => payload.replace(from, to),
        }
    }
}

fn url_encode(payload: &str) -> String {
    let mut out = String::with_capacity(payload.len());
    for byte in payload.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn base64_encode(payload: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(payload.len().div_ceil(3) * 4);
    for chunk in payload.as_bytes().chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn hex_encode(payload: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(payload.len() * 2);
    for byte in payload.bytes() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Apply `processors` to every payload in each set, preserving set order.
pub fn process_payload_sets(
    payload_sets: &[Vec<String>],
    processors: &[PayloadProcessor],
) -> Vec<Vec<String>> {
    payload_sets
        .iter()
        .map(|set| {
            set.iter()
                .map(|payload| {
                    processors
                        .iter()
                        .fold(payload.clone(), |current, processor| {
                            processor.apply(&current)
                        })
                })
                .collect()
        })
        .collect()
}

// ------------------------------------------------------------------ matchers

/// Nuclei-inspired response match rules, combined with AND across configured
/// categories (mirrors the declarative DSL matcher semantics):
/// - `status`: any listed exact status code
/// - `body_size`: any listed exact body byte length
/// - `body_contains`: every substring must appear in the body
/// - `body_contains_any`: at least one substring must appear
/// - `body_not_contains`: none of the substrings may appear
/// - `body_regex`: at least one regex must match the body
/// - `header_contains`: each named header must exist and contain at least one
///   listed substring
///
/// An empty rule set matches every completed response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchRules {
    #[serde(default)]
    pub status: Vec<u16>,
    #[serde(default)]
    pub body_size: Vec<usize>,
    #[serde(default)]
    pub body_contains: Vec<String>,
    #[serde(default)]
    pub body_contains_any: Vec<String>,
    #[serde(default)]
    pub body_not_contains: Vec<String>,
    #[serde(default)]
    pub body_regex: Vec<String>,
    #[serde(default)]
    pub header_contains: BTreeMap<String, Vec<String>>,
}

impl MatchRules {
    pub fn is_empty(&self) -> bool {
        self.status.is_empty()
            && self.body_size.is_empty()
            && self.body_contains.is_empty()
            && self.body_contains_any.is_empty()
            && self.body_not_contains.is_empty()
            && self.body_regex.is_empty()
            && self.header_contains.is_empty()
    }

    /// Compile regexes so invalid patterns fail before any request is sent.
    pub fn compile(&self) -> Result<CompiledMatchRules> {
        let mut regexes = Vec::with_capacity(self.body_regex.len());
        for pattern in &self.body_regex {
            let re =
                Regex::new(pattern).with_context(|| format!("invalid match regex '{pattern}'"))?;
            regexes.push(re);
        }
        Ok(CompiledMatchRules {
            status: self.status.clone(),
            body_size: self.body_size.clone(),
            body_contains: self.body_contains.clone(),
            body_contains_any: self.body_contains_any.clone(),
            body_not_contains: self.body_not_contains.clone(),
            regexes,
            header_contains: self.header_contains.clone(),
        })
    }
}

/// Validated matcher set ready to evaluate responses.
#[derive(Debug, Clone)]
pub struct CompiledMatchRules {
    status: Vec<u16>,
    body_size: Vec<usize>,
    body_contains: Vec<String>,
    body_contains_any: Vec<String>,
    body_not_contains: Vec<String>,
    regexes: Vec<Regex>,
    header_contains: BTreeMap<String, Vec<String>>,
}

impl CompiledMatchRules {
    pub fn matches(&self, resp: &Response) -> bool {
        if !self.status.is_empty() && !self.status.contains(&resp.status()) {
            return false;
        }
        let len = resp.body().len();
        if !self.body_size.is_empty() && !self.body_size.contains(&len) {
            return false;
        }
        let body = String::from_utf8_lossy(resp.body());
        if !self.body_contains.is_empty()
            && !self
                .body_contains
                .iter()
                .all(|needle| body.contains(needle))
        {
            return false;
        }
        if !self.body_contains_any.is_empty()
            && !self
                .body_contains_any
                .iter()
                .any(|needle| body.contains(needle))
        {
            return false;
        }
        if self
            .body_not_contains
            .iter()
            .any(|needle| body.contains(needle))
        {
            return false;
        }
        if !self.regexes.is_empty() && !self.regexes.iter().any(|re| re.is_match(&body)) {
            return false;
        }
        for (name, needles) in &self.header_contains {
            let value = resp.header(name).unwrap_or("");
            if !needles.iter().any(|needle| value.contains(needle)) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug)]
enum MatchSpec {
    Status(u16),
    BodySize(usize),
    BodyContains(String),
    BodyAny(String),
    BodyNot(String),
    Regex(String),
    Header(String, String),
}

impl std::str::FromStr for MatchSpec {
    type Err = String;

    fn from_str(spec: &str) -> std::result::Result<Self, Self::Err> {
        let Some((kind, value)) = spec.split_once('=') else {
            return Err(format!(
                "invalid matcher '{spec}' (expected status=N, size=N, body=TEXT, body-any=TEXT, body-not=TEXT, regex=RE, header=NAME:TEXT)"
            ));
        };
        let value = value.to_string();
        Ok(match kind.trim().to_ascii_lowercase().as_str() {
            "status" => Self::Status(value.parse::<u16>().map_err(|_| {
                format!("invalid status in matcher '{spec}' (expected an integer)")
            })?),
            "size" => {
                Self::BodySize(value.parse::<usize>().map_err(|_| {
                    format!("invalid size in matcher '{spec}' (expected an integer)")
                })?)
            }
            "body" => Self::BodyContains(value),
            "body-any" => Self::BodyAny(value),
            "body-not" => Self::BodyNot(value),
            "regex" => Self::Regex(value),
            "header" => {
                let (name, needle) = value.split_once(':').ok_or_else(|| {
                    format!("invalid header matcher '{spec}' (expected header=NAME:TEXT)")
                })?;
                if name.trim().is_empty() {
                    return Err(format!("header matcher '{spec}' has an empty header name"));
                }
                Self::Header(name.trim().to_ascii_lowercase(), needle.to_string())
            }
            _ => {
                return Err(format!(
                    "unknown matcher kind in '{spec}' (expected status|size|body|body-any|body-not|regex|header)"
                ));
            }
        })
    }
}

impl std::str::FromStr for MatchRules {
    type Err = String;

    fn from_str(specs: &str) -> std::result::Result<Self, Self::Err> {
        let mut rules = MatchRules::default();
        for spec in specs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match spec.parse::<MatchSpec>()? {
                MatchSpec::Status(code) => rules.status.push(code),
                MatchSpec::BodySize(size) => rules.body_size.push(size),
                MatchSpec::BodyContains(text) => rules.body_contains.push(text),
                MatchSpec::BodyAny(text) => rules.body_contains_any.push(text),
                MatchSpec::BodyNot(text) => rules.body_not_contains.push(text),
                MatchSpec::Regex(pattern) => rules.body_regex.push(pattern),
                MatchSpec::Header(name, needle) => {
                    rules.header_contains.entry(name).or_default().push(needle);
                }
            }
        }
        Ok(rules)
    }
}

// ------------------------------------------------------------------- planning

/// One selected assignment inside a planned request.
#[derive(Debug, Clone)]
struct PlannedAssignment {
    position_index: usize,
    payload: String,
}

/// One planned request (a set of position/payload assignments).
#[derive(Debug, Clone)]
struct PlannedCase {
    assignments: Vec<PlannedAssignment>,
}

fn ensure_within_cap(count: usize, max_cases: Option<usize>) -> Result<()> {
    if let Some(max) = max_cases {
        if count > max {
            bail!(
                "fuzz plan would send {count} request(s), exceeding max_cases {max} (raise max_cases or reduce payloads/positions)"
            );
        }
    }
    Ok(())
}

fn flatten_payloads(payload_sets: &[Vec<String>]) -> Vec<&String> {
    payload_sets.iter().flatten().collect()
}

fn sets_for_positions<'a>(
    payload_sets: &'a [Vec<String>],
    positions: &[InsertionPoint],
    attack_name: &str,
) -> Result<Vec<&'a Vec<String>>> {
    if payload_sets.len() == 1 {
        return Ok(vec![&payload_sets[0]; positions.len()]);
    }
    if payload_sets.len() != positions.len() {
        bail!(
            "{attack_name} requires one payload set per selected position ({}) or a single shared set; got {} set(s)",
            positions.len(),
            payload_sets.len()
        );
    }
    Ok(payload_sets.iter().collect())
}

fn plan_cases(
    positions: &[InsertionPoint],
    payload_sets: &[Vec<String>],
    attack: AttackType,
    max_cases: Option<usize>,
) -> Result<Vec<PlannedCase>> {
    if positions.is_empty() {
        bail!("no positions selected");
    }
    if payload_sets.is_empty() || payload_sets.iter().all(|set| set.is_empty()) {
        bail!("no payloads provided");
    }

    match attack {
        AttackType::Sniper => {
            let flat = flatten_payloads(payload_sets);
            let count = positions.len().saturating_mul(flat.len());
            ensure_within_cap(count, max_cases)?;
            let mut cases = Vec::with_capacity(count);
            for position_index in 0..positions.len() {
                for payload in &flat {
                    cases.push(PlannedCase {
                        assignments: vec![PlannedAssignment {
                            position_index,
                            payload: (*payload).clone(),
                        }],
                    });
                }
            }
            Ok(cases)
        }
        AttackType::BatteringRam => {
            let flat = flatten_payloads(payload_sets);
            ensure_within_cap(flat.len(), max_cases)?;
            let mut cases = Vec::with_capacity(flat.len());
            for payload in flat {
                cases.push(PlannedCase {
                    assignments: (0..positions.len())
                        .map(|position_index| PlannedAssignment {
                            position_index,
                            payload: payload.clone(),
                        })
                        .collect(),
                });
            }
            Ok(cases)
        }
        AttackType::Pitchfork => {
            let sets = sets_for_positions(payload_sets, positions, attack.as_str())?;
            for (i, set) in sets.iter().enumerate() {
                if set.is_empty() {
                    bail!(
                        "payload set for position '{}' is empty",
                        position_label(&positions[i])
                    );
                }
            }
            let count = sets.iter().map(|s| s.len()).min().unwrap_or(0);
            ensure_within_cap(count, max_cases)?;
            let mut cases = Vec::with_capacity(count);
            for payload_index in 0..count {
                cases.push(PlannedCase {
                    assignments: sets
                        .iter()
                        .enumerate()
                        .map(|(position_index, set)| PlannedAssignment {
                            position_index,
                            payload: set[payload_index].clone(),
                        })
                        .collect(),
                });
            }
            Ok(cases)
        }
        AttackType::ClusterBomb => {
            let sets = sets_for_positions(payload_sets, positions, attack.as_str())?;
            for (i, set) in sets.iter().enumerate() {
                if set.is_empty() {
                    bail!(
                        "payload set for position '{}' is empty",
                        position_label(&positions[i])
                    );
                }
            }
            let mut count = 1usize;
            for set in &sets {
                count = count
                    .checked_mul(set.len())
                    .ok_or_else(|| anyhow::anyhow!("fuzz plan size overflows"))?;
            }
            ensure_within_cap(count, max_cases)?;
            let mut cases = Vec::with_capacity(count);
            let mut indices = vec![0usize; sets.len()];
            loop {
                cases.push(PlannedCase {
                    assignments: indices
                        .iter()
                        .enumerate()
                        .map(|(position_index, &payload_index)| PlannedAssignment {
                            position_index,
                            payload: sets[position_index][payload_index].clone(),
                        })
                        .collect(),
                });
                let mut k = indices.len();
                let mut done = true;
                while k > 0 {
                    k -= 1;
                    indices[k] += 1;
                    if indices[k] < sets[k].len() {
                        done = false;
                        break;
                    }
                    indices[k] = 0;
                }
                if done {
                    break;
                }
            }
            Ok(cases)
        }
    }
}

// --------------------------------------------------------------- request build

fn encode_payload(kind: InsertionKind, payload: &str) -> Vec<u8> {
    match kind {
        InsertionKind::ParamJson => {
            let escaped = payload.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\"").into_bytes()
        }
        _ => payload.as_bytes().to_vec(),
    }
}

fn ranges_conflict(a: &std::ops::Range<usize>, b: &std::ops::Range<usize>) -> bool {
    let a_empty = a.start >= a.end;
    let b_empty = b.start >= b.end;
    if a_empty && b_empty {
        a.start == b.start
    } else {
        a.start < b.end && b.start < a.end
    }
}

fn validate_position_combination(positions: &[InsertionPoint], attack: AttackType) -> Result<()> {
    if attack == AttackType::Sniper || positions.len() <= 1 {
        return Ok(());
    }
    for i in 0..positions.len() {
        for j in (i + 1)..positions.len() {
            if ranges_conflict(&positions[i].range, &positions[j].range) {
                bail!(
                    "selected insertion points overlap and cannot be combined in one request: {} and {}; use sniper or choose non-overlapping positions",
                    position_label(&positions[i]),
                    position_label(&positions[j])
                );
            }
        }
    }
    Ok(())
}

fn build_case_request(base: &Request, positions: &[InsertionPoint], case: &PlannedCase) -> Request {
    let raw = base.raw();
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut need_form_body = false;
    for assignment in &case.assignments {
        let point = &positions[assignment.position_index];
        let encoded = encode_payload(point.kind, &assignment.payload);
        let mut replacement = Vec::with_capacity(point.prefix.len() + encoded.len());
        replacement.extend_from_slice(&point.prefix);
        replacement.extend_from_slice(&encoded);
        let start = point.range.start.min(raw.len());
        let end = point.range.end.min(raw.len());
        edits.push((start, end, replacement));
        if point.create_form_body {
            need_form_body = true;
        }
    }
    if need_form_body {
        let insert_at = base.parsed().head.end.saturating_sub(2).min(raw.len());
        edits.push((
            insert_at,
            insert_at,
            b"Content-Type: application/x-www-form-urlencoded\r\n".to_vec(),
        ));
    }
    edits.sort_by_key(|(start, end, _)| (*start, *end));
    let mut out = Vec::with_capacity(raw.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        let start = start.max(cursor);
        if start > raw.len() {
            continue;
        }
        out.extend_from_slice(&raw[cursor..start]);
        out.extend_from_slice(&replacement);
        cursor = cursor.max(end);
    }
    out.extend_from_slice(&raw[cursor..]);
    Request::from_raw(base.url.clone(), Bytes::from(out))
}

// -------------------------------------------------------------------- results

/// Login outcome when the preset config enables a session.
#[derive(Debug, Clone, Serialize)]
pub struct FuzzSession {
    pub authenticated: bool,
    pub login_status: Option<u16>,
    pub cookie_count: usize,
    pub message: String,
}

/// One position/payload assignment that produced a result.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AppliedPayload {
    pub position: String,
    pub kind: String,
    pub payload: String,
}

/// One fuzzed request/response outcome.
#[derive(Debug, Clone, Serialize)]
pub struct FuzzResult {
    /// 1-based request number in plan order.
    pub index: usize,
    pub assignments: Vec<AppliedPayload>,
    pub status: Option<u16>,
    pub body_len: Option<usize>,
    pub elapsed_ms: Option<f64>,
    pub matched: bool,
    pub error: Option<String>,
}

/// Complete fuzz-run output (returned by [`fuzz`] and serialized by JSON).
#[derive(Debug, Clone, Serialize)]
pub struct FuzzOutput {
    pub target: String,
    pub attack: AttackType,
    pub positions: Vec<PositionInfo>,
    pub results: Vec<FuzzResult>,
    pub request_count: usize,
    pub matched_count: usize,
    pub cancelled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<FuzzSession>,
}

/// Options for one fuzz run.
#[derive(Debug, Clone)]
pub struct FuzzOptions {
    /// Selected insertion points (typically from [`discover_positions`] +
    /// [`PositionFilter::apply`]).
    pub positions: Vec<InsertionPoint>,
    pub attack: AttackType,
    /// Ordered payload sets. Sniper and battering-ram flatten all sets;
    /// pitchfork and cluster-bomb require one set per position or a single
    /// shared set.
    pub payload_sets: Vec<Vec<String>>,
    /// Payload processors applied in order to every payload before planning.
    pub processors: Vec<PayloadProcessor>,
    pub matchers: MatchRules,
    /// Optional safety cap on the number of planned requests.
    pub max_cases: Option<usize>,
}

/// Run a fuzz plan. Every request goes through the scoped `HttpStack`, honors
/// the config's rate/per-host limits, redirect policy, timeout, and optional
/// session login, and stops scheduling new cases when `cancel` is tripped
/// (in-flight cases finish; `FuzzOutput.cancelled` records truncation).
pub async fn fuzz(
    base: Request,
    config: ScanConfig,
    options: FuzzOptions,
    cancel: CancellationToken,
) -> Result<FuzzOutput> {
    let FuzzOptions {
        positions,
        attack,
        payload_sets,
        processors,
        matchers,
        max_cases,
    } = options;
    if positions.is_empty() {
        bail!("no positions selected");
    }
    let compiled = Arc::new(matchers.compile()?);
    let payload_sets = process_payload_sets(&payload_sets, &processors);
    let cases = plan_cases(&positions, &payload_sets, attack, max_cases)?;
    validate_position_combination(&positions, attack)?;

    let target = base.url.to_string();
    let position_infos = describe_positions(&positions);

    let stack = Arc::new(HttpStack::new(&config)?);
    let session = if config.session.enabled {
        Some(match stack.login().await {
            Ok(info) => FuzzSession {
                authenticated: info.authenticated,
                login_status: info.login_status,
                cookie_count: info.cookie_count,
                message: info.message,
            },
            Err(err) => FuzzSession {
                authenticated: false,
                login_status: None,
                cookie_count: 0,
                message: format!("login failed: {err}"),
            },
        })
    } else {
        None
    };
    let mut policy = SendPolicy::from_config(&config);
    policy.label = "fuzz".to_string();
    let policy = Arc::new(policy);
    let base = Arc::new(base);
    let positions = Arc::new(positions);
    let concurrency = config.execution.parallelism.max(1);
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut set: JoinSet<FuzzResult> = JoinSet::new();
    let mut results: Vec<FuzzResult> = Vec::with_capacity(cases.len());
    let mut cancelled = false;

    for (case_index, case) in cases.into_iter().enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        if cancel.is_cancelled() {
            drop(permit);
            cancelled = true;
            break;
        }
        let stack = Arc::clone(&stack);
        let base = Arc::clone(&base);
        let positions = Arc::clone(&positions);
        let policy = Arc::clone(&policy);
        let compiled = Arc::clone(&compiled);
        set.spawn(async move {
            let _permit = permit;
            let request = build_case_request(&base, &positions, &case);
            let assignments: Vec<AppliedPayload> = case
                .assignments
                .iter()
                .map(|a| {
                    let point = &positions[a.position_index];
                    AppliedPayload {
                        position: point.name.clone(),
                        kind: point.kind.as_str().to_string(),
                        payload: a.payload.clone(),
                    }
                })
                .collect();
            match stack.send(request, &policy).await {
                Ok(resp) => {
                    let matched = compiled.matches(&resp);
                    FuzzResult {
                        index: case_index + 1,
                        assignments,
                        status: Some(resp.status()),
                        body_len: Some(resp.body().len()),
                        elapsed_ms: resp.meta.elapsed.map(|d| d.as_secs_f64() * 1000.0),
                        matched,
                        error: None,
                    }
                }
                Err(err) => FuzzResult {
                    index: case_index + 1,
                    assignments,
                    status: None,
                    body_len: None,
                    elapsed_ms: None,
                    matched: false,
                    error: Some(err.to_string()),
                },
            }
        });
        if set.len() >= concurrency.saturating_mul(2) {
            if let Some(joined) = set.join_next().await {
                results.push(joined.context("fuzz worker task panicked")?);
            }
        }
    }
    while let Some(joined) = set.join_next().await {
        results.push(joined.context("fuzz worker task panicked")?);
    }
    results.sort_by_key(|r| r.index);
    let matched_count = results.iter().filter(|r| r.matched).count();
    let request_count = results.len();
    Ok(FuzzOutput {
        target,
        attack,
        positions: position_infos,
        results,
        request_count,
        matched_count,
        cancelled,
        session,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::http::{Response, ResponseMeta};
    use vane_core::InsertionPoint;

    fn point(kind: InsertionKind, name: &str, start: usize, end: usize) -> InsertionPoint {
        InsertionPoint::splice(kind, name, Vec::new(), start..end)
    }

    fn payload_sets(sets: &[&[&str]]) -> Vec<Vec<String>> {
        sets.iter()
            .map(|s| s.iter().map(|v| v.to_string()).collect())
            .collect()
    }

    fn response(status: u16, body: &str, headers: &[(&str, &str)]) -> Response {
        let mut raw = format!("HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n", body.len());
        for (name, value) in headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        Response::from_raw(Bytes::from(raw), ResponseMeta::unmeasured())
    }

    fn assignments(cases: &[PlannedCase]) -> Vec<Vec<(usize, &str)>> {
        cases
            .iter()
            .map(|case| {
                case.assignments
                    .iter()
                    .map(|a| (a.position_index, a.payload.as_str()))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn attack_planning_covers_all_four_types() {
        let positions = vec![
            point(InsertionKind::ParamUrl, "a", 0, 1),
            point(InsertionKind::ParamUrl, "b", 2, 3),
        ];
        let sets = payload_sets(&[&["x", "y"], &["1"]]);

        let sniper = plan_cases(&positions, &sets, AttackType::Sniper, None).unwrap();
        assert_eq!(
            assignments(&sniper),
            vec![
                vec![(0, "x")],
                vec![(0, "y")],
                vec![(0, "1")],
                vec![(1, "x")],
                vec![(1, "y")],
                vec![(1, "1")],
            ]
        );

        let ram = plan_cases(&positions, &sets, AttackType::BatteringRam, None).unwrap();
        assert_eq!(
            assignments(&ram),
            vec![
                vec![(0, "x"), (1, "x")],
                vec![(0, "y"), (1, "y")],
                vec![(0, "1"), (1, "1")],
            ]
        );

        let pitchfork = plan_cases(&positions, &sets, AttackType::Pitchfork, None).unwrap();
        assert_eq!(assignments(&pitchfork), vec![vec![(0, "x"), (1, "1")]]);

        let cluster = plan_cases(&positions, &sets, AttackType::ClusterBomb, None).unwrap();
        assert_eq!(
            assignments(&cluster),
            vec![vec![(0, "x"), (1, "1")], vec![(0, "y"), (1, "1")],]
        );
    }

    #[test]
    fn single_set_is_reused_for_multi_position_attacks() {
        let positions = vec![
            point(InsertionKind::ParamUrl, "a", 0, 1),
            point(InsertionKind::ParamUrl, "b", 2, 3),
        ];
        let sets = payload_sets(&[&["p", "q"]]);
        let cluster = plan_cases(&positions, &sets, AttackType::ClusterBomb, None).unwrap();
        assert_eq!(
            assignments(&cluster),
            vec![
                vec![(0, "p"), (1, "p")],
                vec![(0, "p"), (1, "q")],
                vec![(0, "q"), (1, "p")],
                vec![(0, "q"), (1, "q")],
            ]
        );
        let pitchfork = plan_cases(&positions, &sets, AttackType::Pitchfork, None).unwrap();
        assert_eq!(
            assignments(&pitchfork),
            vec![vec![(0, "p"), (1, "p")], vec![(0, "q"), (1, "q")]]
        );
    }

    #[test]
    fn planning_rejects_bad_inputs_and_cap_overflow() {
        let positions = vec![
            point(InsertionKind::ParamUrl, "a", 0, 1),
            point(InsertionKind::ParamUrl, "b", 2, 3),
        ];
        let sets = payload_sets(&[&["x", "y"], &["1", "2", "3"], &["z"]]);

        assert!(format!(
            "{:#}",
            plan_cases(&[], &payload_sets(&[&["x"]]), AttackType::Sniper, None).unwrap_err()
        )
        .contains("no positions selected"));
        assert!(format!(
            "{:#}",
            plan_cases(&positions, &payload_sets(&[&[]]), AttackType::Sniper, None).unwrap_err()
        )
        .contains("no payloads"));
        assert!(format!(
            "{:#}",
            plan_cases(&positions, &sets, AttackType::Pitchfork, None).unwrap_err()
        )
        .contains("requires one payload set per selected position"));
        assert!(format!(
            "{:#}",
            plan_cases(&positions, &sets, AttackType::ClusterBomb, None).unwrap_err()
        )
        .contains("requires one payload set per selected position"));

        let oversize = format!(
            "{:#}",
            plan_cases(
                &positions,
                &payload_sets(&[&["x", "y"]]),
                AttackType::Sniper,
                Some(3)
            )
            .unwrap_err()
        );
        assert!(oversize.contains("exceeding max_cases 3"), "{oversize}");
        assert!(plan_cases(
            &positions,
            &payload_sets(&[&["x", "y"]]),
            AttackType::Sniper,
            Some(4)
        )
        .is_ok());
    }

    #[test]
    fn matcher_rules_combine_categories_with_and() {
        let resp = response(
            500,
            "SQL syntax error near 'x'",
            &[("Server", "nginx/1.2"), ("X-Test", "alpha beta")],
        );
        let empty = MatchRules::default();
        assert!(empty.is_empty());
        assert!(empty.compile().unwrap().matches(&resp));

        let rules = MatchRules {
            status: vec![500, 503],
            body_size: vec![resp.body().len()],
            body_contains: vec!["SQL".into(), "error".into()],
            body_contains_any: vec!["nope".into(), "syntax".into()],
            body_not_contains: vec!["Access denied".into()],
            body_regex: vec![r"near '[^']+'".into()],
            header_contains: BTreeMap::from([
                ("server".to_string(), vec!["nginx".to_string()]),
                ("x-test".to_string(), vec!["beta".to_string()]),
            ]),
        };
        let compiled = rules.compile().unwrap();
        assert!(compiled.matches(&resp));

        let mut wrong_status = rules.clone();
        wrong_status.status = vec![200];
        assert!(!wrong_status.compile().unwrap().matches(&resp));

        let mut wrong_body = rules.clone();
        wrong_body.body_contains = vec!["SQL".into(), "missing".into()];
        assert!(!wrong_body.compile().unwrap().matches(&resp));

        let mut excluded = rules.clone();
        excluded.body_not_contains = vec!["near".into()];
        assert!(!excluded.compile().unwrap().matches(&resp));

        let mut wrong_header = rules.clone();
        wrong_header.header_contains =
            BTreeMap::from([("server".to_string(), vec!["apache".to_string()])]);
        assert!(!wrong_header.compile().unwrap().matches(&resp));

        let mut wrong_size = rules.clone();
        wrong_size.body_size = vec![1];
        assert!(!wrong_size.compile().unwrap().matches(&resp));

        let mut bad_regex = rules;
        bad_regex.body_regex = vec!["(".into()];
        assert!(format!("{:#}", bad_regex.compile().unwrap_err()).contains("invalid match regex"));
    }

    #[test]
    fn match_rules_from_str_parses_specs_and_errors() {
        let rules: MatchRules =
            "status=500,status=503,size=12,body=foo,body-any=bar,body-not=baz,regex=qux,header=Server:nginx"
                .parse()
                .unwrap();
        assert_eq!(rules.status, vec![500, 503]);
        assert_eq!(rules.body_size, vec![12]);
        assert_eq!(rules.body_contains, vec!["foo"]);
        assert_eq!(rules.body_contains_any, vec!["bar"]);
        assert_eq!(rules.body_not_contains, vec!["baz"]);
        assert_eq!(rules.body_regex, vec!["qux"]);
        assert_eq!(
            rules.header_contains.get("server").unwrap(),
            &vec!["nginx".to_string()]
        );
        assert!("bogus".parse::<MatchRules>().is_err());
        assert!("status=abc".parse::<MatchRules>().is_err());
        assert!("header=no-colon".parse::<MatchRules>().is_err());
    }

    #[test]
    fn payload_processors_apply_in_order_and_parse_specs() {
        let processors: Vec<PayloadProcessor> = [
            "prefix=<",
            "replace=a=>b",
            "suffix=>",
            "uppercase",
            "url-encode",
        ]
        .iter()
        .map(|s| PayloadProcessor::parse(s).unwrap())
        .collect();
        let processed = process_payload_sets(&[vec!["a b".into()]], &processors);
        assert_eq!(processed[0][0], "%3CB%20B%3E");

        let chained: Vec<PayloadProcessor> = ["base64", "hex", "lowercase"]
            .iter()
            .map(|s| PayloadProcessor::parse(s).unwrap())
            .collect();
        let out = process_payload_sets(&[vec!["hi".into()]], &chained);
        // "hi" -> "aGk=" -> hex -> lowercase
        assert_eq!(out[0][0], "61476b3d");
        let b64 = PayloadProcessor::parse("base64").unwrap().apply("hi");
        assert_eq!(b64, "aGk=");
        assert_eq!(
            PayloadProcessor::parse("url_encode").unwrap().apply("a b"),
            "a%20b"
        );
        assert_eq!(
            PayloadProcessor::parse("lowercase").unwrap().apply("AbC"),
            "abc"
        );
        assert!(PayloadProcessor::parse("").is_err());
        assert!(PayloadProcessor::parse("nope").is_err());
        assert!(PayloadProcessor::parse("replace=bad").is_err());
        assert!(PayloadProcessor::parse("bogus=x").is_err());
    }

    #[test]
    fn position_filter_matches_names_kinds_and_all() {
        let points = vec![
            InsertionPoint::splice(InsertionKind::ParamUrl, "q", b"1".to_vec(), 0..1),
            InsertionPoint::splice(InsertionKind::ParamBody, "body", b"2".to_vec(), 3..4),
            InsertionPoint::splice(InsertionKind::Header, "User-Agent", b"x".to_vec(), 5..6),
        ];

        let empty = PositionFilter::default();
        assert!(empty
            .apply(&points)
            .unwrap_err()
            .to_string()
            .contains("no positions selected"));

        let by_name = PositionFilter {
            selectors: vec!["Q".into()],
            ..Default::default()
        };
        let selected = by_name.apply(&points).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name, "q");

        let by_kind_name = PositionFilter {
            selectors: vec!["param_body:BODY".into()],
            ..Default::default()
        };
        assert_eq!(by_kind_name.apply(&points).unwrap()[0].name, "body");

        let by_kinds = PositionFilter {
            kinds: vec![InsertionKind::ParamUrl, InsertionKind::Header],
            ..Default::default()
        };
        let selected = by_kinds.apply(&points).unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].kind, InsertionKind::ParamUrl);
        assert_eq!(selected[1].kind, InsertionKind::Header);

        let no_match = PositionFilter {
            selectors: vec!["body".into()],
            kinds: vec![InsertionKind::ParamUrl],
            ..Default::default()
        };
        assert!(no_match
            .apply(&points)
            .unwrap_err()
            .to_string()
            .contains("no insertion points match"));

        let all = PositionFilter {
            all: true,
            ..Default::default()
        };
        assert_eq!(all.apply(&points).unwrap().len(), 3);
        let all_plus_selector = PositionFilter {
            all: true,
            selectors: vec!["q".into()],
            ..Default::default()
        };
        assert!(all_plus_selector.apply(&points).is_err());
    }

    #[test]
    fn position_selector_and_describe_helpers() {
        let (kind, name) = parse_position_selector("param_url:q").unwrap();
        assert_eq!(kind, Some(InsertionKind::ParamUrl));
        assert_eq!(name, "q");
        let (kind, name) = parse_position_selector("foo:bar").unwrap();
        assert_eq!(kind, None);
        assert_eq!(name, "foo:bar");
        assert!(parse_position_selector("   ").is_err());
        assert!(parse_position_selector("param_url:").is_err());

        let points = vec![point(InsertionKind::ParamUrl, "q", 0, 1)];
        assert_eq!(position_label(&points[0]), "param_url:q");
        assert_eq!(
            describe_positions(&points),
            vec![PositionInfo {
                kind: "param_url".into(),
                name: "q".into()
            }]
        );
    }

    #[test]
    fn build_case_composes_multiple_positions_and_json_encoding() {
        let url: url::Url = "http://t.test/".parse().unwrap();
        let raw_str = "GET /x?a=1&b=2 HTTP/1.1\r\nHost: t\r\n\r\n";
        let base = Request::from_raw(url.clone(), Bytes::from(raw_str.as_bytes().to_vec()));
        let a_start = raw_str.find("a=1").unwrap() + 2;
        let b_start = raw_str.find("b=2").unwrap() + 2;
        let positions = vec![
            InsertionPoint::splice(
                InsertionKind::ParamUrl,
                "a",
                b"1".to_vec(),
                a_start..a_start + 1,
            ),
            InsertionPoint::splice(
                InsertionKind::ParamUrl,
                "b",
                b"2".to_vec(),
                b_start..b_start + 1,
            ),
        ];
        let case = PlannedCase {
            assignments: vec![
                PlannedAssignment {
                    position_index: 0,
                    payload: "AA".into(),
                },
                PlannedAssignment {
                    position_index: 1,
                    payload: "BB".into(),
                },
            ],
        };
        let built = build_case_request(&base, &positions, &case);
        let text = String::from_utf8_lossy(built.raw());
        assert!(text.contains("/x?a=AA&b=BB HTTP/1.1"), "{text}");
        assert!(!text.contains("a=1"), "{text}");

        // JSON string ranges include their quotes and payloads are re-quoted.
        let body = r#"{"user":"bob"}"#;
        let json_raw = format!(
            "POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let json_base = Request::from_raw(url.clone(), Bytes::from(json_raw.as_bytes().to_vec()));
        let token_start = json_raw.find("\"bob\"").unwrap();
        let json_point = InsertionPoint::splice(
            InsertionKind::ParamJson,
            "user",
            b"\"bob\"".to_vec(),
            token_start..token_start + 5,
        );
        let json_case = PlannedCase {
            assignments: vec![PlannedAssignment {
                position_index: 0,
                payload: "a\"b".into(),
            }],
        };
        let built = build_case_request(&json_base, &[json_point], &json_case);
        let text = String::from_utf8_lossy(built.raw());
        assert!(text.contains(r#"{"user":"a\"b"}"#), "{text}");
    }

    #[test]
    fn build_case_adds_form_body_header_for_swapped_point() {
        let url: url::Url = "http://t.test/".parse().unwrap();
        let raw_str = "GET /x HTTP/1.1\r\nHost: t\r\n\r\n";
        let base = Request::from_raw(url, Bytes::from(raw_str.as_bytes().to_vec()));
        let raw_len = base.raw().len();
        let point =
            InsertionPoint::appended(InsertionKind::ParamBody, "q", raw_len, b"q=".to_vec(), true);
        let case = PlannedCase {
            assignments: vec![PlannedAssignment {
                position_index: 0,
                payload: "hello".into(),
            }],
        };
        let built = build_case_request(&base, &[point], &case);
        let text = String::from_utf8_lossy(built.raw());
        assert!(
            text.contains("Content-Type: application/x-www-form-urlencoded\r\n"),
            "{text}"
        );
        assert!(text.ends_with("\r\n\r\nq=hello"), "{text}");
    }

    #[test]
    fn overlapping_positions_are_rejected_for_multi_position_attacks() {
        let a = point(InsertionKind::ParamUrl, "a", 10, 12);
        let b = point(InsertionKind::ParamBody, "b", 11, 14);
        let err = validate_position_combination(&[a.clone(), b.clone()], AttackType::BatteringRam)
            .unwrap_err();
        assert!(err.to_string().contains("overlap"), "{err}");
        assert!(
            validate_position_combination(&[a.clone(), b], AttackType::Sniper).is_ok(),
            "sniper assigns one position per request"
        );
        let c = point(InsertionKind::ParamUrl, "c", 15, 16);
        assert!(validate_position_combination(&[a, c], AttackType::BatteringRam).is_ok());
    }
}
