//! vane-dsl — declarative YAML checks compiled to active checks.
//!
//! A check is a YAML document (multi-document files are supported):
//!
//! ```yaml
//! id: dsl.sql-error-signature
//! issue_def_id: 1049088
//! phase: A2
//! confidence: firm
//! insertion_kinds: [param_url, param_body, param_json]
//! probes:
//!   - payload: "'"
//!     detail: "Single quote on '{param}' produced a database error signature."
//!     match:
//!       status: [500]
//!       body_contains_any: ["SQL syntax", "mysql_fetch"]
//! ```
//!
//! Probes replace the insertion point value; placeholders `{marker}` (unique
//! canary), `{original}` (base value), `{oast}` (`{oast_url}`), `{oast_domain}`
//! and `{oast_authority}` expand at send time. Response matchers are combined
//! with AND (each listed condition must hold); list values are AND for
//! `body_contains`/`body_not_contains`, OR for `body_contains_any`/
//! `body_regex`/`status`/`header_contains`. `match.oast: true` waits once per
//! parameter for callbacks to a minted OAST payload.

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::http::{HttpExchange, Response};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::oast::{OastPayload, OastSpec};
use vane_core::task::CheckScope;
use vane_core::{InsertionKind, InsertionPoint, Phase};

pub mod nuclei;

static MARKER_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_marker() -> String {
    let n = MARKER_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("vaneDsl{n:08x}")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    id: String,
    issue_def_id: u32,
    phase: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    confidence: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    cwe: Vec<String>,
    #[serde(default)]
    uses_oast: bool,
    #[serde(default)]
    insertion_kinds: Vec<String>,
    #[serde(default)]
    skip_parameters: Vec<String>,
    #[serde(default)]
    detail: Option<String>,
    probes: Vec<RawProbe>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProbe {
    payload: String,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default, rename = "match")]
    matcher: RawMatch,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    #[serde(default)]
    status: Vec<u16>,
    #[serde(default)]
    body_contains: Vec<String>,
    #[serde(default)]
    body_contains_any: Vec<String>,
    #[serde(default)]
    body_not_contains: Vec<String>,
    #[serde(default)]
    body_regex: Vec<String>,
    #[serde(default)]
    body_contains_marker: bool,
    #[serde(default)]
    oast: bool,
    #[serde(default)]
    header_contains: BTreeMap<String, Vec<String>>,
}

/// A compiled declarative check (one YAML definition).
#[derive(Debug)]
pub struct DslCheck {
    id: String,
    issue_def_id: u32,
    phase: Phase,
    name: Option<String>,
    severity: Option<Severity>,
    confidence: Option<Confidence>,
    remediation: Option<String>,
    cwe: Option<Vec<String>>,
    uses_oast: bool,
    insertion_kinds: Option<HashSet<InsertionKind>>,
    skip_parameters: Vec<String>,
    detail: Option<String>,
    probes: Vec<CompiledProbe>,
}

#[derive(Debug)]
struct CompiledProbe {
    payload: String,
    detail: Option<String>,
    matcher: CompiledMatch,
}

#[derive(Debug)]
struct CompiledMatch {
    status: Vec<u16>,
    body_contains: Vec<String>,
    body_contains_any: Vec<String>,
    body_not_contains: Vec<String>,
    body_regex: Vec<Regex>,
    body_contains_marker: bool,
    oast: bool,
    header_contains: Vec<(String, Vec<String>)>,
}

struct PendingOast {
    payload_id: String,
    parameter: String,
    exchange: HttpExchange,
    marker: String,
    payload: String,
}

impl DslCheck {
    /// Stable check identifier from the YAML `id`.
    pub fn check_id(&self) -> &str {
        &self.id
    }

    /// Issue-definition id declared by the check.
    pub fn definition_id(&self) -> u32 {
        self.issue_def_id
    }

    fn accepts(&self, ip: &InsertionPoint) -> bool {
        if let Some(kinds) = &self.insertion_kinds {
            if !kinds.contains(&ip.kind) {
                return false;
            }
        }
        let lower = ip.name.to_ascii_lowercase();
        !self.skip_parameters.iter().any(|p| {
            let p = p.to_ascii_lowercase();
            lower == p || lower.ends_with(&format!(".{p}"))
        })
    }

    fn build_finding(
        &self,
        ctx: &ActiveCheckContext<'_>,
        ip: &InsertionPoint,
        detail: String,
        confidence: Confidence,
    ) -> Finding {
        let mut f = ctx.finding(self.issue_def_id, detail, confidence);
        if let Some(name) = &self.name {
            f.name = name.clone();
        }
        if let Some(severity) = self.severity {
            f.severity = severity;
        }
        if let Some(remediation) = &self.remediation {
            f.remediation = remediation.clone();
        }
        if let Some(cwe) = &self.cwe {
            f.cwe = cwe.iter().cloned().collect();
        }
        f.parameter = Some(ip.name.clone());
        f
    }
}

impl CompiledProbe {
    fn matches(&self, resp: &Response, marker: &str) -> bool {
        let m = &self.matcher;
        if !m.status.is_empty() && !m.status.contains(&resp.status()) {
            return false;
        }
        let body = String::from_utf8_lossy(resp.body());
        if !m.body_contains.is_empty()
            && !m.body_contains.iter().all(|needle| body.contains(needle))
        {
            return false;
        }
        if !m.body_contains_any.is_empty()
            && !m
                .body_contains_any
                .iter()
                .any(|needle| body.contains(needle))
        {
            return false;
        }
        if m.body_not_contains
            .iter()
            .any(|needle| body.contains(needle))
        {
            return false;
        }
        if !m.body_regex.is_empty() && !m.body_regex.iter().any(|re| re.is_match(&body)) {
            return false;
        }
        if m.body_contains_marker && !body.contains(marker) {
            return false;
        }
        for (name, needles) in &m.header_contains {
            let value = resp.header(name).unwrap_or("");
            if !needles.iter().any(|needle| value.contains(needle)) {
                return false;
            }
        }
        true
    }
}

impl ActiveCheck for DslCheck {
    fn id(&self) -> &str {
        &self.id
    }

    fn phase(&self) -> Phase {
        self.phase
    }

    fn scope(&self) -> CheckScope {
        CheckScope::InsertionPoint
    }

    fn issue_def_id(&self) -> u32 {
        self.issue_def_id
    }

    fn uses_oast(&self) -> bool {
        self.uses_oast
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ip) = ctx.insertion_point else {
                return vec![];
            };
            if !self.accepts(ip) {
                return vec![];
            }
            let base = &ctx.exchange.request;
            let original = String::from_utf8_lossy(&ip.base_value).into_owned();
            let mut findings = Vec::new();
            let mut pending: Vec<PendingOast> = Vec::new();

            for probe in &self.probes {
                let oast_payload: Option<OastPayload> = if payload_uses_oast(&probe.payload) {
                    let Some(oast) = ctx.oast else {
                        continue;
                    };
                    let spec = OastSpec {
                        issue_def_id: self.issue_def_id,
                        url: base.url.to_string(),
                        parameter: Some(ip.name.clone()),
                        detail: format!("DSL check '{}'", self.id),
                    };
                    Some(oast.mint(spec))
                } else {
                    None
                };
                let marker = next_marker();
                let payload =
                    expand_payload(&probe.payload, &marker, &original, oast_payload.as_ref());
                let request = ip.build_request(base, &encode_splice(ip, &payload));
                let Ok(resp) = ctx.http.send(request.clone()).await else {
                    continue;
                };
                if probe.matcher.oast {
                    if let Some(op) = oast_payload {
                        pending.push(PendingOast {
                            payload_id: op.id,
                            parameter: ip.name.clone(),
                            exchange: HttpExchange::observed(request, resp),
                            marker,
                            payload,
                        });
                    }
                    continue;
                }
                if probe.matches(&resp, &marker) {
                    let status = resp.status();
                    let template = probe.detail.as_deref().or(self.detail.as_deref());
                    let fallback = format!(
                        "Declarative check '{}' matched on parameter '{}' with payload '{}' (status {status}).",
                        self.id, ip.name, payload
                    );
                    let detail = render_detail(
                        template, &self.id, &ip.name, &payload, &marker, status, &fallback,
                    );
                    let confidence = self.confidence.unwrap_or(Confidence::Firm);
                    let mut f = self.build_finding(ctx, ip, detail, confidence);
                    f.evidence = vec![ctx.exchange.clone(), HttpExchange::observed(request, resp)];
                    findings.push(f);
                    return findings; // first matching probe wins per parameter
                }
            }

            if !pending.is_empty() {
                if let Some(oast) = ctx.oast {
                    let ids: Vec<String> = pending.iter().map(|p| p.payload_id.clone()).collect();
                    let hits = oast.wait_any(&ids, oast.timeout()).await;
                    for (id, interactions) in hits {
                        let Some(p) = pending.iter().find(|p| p.payload_id == id) else {
                            continue;
                        };
                        let protocols: Vec<String> = interactions
                            .iter()
                            .map(|i| format!("{} {}", i.protocol, i.detail))
                            .collect();
                        let generated = format!(
                            "Declarative check '{}' received an out-of-band callback for parameter '{}' ({}).",
                            self.id,
                            p.parameter,
                            protocols.join("; ")
                        );
                        let detail = match self.detail.as_deref() {
                            Some(template) => format!(
                                "{} Callback(s): {}",
                                render_detail(
                                    Some(template),
                                    &self.id,
                                    &p.parameter,
                                    &p.payload,
                                    &p.marker,
                                    0,
                                    &generated
                                ),
                                protocols.join("; ")
                            ),
                            None => generated,
                        };
                        let confidence = self.confidence.unwrap_or(Confidence::Certain);
                        let mut f = self.build_finding(ctx, ip, detail, confidence);
                        f.parameter = Some(p.parameter.clone());
                        f.evidence = vec![ctx.exchange.clone(), p.exchange.clone()];
                        f.oast = interactions;
                        findings.push(f);
                    }
                }
            }
            findings
        })
    }
}

// ------------------------------------------------------------------ loading

/// Parse one or more YAML documents into compiled checks.
pub fn load_checks(yaml: &str) -> Result<Vec<DslCheck>> {
    let mut out = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(yaml) {
        let raw = RawCheck::deserialize(doc).context("parsing DSL check YAML")?;
        out.push(compile(raw)?);
    }
    if out.is_empty() {
        bail!("no check definitions found in YAML input");
    }
    Ok(out)
}

/// Load checks from a YAML file or every `*.yaml`/`*.yml` file in a directory
/// (sorted by filename). Duplicate ids within the loaded set are rejected.
pub fn load_checks_path(path: &Path) -> Result<Vec<DslCheck>> {
    if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("reading directory {}", path.display()))?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "yaml" | "yml"))
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        if files.is_empty() {
            bail!("no .yaml/.yml check files in {}", path.display());
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for file in files {
            for check in load_checks_file(&file)? {
                if !seen.insert(check.id.clone()) {
                    bail!(
                        "duplicate DSL check id '{}' (from {})",
                        check.id,
                        file.display()
                    );
                }
                out.push(check);
            }
        }
        Ok(out)
    } else {
        load_checks_file(path)
    }
}

/// Load checks from several file/directory paths, rejecting duplicate ids
/// across all of them.
pub fn load_checks_paths<P: AsRef<Path>>(paths: &[P]) -> Result<Vec<DslCheck>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        for check in load_checks_path(path.as_ref())? {
            if !seen.insert(check.id.clone()) {
                bail!("duplicate DSL check id '{}' across paths", check.id);
            }
            out.push(check);
        }
    }
    Ok(out)
}

fn load_checks_file(path: &Path) -> Result<Vec<DslCheck>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading DSL check file {}", path.display()))?;
    let checks = load_checks(&text).with_context(|| format!("loading {}", path.display()))?;
    let mut seen = HashSet::new();
    for check in &checks {
        if !seen.insert(check.id.clone()) {
            bail!("{}: duplicate check id '{}'", path.display(), check.id);
        }
    }
    Ok(checks)
}

fn compile(raw: RawCheck) -> Result<DslCheck> {
    let id = raw.id.trim().to_string();
    if id.is_empty() {
        bail!("check id must not be empty");
    }
    if !id.starts_with("dsl.") {
        bail!("check id '{id}' must start with 'dsl.'");
    }
    if raw.issue_def_id == 0 {
        bail!("check '{id}': issue_def_id must be non-zero");
    }
    if let Some(scope) = &raw.scope {
        if scope != "insertion_point" {
            bail!("check '{id}': unsupported scope '{scope}' (only 'insertion_point')");
        }
    }
    let phase = parse_phase(&raw.phase)
        .with_context(|| format!("check '{id}': invalid phase '{}'", raw.phase))?;
    if phase.is_passive() {
        bail!(
            "check '{id}': DSL checks must use an active phase (A1-A5, S2, S3), got '{}'",
            raw.phase
        );
    }
    let severity = match &raw.severity {
        Some(s) => {
            let sev = Severity::parse(s)
                .with_context(|| format!("check '{id}': invalid severity '{s}'"))?;
            if sev == Severity::FalsePositive {
                bail!("check '{id}': severity must be high, medium, low, or info");
            }
            Some(sev)
        }
        None => None,
    };
    let confidence = match &raw.confidence {
        Some(c) => Some(
            parse_confidence(c)
                .with_context(|| format!("check '{id}': invalid confidence '{c}'"))?,
        ),
        None => None,
    };
    let insertion_kinds = if raw.insertion_kinds.is_empty() {
        None
    } else {
        let mut set = HashSet::new();
        for name in &raw.insertion_kinds {
            let kind = InsertionKind::from_config_name(name)
                .with_context(|| format!("check '{id}': unknown insertion kind '{name}'"))?;
            set.insert(kind);
        }
        Some(set)
    };
    if raw.probes.is_empty() {
        bail!("check '{id}': at least one probe is required");
    }

    let mut probes = Vec::with_capacity(raw.probes.len());
    let mut references_oast = false;
    for (idx, rp) in raw.probes.iter().enumerate() {
        let which = format!("check '{id}' probe #{}", idx + 1);
        if rp.payload.is_empty() {
            bail!("{which}: payload must not be empty");
        }
        let m = &rp.matcher;
        let has_response_matcher = !m.status.is_empty()
            || !m.body_contains.is_empty()
            || !m.body_contains_any.is_empty()
            || !m.body_not_contains.is_empty()
            || !m.body_regex.is_empty()
            || m.body_contains_marker
            || !m.header_contains.is_empty();
        let payload_oast = payload_uses_oast(&rp.payload);
        if m.oast {
            if has_response_matcher {
                bail!("{which}: match.oast cannot be combined with response matchers");
            }
            if !payload_oast {
                bail!(
                    "{which}: match.oast requires an {{oast}}, {{oast_url}}, {{oast_domain}}, or {{oast_authority}} placeholder in payload"
                );
            }
        } else if !has_response_matcher {
            bail!(
                "{which}: match requires at least one condition (response matcher or oast: true)"
            );
        }
        if m.body_contains_marker && !rp.payload.contains("{marker}") {
            bail!("{which}: body_contains_marker requires {{marker}} in payload");
        }
        let mut regexes = Vec::with_capacity(m.body_regex.len());
        for pattern in &m.body_regex {
            regexes.push(
                Regex::new(pattern)
                    .with_context(|| format!("{which}: invalid body_regex '{pattern}'"))?,
            );
        }
        references_oast |= payload_oast || m.oast;
        probes.push(CompiledProbe {
            payload: rp.payload.clone(),
            detail: rp.detail.clone(),
            matcher: CompiledMatch {
                status: m.status.clone(),
                body_contains: m.body_contains.clone(),
                body_contains_any: m.body_contains_any.clone(),
                body_not_contains: m.body_not_contains.clone(),
                body_regex: regexes,
                body_contains_marker: m.body_contains_marker,
                oast: m.oast,
                header_contains: m
                    .header_contains
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            },
        });
    }
    if raw.uses_oast && !references_oast {
        bail!("check '{id}': uses_oast is true but no probe references an {{oast...}} placeholder");
    }
    Ok(DslCheck {
        id,
        issue_def_id: raw.issue_def_id,
        phase,
        name: raw.name,
        severity,
        confidence,
        remediation: raw.remediation,
        cwe: if raw.cwe.is_empty() {
            None
        } else {
            Some(raw.cwe)
        },
        uses_oast: raw.uses_oast || references_oast,
        insertion_kinds,
        skip_parameters: raw.skip_parameters,
        detail: raw.detail,
        probes,
    })
}

fn parse_phase(s: &str) -> Option<Phase> {
    Some(match s.trim().to_ascii_uppercase().as_str() {
        "P1" => Phase::P1,
        "P2" => Phase::P2,
        "S1" => Phase::S1,
        "A1" => Phase::A1,
        "A2" => Phase::A2,
        "A3" => Phase::A3,
        "A4" => Phase::A4,
        "A5" => Phase::A5,
        "S2" => Phase::S2,
        "S3" => Phase::S3,
        _ => return None,
    })
}

fn parse_confidence(s: &str) -> Option<Confidence> {
    match s.trim().to_ascii_lowercase().as_str() {
        "tentative" => Some(Confidence::Tentative),
        "firm" => Some(Confidence::Firm),
        "certain" => Some(Confidence::Certain),
        _ => None,
    }
}

fn payload_uses_oast(payload: &str) -> bool {
    payload.contains("{oast")
}

fn expand_payload(
    template: &str,
    marker: &str,
    original: &str,
    oast: Option<&OastPayload>,
) -> String {
    let mut out = template
        .replace("{marker}", marker)
        .replace("{original}", original);
    if let Some(op) = oast {
        out = out
            .replace("{oast_url}", &op.url)
            .replace("{oast_domain}", &op.domain)
            .replace("{oast_authority}", &op.authority)
            .replace("{oast}", &op.url);
    }
    out
}

fn render_detail(
    template: Option<&str>,
    id: &str,
    param: &str,
    payload: &str,
    marker: &str,
    status: u16,
    fallback: &str,
) -> String {
    match template {
        Some(t) => t
            .replace("{id}", id)
            .replace("{param}", param)
            .replace("{payload}", payload)
            .replace("{marker}", marker)
            .replace("{status}", &status.to_string()),
        None => fallback.to_string(),
    }
}

fn encode_splice(ip: &InsertionPoint, value: &str) -> Vec<u8> {
    match ip.kind {
        InsertionKind::ParamJson => {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\"").into_bytes()
        }
        _ => value.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use vane_core::http::ResponseMeta;

    const SQLI_YAML: &str = r#"
id: dsl.sql-error
issue_def_id: 1049088
phase: A2
confidence: firm
insertion_kinds: [param_url, param_body, param_json]
skip_parameters: [csrf]
probes:
  - payload: "'"
    detail: "Single quote on '{param}' triggered a database error signature."
    match:
      status: [500, 502]
      body_contains_any: ["SQL syntax", "mysql_fetch"]
"#;

    fn response(status: u16, headers: &str, body: &str) -> Response {
        let raw = format!(
            "HTTP/1.1 {status} OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        Response::from_raw(Bytes::from(raw), ResponseMeta::unmeasured())
    }

    #[test]
    fn loads_a_simple_check() {
        let checks = load_checks(SQLI_YAML).unwrap();
        assert_eq!(checks.len(), 1);
        let c = &checks[0];
        assert_eq!(c.id(), "dsl.sql-error");
        assert_eq!(c.issue_def_id(), 1049088);
        assert_eq!(c.phase(), Phase::A2);
        assert_eq!(c.scope(), CheckScope::InsertionPoint);
        assert!(!c.uses_oast());
        assert_eq!(c.confidence, Some(Confidence::Firm));
        assert_eq!(c.probes.len(), 1);
    }

    #[test]
    fn multi_document_yaml_loads_all_checks() {
        let yaml = format!(
            "{SQLI_YAML}\n---\nid: dsl.traversal\nissue_def_id: 1049344\nphase: A1\nprobes:\n  - payload: \"../../etc/passwd\"\n    match:\n      body_contains: [\"root:x:0:0\"]\n"
        );
        let checks = load_checks(&yaml).unwrap();
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].id(), "dsl.sql-error");
        assert_eq!(checks[1].id(), "dsl.traversal");
    }

    #[test]
    fn validation_rejects_bad_definitions() {
        let cases = [
            // wrong prefix
            "id: sqli\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: x\n    match:\n      body_contains: [x]\n",
            // passive phase not allowed for active DSL checks
            "id: dsl.passive\nissue_def_id: 1049088\nphase: P1\nprobes:\n  - payload: x\n    match:\n      body_contains: [x]\n",
            // unknown field
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nbogus: 1\nprobes:\n  - payload: x\n    match:\n      body_contains: [x]\n",
            // no probes
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nprobes: []\n",
            // no matcher
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: x\n    match: {}\n",
            // unknown insertion kind
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\ninsertion_kinds: [nope]\nprobes:\n  - payload: x\n    match:\n      body_contains: [x]\n",
            // invalid regex
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: x\n    match:\n      body_regex: [\"(\"]\n",
            // marker matcher without placeholder
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: x\n    match:\n      body_contains_marker: true\n",
            // oast match without placeholder
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: x\n    match:\n      oast: true\n",
            // oast combined with response matcher
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: \"http://{oast}/\"\n    match:\n      oast: true\n      status: [200]\n",
            // uses_oast with no oast placeholder
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nuses_oast: true\nprobes:\n  - payload: x\n    match:\n      body_contains: [x]\n",
            // unsupported scope
            "id: dsl.x\nissue_def_id: 1049088\nphase: A2\nscope: request\nprobes:\n  - payload: x\n    match:\n      body_contains: [x]\n",
        ];
        for yaml in cases {
            let err = load_checks(yaml).unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "expected validation error for {yaml}"
            );
        }
    }

    #[test]
    fn matcher_combines_conditions_correctly() {
        let check = load_checks(
            r#"
id: dsl.match-test
issue_def_id: 1049088
phase: A2
probes:
  - payload: "x{marker}"
    match:
      status: [200]
      body_contains: [alpha, beta]
      body_not_contains: ["nope"]
      body_regex: ["num=[0-9]+"]
      body_contains_marker: true
      header_contains:
        X-Test: [yes]
"#,
        )
        .unwrap()
        .remove(0);
        let probe = &check.probes[0];
        let marker = "M123";
        let good = response(200, "X-Test: yes please\r\n", "alpha beta num=42 and M123");
        assert!(probe.matches(&good, marker));
        assert!(!probe.matches(
            &response(200, "X-Test: yes\r\n", "alpha num=42 M123"),
            marker
        ));
        assert!(!probe.matches(
            &response(200, "X-Test: yes\r\n", "alpha beta num=42 M123 nope"),
            marker
        ));
        assert!(!probe.matches(
            &response(200, "X-Test: yes\r\n", "alpha beta num=x M123"),
            marker
        ));
        assert!(!probe.matches(
            &response(200, "X-Test: no\r\n", "alpha beta num=42 M123"),
            marker
        ));
        assert!(!probe.matches(
            &response(500, "X-Test: yes\r\n", "alpha beta num=42 M123"),
            marker
        ));
    }

    #[test]
    fn placeholder_expansion_substitutes_marker_original_and_oast() {
        let oast = OastPayload {
            id: "abc".into(),
            domain: "abc.oast.test".into(),
            url: "http://127.0.0.1:9/abc".into(),
            authority: "127.0.0.1:9".into(),
        };
        let expanded = expand_payload(
            "u={original}&m={marker}&h={oast_domain}&a={oast_authority}&url={oast}&u2={oast_url}",
            "MARK",
            "val",
            Some(&oast),
        );
        assert_eq!(
            expanded,
            "u=val&m=MARK&h=abc.oast.test&a=127.0.0.1:9&url=http://127.0.0.1:9/abc&u2=http://127.0.0.1:9/abc"
        );
        assert_eq!(expand_payload("plain", "M", "v", None), "plain");
    }

    #[test]
    fn oast_placeholder_implies_uses_oast() {
        let check = load_checks(
            r#"
id: dsl.ssrf
issue_def_id: 3146256
phase: A2
probes:
  - payload: "http://{oast}/"
    match:
      oast: true
"#,
        )
        .unwrap()
        .remove(0);
        assert!(check.uses_oast());
    }

    #[test]
    fn skip_parameters_and_kinds_filter_insertion_points() {
        let check = load_checks(SQLI_YAML).unwrap().remove(0);
        let url_ip = InsertionPoint::splice(InsertionKind::ParamUrl, "q", b"x".to_vec(), 0..1);
        let csrf_ip = InsertionPoint::splice(InsertionKind::ParamUrl, "csrf", b"x".to_vec(), 0..1);
        let header_ip =
            InsertionPoint::splice(InsertionKind::Header, "X-Api-Key", b"x".to_vec(), 0..1);
        assert!(check.accepts(&url_ip));
        assert!(!check.accepts(&csrf_ip));
        assert!(!check.accepts(&header_ip), "header kind not in allowlist");
    }

    #[test]
    fn markers_are_unique() {
        let a = next_marker();
        let b = next_marker();
        assert_ne!(a, b);
        assert!(a.starts_with("vaneDsl"));
    }
}
