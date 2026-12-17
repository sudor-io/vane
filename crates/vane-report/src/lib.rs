//! vane-report — HTML, JSON, and SARIF renderers for scan results.

pub mod sarif;

use std::collections::BTreeMap;
use vane_core::issue::Severity;
use vane_core::Finding;

pub use sarif::{sarif, SarifLog};

/// Count of findings per severity, ordered high → info.
pub fn severity_counts(findings: &[Finding]) -> BTreeMap<String, usize> {
    let order = [
        (Severity::High, "high"),
        (Severity::Medium, "medium"),
        (Severity::Low, "low"),
        (Severity::Info, "info"),
        (Severity::FalsePositive, "false_positive"),
    ];
    let mut out = BTreeMap::new();
    for (sev, label) in order {
        let n = findings.iter().filter(|f| f.severity == sev).count();
        if n > 0 {
            out.insert(label.to_string(), n);
        }
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render a self-contained HTML report (evidence inline, collapsible).
pub fn html(target: &str, findings: &[Finding]) -> String {
    let counts = severity_counts(findings);
    let summary: String = counts
        .iter()
        .map(|(sev, n)| format!(r#"<span class="badge {sev}">{sev}: {n}</span> "#))
        .collect();

    let mut sections = String::new();
    for (i, f) in findings.iter().enumerate() {
        let sev = f.severity.as_str();
        let mut evidence = String::new();
        for (j, ex) in f.evidence.iter().enumerate() {
            let req = String::from_utf8_lossy(ex.request.raw()).to_string();
            let resp = ex
                .response
                .as_ref()
                .map(|r| {
                    let head = r.parsed();
                    let mut text = format!("{} {}\r\n", head.status, head.reason);
                    for h in &head.headers {
                        text.push_str(&format!("{}: {}\r\n", h.name, h.value));
                    }
                    text.push_str("\r\n");
                    text.push_str(&String::from_utf8_lossy(
                        &r.body()[..r.body().len().min(4096)],
                    ));
                    text
                })
                .unwrap_or_else(|| "(no response)".to_string());
            evidence.push_str(&format!(
                r#"<details><summary>exchange {j}</summary>
<pre class="req">{}</pre>
<pre class="resp">{}</pre>
</details>"#,
                esc(&req),
                esc(&resp)
            ));
        }
        let oast = if f.oast.is_empty() {
            String::new()
        } else {
            let items: String = f
                .oast
                .iter()
                .map(|i| {
                    format!(
                        "<li><code>{}</code> from {} — {}</li>",
                        esc(&i.protocol),
                        esc(&i.remote),
                        esc(&i.detail)
                    )
                })
                .collect();
            format!("<div class=\"oast\"><b>Out-of-band evidence:</b><ul>{items}</ul></div>")
        };
        let cwe = if f.cwe.is_empty() {
            String::new()
        } else {
            format!(
                r#" <span class="cwe">{}</span>"#,
                esc(&f.cwe.iter().cloned().collect::<Vec<_>>().join(", "))
            )
        };
        sections.push_str(&format!(
            r#"<section class="finding {sev}">
<h3>#{i} [{sev}] {} <span class="conf">confidence: {}</span>{cwe}</h3>
<p class="url">{}</p>
<p>{}</p>
<p class="remediation"><b>Guidance:</b> {}</p>
{oast}
{evidence}
</section>"#,
            esc(&f.name),
            format!("{:?}", f.confidence).to_lowercase(),
            esc(f.url.as_str()),
            esc(&f.detail),
            esc(&f.remediation),
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>vane report — {target}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 60rem; padding: 0 1rem; color: #1a1a2e; }}
h1 {{ border-bottom: 2px solid #16213e; padding-bottom: .3rem; }}
.badge {{ display: inline-block; padding: .15rem .6rem; border-radius: 1rem; color: #fff; margin-right: .3rem; font-size: .85rem; }}
.badge.high {{ background: #b3261e; }} .badge.medium {{ background: #e8710a; }}
.badge.low {{ background: #1a73e8; }} .badge.info {{ background: #5f6368; }}
.finding {{ border: 1px solid #d0d4da; border-left-width: 5px; border-radius: 6px; padding: .4rem 1rem; margin: 1rem 0; }}
.finding.high {{ border-left-color: #b3261e; }} .finding.medium {{ border-left-color: #e8710a; }}
.finding.low {{ border-left-color: #1a73e8; }} .finding.info {{ border-left-color: #5f6368; }}
.conf, .cwe {{ font-size: .8rem; color: #5f6368; font-weight: normal; }}
.url {{ font-family: ui-monospace, monospace; background: #f1f3f4; padding: .2rem .5rem; border-radius: 4px; word-break: break-all; }}
pre {{ background: #f8f9fa; border: 1px solid #e0e0e0; border-radius: 4px; padding: .6rem; overflow-x: auto; font-size: .8rem; white-space: pre-wrap; word-break: break-all; }}
details {{ margin-top: .4rem; }} summary {{ cursor: pointer; color: #1a73e8; }}
.remediation {{ color: #333; }}
.oast {{ background: #fff8e1; border: 1px solid #ffe082; border-radius: 4px; padding: .4rem .8rem; margin: .5rem 0; font-size: .9rem; }}
.oast ul {{ margin: .3rem 0 0 1rem; padding: 0; }}
</style></head><body>
<h1>vane scan report</h1>
<p><b>Target:</b> {}</p>
<p>{summary}</p>
{sections}
<p class="generated">vane — web application security assessment engine</p>
</body></html>"#,
        esc(target),
    )
}

/// JSON export (serde model).
#[derive(serde::Serialize)]
pub struct JsonReport<'a> {
    pub target: &'a str,
    pub finding_count: usize,
    pub findings: Vec<JsonFinding>,
}

#[derive(serde::Serialize)]
pub struct JsonFinding {
    pub id: u32,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub parameter: Option<String>,
    pub detail: String,
    pub cwe: Vec<String>,
    pub evidence_count: usize,
    pub oast_count: usize,
    pub oast: Vec<JsonOast>,
}

#[derive(serde::Serialize)]
pub struct JsonOast {
    pub payload_id: String,
    pub protocol: String,
    pub remote: String,
    pub detail: String,
}

pub fn json<'a>(target: &'a str, findings: &[Finding]) -> JsonReport<'a> {
    JsonReport {
        target,
        finding_count: findings.len(),
        findings: findings
            .iter()
            .map(|f| JsonFinding {
                id: f.issue_def_id,
                name: f.name.clone(),
                severity: f.severity.as_str().to_string(),
                confidence: format!("{:?}", f.confidence).to_lowercase(),
                url: f.url.to_string(),
                parameter: f.parameter.clone(),
                detail: f.detail.clone(),
                cwe: f.cwe.iter().cloned().collect(),
                evidence_count: f.evidence.len(),
                oast_count: f.oast.len(),
                oast: f
                    .oast
                    .iter()
                    .map(|i| JsonOast {
                        payload_id: i.payload_id.clone(),
                        protocol: i.protocol.clone(),
                        remote: i.remote.clone(),
                        detail: i.detail.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}
