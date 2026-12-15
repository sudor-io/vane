//! SARIF 2.1.0 export for CI code-scanning ingestion.

use serde::Serialize;
use std::collections::BTreeMap;
use vane_core::issue::{Finding, Severity};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

#[derive(Debug, Serialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: &'static str,
    pub version: &'static str,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    pub short_description: SarifMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<SarifMessage>,
    pub default_configuration: SarifRuleConfig,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Serialize)]
pub struct SarifRuleConfig {
    pub level: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SarifRuleProperties {
    pub tags: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: &'static str,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    pub partial_fingerprints: BTreeMap<String, String>,
    pub properties: SarifResultProperties,
}

#[derive(Debug, Serialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
}

#[derive(Debug, Serialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResultProperties {
    pub severity: &'static str,
    pub confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
}

/// Map vane severity to a SARIF result level.
fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
        Severity::FalsePositive => "none",
    }
}

/// Render findings as a SARIF 2.1.0 log. Rules are one per issue-definition
/// id, sorted by id; results keep consolidation order and point at the
/// finding URL with the parameter carried in `properties` and the finding
/// fingerprint in `partialFingerprints` for cross-run tracking.
pub fn sarif(findings: &[Finding]) -> SarifLog {
    let mut rules_by_id: BTreeMap<u32, &Finding> = BTreeMap::new();
    for f in findings {
        rules_by_id.entry(f.issue_def_id).or_insert(f);
    }
    let mut rule_indices: BTreeMap<u32, usize> = BTreeMap::new();
    let mut rules = Vec::with_capacity(rules_by_id.len());
    for (idx, (id, f)) in rules_by_id.iter().enumerate() {
        rule_indices.insert(*id, idx);
        let mut tags = vec!["security".to_string()];
        tags.extend(f.cwe.iter().cloned());
        let help = if f.remediation.is_empty() {
            None
        } else {
            Some(SarifMessage {
                text: f.remediation.clone(),
            })
        };
        rules.push(SarifRule {
            id: id.to_string(),
            name: format!("vane-{id}"),
            short_description: SarifMessage {
                text: f.name.clone(),
            },
            help,
            default_configuration: SarifRuleConfig {
                level: level(f.severity),
            },
            properties: SarifRuleProperties { tags },
        });
    }

    let results = findings
        .iter()
        .map(|f| {
            let fp = f.fingerprint();
            let fp_key = format!(
                "{}|{}|{}",
                fp.issue_def_id,
                fp.url,
                fp.parameter.as_deref().unwrap_or("")
            );
            let mut partial_fingerprints = BTreeMap::new();
            partial_fingerprints.insert("vaneFinding/v1".to_string(), fp_key);
            SarifResult {
                rule_id: f.issue_def_id.to_string(),
                rule_index: rule_indices.get(&f.issue_def_id).copied().unwrap_or(0),
                level: level(f.severity),
                message: SarifMessage {
                    text: format!("{}: {}", f.name, f.detail),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: f.url.as_str().to_string(),
                        },
                    },
                }],
                partial_fingerprints,
                properties: SarifResultProperties {
                    severity: f.severity.as_str(),
                    confidence: format!("{:?}", f.confidence).to_lowercase(),
                    parameter: f.parameter.clone(),
                },
            }
        })
        .collect();

    SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "vane",
                    version: env!("CARGO_PKG_VERSION"),
                    rules,
                },
            },
            results,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::http::HttpExchange;
    use vane_core::http::Request;
    use vane_core::issue::Confidence;

    fn finding(id: u32, sev: Severity, url: &str, param: Option<&str>) -> Finding {
        let u: url::Url = url.parse().unwrap();
        Finding {
            issue_def_id: id,
            name: "Cross-site scripting (reflected)".into(),
            severity: sev,
            confidence: Confidence::Certain,
            detail: "probe reflected".into(),
            remediation: "Encode output contextually.".into(),
            url: u.clone(),
            parameter: param.map(String::from),
            evidence: vec![HttpExchange::unsent(Request::get(u))],
            oast: vec![],
            cwe: ["CWE-79".to_string()].into_iter().collect(),
        }
    }

    #[test]
    fn sarif_has_expected_shape_rules_and_results() {
        let findings = vec![
            finding(2097920, Severity::High, "http://t.test/a?q=1", Some("q")),
            finding(2097920, Severity::High, "http://t.test/b?q=1", Some("q")),
            finding(5243136, Severity::Low, "http://t.test/go", None),
        ];
        let log = sarif(&findings);
        let v = serde_json::to_value(&log).unwrap();
        assert_eq!(v["$schema"], SARIF_SCHEMA);
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "vane");
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "2097920");
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"],
            "error"
        );
        assert_eq!(run["tool"]["driver"]["rules"][1]["id"], "5243136");
        assert_eq!(
            run["tool"]["driver"]["rules"][1]["defaultConfiguration"]["level"],
            "note"
        );
        let tags = run["tool"]["driver"]["rules"][0]["properties"]["tags"]
            .as_array()
            .unwrap();
        assert!(tags.iter().any(|t| t == "CWE-79"));

        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        let r = &results[0];
        assert_eq!(r["ruleId"], "2097920");
        assert_eq!(r["ruleIndex"], 0);
        assert_eq!(r["level"], "error");
        assert!(r["message"]["text"]
            .as_str()
            .unwrap()
            .contains("probe reflected"));
        assert_eq!(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "http://t.test/a?q=1"
        );
        assert_eq!(r["properties"]["parameter"], "q");
        assert_eq!(r["properties"]["severity"], "high");
        assert_eq!(r["properties"]["confidence"], "certain");
        assert!(r["partialFingerprints"]["vaneFinding/v1"]
            .as_str()
            .unwrap()
            .contains("2097920|http://t.test/a?q=1|q"));
        assert_eq!(results[2]["level"], "note");
    }

    #[test]
    fn sarif_of_empty_findings_is_valid() {
        let empty: Vec<Finding> = Vec::new();
        let v = serde_json::to_value(sarif(&empty)).unwrap();
        assert_eq!(v["version"], "2.1.0");
        assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(), 0);
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn sarif_level_mapping() {
        assert_eq!(level(Severity::High), "error");
        assert_eq!(level(Severity::Medium), "warning");
        assert_eq!(level(Severity::Low), "note");
        assert_eq!(level(Severity::Info), "note");
        assert_eq!(level(Severity::FalsePositive), "none");
    }
}
