//! Findings: severity × confidence × evidence, with stable fingerprints.

use crate::http::HttpExchange;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
    /// User-reclassified; excluded from reports by default.
    FalsePositive,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
            Severity::FalsePositive => "false_positive",
        }
    }

    /// Parse the CLI/TOML names (`high`, `medium`, `low`, `info`,
    /// `false_positive`).
    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" => Some(Severity::Info),
            "false_positive" => Some(Severity::FalsePositive),
            _ => None,
        }
    }

    /// Numeric rank, high → info. `FalsePositive` ranks 0 and never trips a
    /// policy threshold.
    fn rank(self) -> u8 {
        match self {
            Severity::High => 4,
            Severity::Medium => 3,
            Severity::Low => 2,
            Severity::Info => 1,
            Severity::FalsePositive => 0,
        }
    }

    /// True when this severity is at or above `threshold` for a CI gate.
    /// False-positive reclassifications never fail a build.
    pub fn at_or_above(self, threshold: Severity) -> bool {
        self != Severity::FalsePositive
            && threshold != Severity::FalsePositive
            && self.rank() >= threshold.rank()
    }
}

/// Confidence ordering: derived Ord means Tentative < Firm < Certain
/// (higher = more confident), matching how consolidation compares findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Tentative,
    Firm,
    Certain,
}

/// An out-of-band callback observed by the OAST listener, attached as proof.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OastInteraction {
    pub payload_id: String,
    /// "dns" | "http" | "smtp" | "tcp"
    pub protocol: String,
    /// Peer address that made the callback.
    pub remote: String,
    /// What was requested: query name, HTTP request line, etc.
    pub detail: String,
    pub at: std::time::SystemTime,
}

/// Stable dedup key: what makes two findings "the same issue".
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FindingFingerprint {
    pub issue_def_id: u32,
    pub url: String,
    /// Insertion-point/parameter identity, when applicable.
    pub parameter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub issue_def_id: u32,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub detail: String,
    pub remediation: String,
    pub url: url::Url,
    pub parameter: Option<String>,
    pub evidence: Vec<HttpExchange>,
    pub oast: Vec<OastInteraction>,
    pub cwe: BTreeSet<String>,
}

impl Finding {
    pub fn fingerprint(&self) -> FindingFingerprint {
        FindingFingerprint {
            issue_def_id: self.issue_def_id,
            url: self.url.as_str().to_string(),
            parameter: self.parameter.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsolidationAction {
    KeepBoth,
    KeepNew,
    KeepExisting,
    MergeDetails,
}

/// Default consolidation: same definition + same URL + same parameter is one issue.
pub fn default_consolidation(new: &Finding, existing: &Finding) -> ConsolidationAction {
    if new.fingerprint() == existing.fingerprint() {
        if new.confidence > existing.confidence || new.evidence.len() > existing.evidence.len() {
            ConsolidationAction::MergeDetails
        } else {
            ConsolidationAction::KeepExisting
        }
    } else {
        ConsolidationAction::KeepBoth
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(confidence: Confidence, evidence: usize) -> Finding {
        Finding {
            issue_def_id: 1049344,
            name: "File path traversal".into(),
            severity: Severity::High,
            confidence,
            detail: "d".into(),
            remediation: "r".into(),
            url: url::Url::parse("http://t.test/f?x=1").unwrap(),
            parameter: Some("x".into()),
            evidence: vec![
                HttpExchange::unsent(crate::http::Request::get(
                    url::Url::parse("http://t.test/f?x=1").unwrap(),
                ));
                evidence
            ],
            oast: vec![],
            cwe: BTreeSet::new(),
        }
    }

    #[test]
    fn fingerprints_equal_for_same_issue() {
        assert_eq!(
            finding(Confidence::Firm, 1).fingerprint(),
            finding(Confidence::Certain, 3).fingerprint()
        );
    }

    #[test]
    fn consolidation_prefers_richer_finding() {
        let weak = finding(Confidence::Tentative, 1);
        let strong = finding(Confidence::Certain, 3);
        assert_eq!(
            default_consolidation(&strong, &weak),
            ConsolidationAction::MergeDetails
        );
        assert_eq!(
            default_consolidation(&weak, &strong),
            ConsolidationAction::KeepExisting
        );
    }

    #[test]
    fn severity_parse_and_threshold_gate() {
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("medium"), Some(Severity::Medium));
        assert_eq!(Severity::parse("bogus"), None);

        assert!(Severity::High.at_or_above(Severity::High));
        assert!(Severity::High.at_or_above(Severity::Low));
        assert!(Severity::Medium.at_or_above(Severity::Medium));
        assert!(!Severity::Medium.at_or_above(Severity::High));
        assert!(!Severity::Low.at_or_above(Severity::Medium));
        assert!(Severity::Info.at_or_above(Severity::Info));
        assert!(!Severity::Info.at_or_above(Severity::Low));
        assert!(!Severity::FalsePositive.at_or_above(Severity::Info));
        assert!(!Severity::High.at_or_above(Severity::FalsePositive));
    }
}
