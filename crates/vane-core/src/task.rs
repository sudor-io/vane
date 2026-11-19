//! Task and work-unit models for the audit runner.

use crate::config::ScanConfig;
use crate::http::HttpExchange;
use crate::insertion::InsertionPoint;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaskId(pub u64);

/// How broadly a check wants to fan out across items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckScope {
    /// Once per host (config probes, TLS checks…).
    Host,
    /// Once per audited request (passive-style analysis).
    Request,
    /// Once per (request, insertion point) — the classic active case.
    InsertionPoint,
}

/// A scan: scope + configuration.
#[derive(Debug, Clone)]
pub struct AuditTask {
    pub id: TaskId,
    pub start_urls: Vec<url::Url>,
    pub config: ScanConfig,
}

impl AuditTask {
    pub fn new(start_urls: Vec<url::Url>, config: ScanConfig) -> Self {
        Self {
            id: TaskId(0),
            start_urls,
            config,
        }
    }
}

/// One auditable unit: a base exchange plus its derived insertion points.
#[derive(Debug, Clone)]
pub struct AuditItem {
    pub base: HttpExchange,
    pub insertion_points: Vec<InsertionPoint>,
}

/// A schedulable unit of audit work (CheckScope fan-out produces these).
#[derive(Debug, Clone)]
pub enum WorkUnit {
    Host {
        task: TaskId,
        host: String,
    },
    Request {
        task: TaskId,
        item: usize,
    },
    InsertionPoint {
        task: TaskId,
        item: usize,
        ip: usize,
    },
}

/// Consecutive-failure accounting per audit item.
/// Mirrors the researched semantics: N consecutive check failures → the runner
/// stops working this insertion point; M skipped insertion points → fail the item.
///
/// State machine: `record_check_failure` only counts. The runner observes
/// `insertion_point_should_skip()`, abandons the IP, and calls
/// `record_insertion_point_abandoned()` to escalate. Success resets the streak.
#[derive(Debug, Clone)]
pub struct FailureBudget {
    pub skip_insertion_point_after: u32,
    pub fail_item_after: u32,
    check_failures: u32,
    insertion_point_failures: u32,
}

impl FailureBudget {
    pub fn new(skip_after: u32, fail_after: u32) -> Self {
        Self {
            skip_insertion_point_after: skip_after,
            fail_item_after: fail_after,
            check_failures: 0,
            insertion_point_failures: 0,
        }
    }

    pub fn record_check_failure(&mut self) {
        self.check_failures += 1;
    }

    /// The runner calls this when it abandons an insertion point (after
    /// `insertion_point_should_skip()` returned true).
    pub fn record_insertion_point_abandoned(&mut self) {
        self.insertion_point_failures += 1;
        self.check_failures = 0;
    }

    pub fn record_success(&mut self) {
        self.check_failures = 0;
    }

    pub fn insertion_point_should_skip(&self) -> bool {
        self.check_failures >= self.skip_insertion_point_after
    }

    pub fn item_failed(&self) -> bool {
        self.insertion_point_failures >= self.fail_item_after
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_budget_escalates() {
        let mut b = FailureBudget::new(2, 2);
        b.record_check_failure();
        assert!(!b.insertion_point_should_skip());
        b.record_check_failure();
        // Two consecutive check failures → runner abandons this insertion point
        assert!(b.insertion_point_should_skip());
        b.record_insertion_point_abandoned();
        assert!(!b.item_failed());
        // A second abandoned insertion point fails the item
        b.record_check_failure();
        b.record_check_failure();
        assert!(b.insertion_point_should_skip());
        b.record_insertion_point_abandoned();
        assert!(b.item_failed());
        // success resets the streak
        b.record_success();
        assert!(!b.insertion_point_should_skip());
    }
}
