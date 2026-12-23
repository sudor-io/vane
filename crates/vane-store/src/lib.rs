//! vane-store — SQLite persistence, content-addressed blobs, checkpoints,
//! and delta scans.
//!
//! One [`Store`] is an embedded SQLite database. A scan is recorded as a
//! *run* (target, timestamps, page count) with its consolidated findings keyed
//! by fingerprint, evidence exchanges stored as content-addressed blobs, and
//! arbitrary string checkpoints for resumable work. Recording a run diffs its
//! findings against the target's previous finished run and returns a
//! [`Delta`]: new, persisting, and resolved fingerprints.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::issue::{Confidence, Finding, FindingFingerprint, OastInteraction, Severity};

/// Persistent storage handle (single SQLite connection).
pub struct Store {
    conn: Connection,
}

/// Summary of one recorded scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMeta {
    pub id: i64,
    pub target: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub pages: usize,
    pub findings_count: usize,
}

/// A finding as persisted in the store (report-independent snapshot).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredFinding {
    /// Canonical fingerprint key (the same value `Finding::fingerprint` yields).
    pub fingerprint: String,
    pub issue_def_id: u32,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub url: String,
    pub parameter: Option<String>,
    pub detail: String,
    pub remediation: String,
    pub cwe: Vec<String>,
    #[serde(default)]
    pub oast: Vec<OastInteraction>,
}

/// A crawled page archived for resume: raw request/response bytes plus depth.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPage {
    pub url: String,
    pub depth: usize,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
}

/// Resolved bytes of one evidence exchange.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvidence {
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
}

/// Difference between the current run and the previous run for the same target.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Delta {
    /// Previous finished run compared against, if any.
    pub previous_run: Option<i64>,
    /// Fingerprints present now but not in the previous run.
    pub new: Vec<StoredFinding>,
    /// Fingerprints present in both runs.
    pub persisting: Vec<StoredFinding>,
    /// Fingerprints in the previous run that are absent now.
    pub resolved: Vec<StoredFinding>,
}

/// Result of recording one scan.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedScan {
    pub run: RunMeta,
    pub delta: Delta,
}

const SCHEMA_VERSION: &str = "2";

impl Store {
    /// Open (creating if needed) a SQLite file at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path.as_ref())
            .with_context(|| format!("opening store {}", path.as_ref().display()))?;
        Self::init(conn)
    }

    /// Open an ephemeral in-memory store (tests, throwaway runs).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("opening in-memory store")?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            r#"
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                finished_at INTEGER,
                pages INTEGER NOT NULL DEFAULT 0,
                findings_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target, id);

            CREATE TABLE IF NOT EXISTS findings (
                run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                fingerprint TEXT NOT NULL,
                issue_def_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                url TEXT NOT NULL,
                parameter TEXT,
                detail TEXT NOT NULL,
                remediation TEXT NOT NULL,
                cwe_json TEXT NOT NULL,
                oast_json TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY (run_id, fingerprint)
            );

            CREATE TABLE IF NOT EXISTS finding_evidence (
                run_id INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                seq INTEGER NOT NULL,
                request_blob TEXT NOT NULL,
                response_blob TEXT,
                PRIMARY KEY (run_id, fingerprint, seq)
            );

            CREATE TABLE IF NOT EXISTS crawl_pages (
                run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                seq INTEGER NOT NULL,
                url TEXT NOT NULL,
                depth INTEGER NOT NULL,
                request_blob TEXT NOT NULL,
                response_blob TEXT,
                PRIMARY KEY (run_id, seq)
            );

            CREATE TABLE IF NOT EXISTS blobs (
                hash TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                data BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_progress (
                run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                unit TEXT NOT NULL,
                PRIMARY KEY (run_id, unit)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS checkpoints (
                run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (run_id, key)
            );
            "#,
        )
        .context("initialising store schema")?;
        // Migrate stores created before the oast_json column existed.
        let has_oast: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('findings') WHERE name = 'oast_json'",
            [],
            |r| r.get(0),
        )?;
        if has_oast == 0 {
            conn.execute(
                "ALTER TABLE findings ADD COLUMN oast_json TEXT NOT NULL DEFAULT '[]'",
                [],
            )?;
        }
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![SCHEMA_VERSION],
        )?;
        Ok(Self { conn })
    }

    /// Schema version recorded in the `meta` table.
    pub fn schema_version(&self) -> Result<String> {
        let v: String = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .context("reading schema version")?;
        Ok(v)
    }

    // ------------------------------------------------------------------ runs

    /// Start a new unfinished run for `target`; returns its id.
    pub fn start_run(&self, target: &str) -> Result<i64> {
        let now = now_secs();
        self.conn
            .execute(
                "INSERT INTO runs (target, started_at) VALUES (?1, ?2)",
                params![target, now],
            )
            .context("starting run")?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Persist the consolidated findings of `run_id` (and their evidence
    /// exchanges as content-addressed blobs).
    pub fn save_findings(&self, run_id: i64, findings: &[Finding]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        write_findings(&tx, run_id, findings)?;
        tx.commit()?;
        Ok(())
    }

    /// Record finished pieces of the active audit together with what they
    /// found, so that an interrupted run can go on after them.
    pub fn save_progress(&self, run_id: i64, units: &[String], findings: &[Finding]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        write_findings(&tx, run_id, findings)?;
        {
            let mut insert =
                tx.prepare("INSERT OR IGNORE INTO audit_progress (run_id, unit) VALUES (?1, ?2)")?;
            for unit in units {
                insert.execute(params![run_id, unit])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The pieces of the active audit `run_id` has finished.
    pub fn progress(&self, run_id: i64) -> Result<HashSet<String>> {
        let mut query = self
            .conn
            .prepare("SELECT unit FROM audit_progress WHERE run_id = ?1")?;
        let units = query.query_map(params![run_id], |row| row.get(0))?;
        Ok(units.collect::<rusqlite::Result<_>>()?)
    }

    /// Mark `run_id` finished, recording page and finding counts.
    pub fn finish_run(&self, run_id: i64, pages: usize) -> Result<()> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM findings WHERE run_id = ?1",
            params![run_id],
            |r| r.get(0),
        )?;
        self.conn
            .execute(
                "UPDATE runs SET finished_at = ?1, pages = ?2, findings_count = ?3 WHERE id = ?4",
                params![now_secs(), pages as i64, count, run_id],
            )
            .context("finishing run")?;
        Ok(())
    }

    /// Record a completed scan in one call: insert the run, persist its
    /// findings + evidence blobs, finish it, and diff against the target's
    /// previous finished run.
    pub fn record_scan(
        &self,
        target: &str,
        pages: usize,
        findings: &[Finding],
    ) -> Result<RecordedScan> {
        let run_id = self.start_run(target)?;
        self.complete_run(run_id, pages, findings)
    }

    /// Complete an existing (possibly resumed) run: persist its final
    /// findings, finish it, and diff against the target's previous finished
    /// run (the latest finished run with a smaller id).
    pub fn complete_run(
        &self,
        run_id: i64,
        pages: usize,
        findings: &[Finding],
    ) -> Result<RecordedScan> {
        let meta = self
            .run(run_id)?
            .ok_or_else(|| anyhow::anyhow!("run {run_id} does not exist"))?;
        let previous = self.previous_finished_run(&meta.target, run_id)?;
        // These replace what was saved along the way: grouping may have joined
        // several findings into one.
        let tx = self.conn.unchecked_transaction()?;
        for table in ["finding_evidence", "findings", "audit_progress"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE run_id = ?1"),
                params![run_id],
            )?;
        }
        write_findings(&tx, run_id, findings)?;
        tx.commit()?;
        self.finish_run(run_id, pages)?;

        let previous_findings = match &previous {
            Some(prev) => self.run_findings(prev.id)?,
            None => Vec::new(),
        };
        let delta = compute_delta(
            previous.as_ref().map(|p| p.id),
            &previous_findings,
            findings,
        );
        let run = self
            .run(run_id)?
            .ok_or_else(|| anyhow::anyhow!("run {run_id} vanished after finishing"))?;
        Ok(RecordedScan { run, delta })
    }

    /// The latest run for `target` if it has not been finished yet (i.e. the
    /// newest run overall is unfinished). A finished newer run makes older
    /// interrupted runs stale, so they are not offered for resume.
    pub fn unfinished_run(&self, target: &str) -> Result<Option<RunMeta>> {
        let latest = self
            .conn
            .query_row(
                "SELECT id, target, started_at, finished_at, pages, findings_count
                 FROM runs WHERE target = ?1 ORDER BY id DESC LIMIT 1",
                params![target],
                row_to_run,
            )
            .optional()
            .context("reading latest run")?;
        Ok(latest.filter(|r| r.finished_at.is_none()))
    }

    fn previous_finished_run(&self, target: &str, before_id: i64) -> Result<Option<RunMeta>> {
        self.conn
            .query_row(
                "SELECT id, target, started_at, finished_at, pages, findings_count
                 FROM runs
                 WHERE target = ?1 AND finished_at IS NOT NULL AND id < ?2
                 ORDER BY id DESC LIMIT 1",
                params![target, before_id],
                row_to_run,
            )
            .optional()
            .context("reading previous finished run")
    }

    /// Fetch one run by id.
    pub fn run(&self, run_id: i64) -> Result<Option<RunMeta>> {
        self.conn
            .query_row(
                "SELECT id, target, started_at, finished_at, pages, findings_count
                 FROM runs WHERE id = ?1",
                params![run_id],
                row_to_run,
            )
            .optional()
            .context("reading run")
    }

    /// Most recent *finished* run for `target`, if any.
    pub fn latest_run(&self, target: &str) -> Result<Option<RunMeta>> {
        self.conn
            .query_row(
                "SELECT id, target, started_at, finished_at, pages, findings_count
                 FROM runs
                 WHERE target = ?1 AND finished_at IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
                params![target],
                row_to_run,
            )
            .optional()
            .context("reading latest run")
    }

    /// Stored findings for `run_id` in insertion (consolidation) order.
    pub fn run_findings(&self, run_id: i64) -> Result<Vec<StoredFinding>> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, issue_def_id, name, severity, confidence,
                    url, parameter, detail, remediation, cwe_json, oast_json
             FROM findings WHERE run_id = ?1 ORDER BY rowid",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                fp,
                id,
                name,
                severity,
                confidence,
                url,
                parameter,
                detail,
                remediation,
                cwe,
                oast,
            ) = row?;
            let cwe: Vec<String> = serde_json::from_str(&cwe).unwrap_or_default();
            let oast: Vec<OastInteraction> = serde_json::from_str(&oast).unwrap_or_default();
            out.push(StoredFinding {
                fingerprint: fp,
                issue_def_id: u32::try_from(id).unwrap_or(0),
                name,
                severity: parse_severity(&severity),
                confidence: parse_confidence(&confidence),
                url,
                parameter,
                detail,
                remediation,
                cwe,
                oast,
            });
        }
        Ok(out)
    }

    /// Reconstruct full [`Finding`] values (metadata, evidence exchanges from
    /// the blob store, OAST interactions) for a run — used when resuming
    /// after a completed stage.
    pub fn load_findings(&self, run_id: i64) -> Result<Vec<Finding>> {
        let stored = self.run_findings(run_id)?;
        let mut out = Vec::with_capacity(stored.len());
        for s in stored {
            let url = url::Url::parse(&s.url)
                .with_context(|| format!("parsing stored finding URL {}", s.url))?;
            let mut evidence = Vec::new();
            for e in self.evidence_blobs(run_id, &s.fingerprint)? {
                let request = Request::from_raw(url.clone(), bytes::Bytes::from(e.request));
                let exchange = match e.response {
                    Some(raw) => HttpExchange::observed(
                        request,
                        Response::from_raw(bytes::Bytes::from(raw), ResponseMeta::unmeasured()),
                    ),
                    None => HttpExchange::unsent(request),
                };
                evidence.push(exchange);
            }
            out.push(Finding {
                issue_def_id: s.issue_def_id,
                name: s.name,
                severity: s.severity,
                confidence: s.confidence,
                detail: s.detail,
                remediation: s.remediation,
                url,
                parameter: s.parameter,
                evidence,
                oast: s.oast,
                cwe: s.cwe.into_iter().collect(),
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------- crawl pages

    /// Archive the crawled pages of `run_id` (raw request/response bytes go
    /// into the blob store). Replaces any pages previously archived for it.
    pub fn save_crawl_pages(&self, run_id: i64, pages: &[StoredPage]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM crawl_pages WHERE run_id = ?1", params![run_id])?;
        for (seq, page) in pages.iter().enumerate() {
            let request_blob = put_blob_tx(&tx, &page.request)?;
            let response_blob = match &page.response {
                Some(r) => Some(put_blob_tx(&tx, r)?),
                None => None,
            };
            tx.execute(
                "INSERT INTO crawl_pages
                    (run_id, seq, url, depth, request_blob, response_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    run_id,
                    seq as i64,
                    page.url,
                    page.depth as i64,
                    request_blob,
                    response_blob
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Load the archived crawl pages for `run_id` in crawl order.
    pub fn crawl_pages(&self, run_id: i64) -> Result<Vec<StoredPage>> {
        let mut stmt = self.conn.prepare(
            "SELECT url, depth, request_blob, response_blob
             FROM crawl_pages WHERE run_id = ?1 ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (url, depth, req_hash, resp_hash) = row?;
            let request = self
                .get_blob(&req_hash)?
                .ok_or_else(|| anyhow::anyhow!("missing request blob {req_hash}"))?;
            let response = match resp_hash {
                Some(h) => Some(
                    self.get_blob(&h)?
                        .ok_or_else(|| anyhow::anyhow!("missing response blob {h}"))?,
                ),
                None => None,
            };
            out.push(StoredPage {
                url,
                depth: depth as usize,
                request,
                response,
            });
        }
        Ok(out)
    }

    // --------------------------------------------------------------- phases

    /// Mark a pipeline phase (e.g. `crawl`, `passive`, `active`) complete for
    /// `run_id`.
    pub fn mark_phase_done(&self, run_id: i64, phase: &str) -> Result<()> {
        self.set_checkpoint(run_id, &format!("phase:{phase}"), "done")
    }

    /// True when `phase` was marked complete for `run_id`.
    pub fn phase_done(&self, run_id: i64, phase: &str) -> Result<bool> {
        Ok(self
            .checkpoint(run_id, &format!("phase:{phase}"))?
            .as_deref()
            == Some("done"))
    }

    /// Evidence exchanges for a stored finding, resolved from the blob store,
    /// in sequence order.
    pub fn evidence_blobs(&self, run_id: i64, fingerprint: &str) -> Result<Vec<StoredEvidence>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.request_blob, e.response_blob
             FROM finding_evidence e
             WHERE e.run_id = ?1 AND e.fingerprint = ?2
             ORDER BY e.seq",
        )?;
        let rows = stmt.query_map(params![run_id, fingerprint], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (req_hash, resp_hash) = row?;
            let req = self
                .get_blob(&req_hash)?
                .ok_or_else(|| anyhow::anyhow!("missing request blob {req_hash}"))?;
            let resp = match resp_hash {
                Some(h) => Some(
                    self.get_blob(&h)?
                        .ok_or_else(|| anyhow::anyhow!("missing response blob {h}"))?,
                ),
                None => None,
            };
            out.push(StoredEvidence {
                request: req,
                response: resp,
            });
        }
        Ok(out)
    }

    // ----------------------------------------------------------------- blobs

    /// Store `data` content-addressed by its SHA-256; returns the hex digest.
    /// Identical content is stored once.
    pub fn put_blob(&self, data: &[u8]) -> Result<String> {
        let hash = sha256_hex(data);
        self.conn.execute(
            "INSERT OR IGNORE INTO blobs (hash, size, data) VALUES (?1, ?2, ?3)",
            params![hash, data.len() as i64, data],
        )?;
        Ok(hash)
    }

    /// Fetch a blob by hash.
    pub fn get_blob(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT data FROM blobs WHERE hash = ?1",
                params![hash],
                |row| row.get(0),
            )
            .optional()
            .context("reading blob")
    }

    /// Number of distinct blobs stored.
    pub fn blob_count(&self) -> Result<usize> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    // ----------------------------------------------------------- checkpoints

    /// Record (upsert) a resume/progress checkpoint for a run.
    pub fn set_checkpoint(&self, run_id: i64, key: &str, value: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO checkpoints (run_id, key, value, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(run_id, key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at",
                params![run_id, key, value, now_secs()],
            )
            .context("writing checkpoint")?;
        Ok(())
    }

    /// Read one checkpoint value for a run.
    pub fn checkpoint(&self, run_id: i64, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM checkpoints WHERE run_id = ?1 AND key = ?2",
                params![run_id, key],
                |r| r.get(0),
            )
            .optional()
            .context("reading checkpoint")
    }

    /// All checkpoints for a run, ordered by key.
    pub fn checkpoints(&self, run_id: i64) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM checkpoints WHERE run_id = ?1 ORDER BY key")?;
        let rows = stmt.query_map(params![run_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn write_findings(tx: &rusqlite::Transaction<'_>, run_id: i64, findings: &[Finding]) -> Result<()> {
    for f in findings {
        let key = fingerprint_key(f);
        let cwe: Vec<String> = f.cwe.iter().cloned().collect();
        let cwe_json = serde_json::to_string(&cwe)?;
        let oast_json = serde_json::to_string(&f.oast)?;
        tx.execute(
            "INSERT INTO findings (
                run_id, fingerprint, issue_def_id, name, severity, confidence,
                url, parameter, detail, remediation, cwe_json, oast_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(run_id, fingerprint) DO UPDATE SET
                issue_def_id = excluded.issue_def_id,
                name = excluded.name,
                severity = excluded.severity,
                confidence = excluded.confidence,
                url = excluded.url,
                parameter = excluded.parameter,
                detail = excluded.detail,
                remediation = excluded.remediation,
                cwe_json = excluded.cwe_json,
                oast_json = excluded.oast_json",
            params![
                run_id,
                key,
                f.issue_def_id as i64,
                f.name,
                f.severity.as_str(),
                confidence_str(f.confidence),
                f.url.as_str(),
                f.parameter,
                f.detail,
                f.remediation,
                cwe_json,
                oast_json,
            ],
        )?;
        tx.execute(
            "DELETE FROM finding_evidence WHERE run_id = ?1 AND fingerprint = ?2",
            params![run_id, key],
        )?;
        for (seq, ex) in f.evidence.iter().enumerate() {
            let request_blob = put_blob_tx(tx, ex.request.raw())?;
            let response_blob = match &ex.response {
                Some(resp) => Some(put_blob_tx(tx, resp.raw())?),
                None => None,
            };
            tx.execute(
                "INSERT INTO finding_evidence
                    (run_id, fingerprint, seq, request_blob, response_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![run_id, key, seq as i64, request_blob, response_blob],
            )?;
        }
    }
    Ok(())
}

fn put_blob_tx(tx: &rusqlite::Transaction<'_>, data: &[u8]) -> Result<String> {
    let hash = sha256_hex(data);
    tx.execute(
        "INSERT OR IGNORE INTO blobs (hash, size, data) VALUES (?1, ?2, ?3)",
        params![hash, data.len() as i64, data],
    )?;
    Ok(hash)
}

fn row_to_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<RunMeta> {
    let finished: Option<i64> = row.get(3)?;
    let pages: i64 = row.get(4)?;
    let findings_count: i64 = row.get(5)?;
    Ok(RunMeta {
        id: row.get(0)?,
        target: row.get(1)?,
        started_at: row.get::<_, i64>(2)? as u64,
        finished_at: finished.map(|v| v as u64),
        pages: pages as usize,
        findings_count: findings_count as usize,
    })
}

fn compute_delta(
    previous_run: Option<i64>,
    previous: &[StoredFinding],
    current: &[Finding],
) -> Delta {
    let prev_by_fp: HashMap<&str, &StoredFinding> = previous
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();
    let current_fps: HashSet<String> = current.iter().map(fingerprint_key).collect();

    let mut delta = Delta {
        previous_run,
        ..Default::default()
    };
    for f in current {
        let key = fingerprint_key(f);
        match prev_by_fp.get(key.as_str()) {
            Some(prev) => delta.persisting.push((*prev).clone()),
            None => delta.new.push(stored_from_finding(f, key)),
        }
    }
    for prev in previous {
        if !current_fps.contains(&prev.fingerprint) {
            delta.resolved.push(prev.clone());
        }
    }
    delta
}

fn stored_from_finding(f: &Finding, fingerprint: String) -> StoredFinding {
    StoredFinding {
        fingerprint,
        issue_def_id: f.issue_def_id,
        name: f.name.clone(),
        severity: f.severity,
        confidence: f.confidence,
        url: f.url.as_str().to_string(),
        parameter: f.parameter.clone(),
        detail: f.detail.clone(),
        remediation: f.remediation.clone(),
        cwe: f.cwe.iter().cloned().collect(),
        oast: f.oast.clone(),
    }
}

/// Stable string form of a finding's fingerprint (JSON; unambiguous even when
/// parameters contain separators).
fn fingerprint_key(f: &Finding) -> String {
    fingerprint_string(&f.fingerprint())
}

fn fingerprint_string(fp: &FindingFingerprint) -> String {
    serde_json::to_string(&(fp.issue_def_id, &fp.url, &fp.parameter)).unwrap_or_default()
}

fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Tentative => "tentative",
        Confidence::Firm => "firm",
        Confidence::Certain => "certain",
    }
}

fn parse_confidence(s: &str) -> Confidence {
    match s {
        "tentative" => Confidence::Tentative,
        "firm" => Confidence::Firm,
        _ => Confidence::Certain,
    }
}

fn parse_severity(s: &str) -> Severity {
    match s {
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        "false_positive" => Severity::FalsePositive,
        _ => Severity::Info,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};

    static TMP_NONCE: AtomicU64 = AtomicU64::new(0);

    fn finding(url: &str, param: &str, detail: &str) -> Finding {
        let u: url::Url = url.parse().unwrap();
        Finding {
            issue_def_id: 2097920,
            name: "Cross-site scripting (reflected)".into(),
            severity: Severity::High,
            confidence: Confidence::Certain,
            detail: detail.into(),
            remediation: "encode output".into(),
            url: u.clone(),
            parameter: Some(param.into()),
            evidence: vec![HttpExchange::observed(
                Request::get(u.clone()),
                Response::from_raw(
                    Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\n<p>echo</p>"),
                    ResponseMeta::unmeasured(),
                ),
            )],
            oast: vec![],
            cwe: BTreeSet::from(["CWE-79".to_string()]),
        }
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let n = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "vane-store-{tag}-{}-{n}.sqlite",
            std::process::id()
        ))
    }

    #[test]
    fn schema_version_is_recorded() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), "2");
    }

    #[test]
    fn progress_is_kept_until_the_run_is_complete() {
        let store = Store::open_in_memory().unwrap();
        let run = store.start_run("http://t.test").unwrap();
        let early = finding("http://t.test/a", "q", "early");
        let units = ["one".to_string(), "two".into()];
        store
            .save_progress(run, &units, std::slice::from_ref(&early))
            .unwrap();
        store.save_progress(run, &units[..1], &[]).unwrap();
        assert_eq!(store.progress(run).unwrap(), HashSet::from(units));
        assert_eq!(store.load_findings(run).unwrap().len(), 1);

        // The final list replaces what was saved on the way.
        let last = finding("http://t.test/b", "q", "last");
        store
            .complete_run(run, 1, std::slice::from_ref(&last))
            .unwrap();
        let kept = store.run_findings(run).unwrap();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].url.ends_with("/b"));
        assert!(store.progress(run).unwrap().is_empty());
    }

    #[test]
    fn record_scan_persists_findings_and_evidence_blobs() {
        let store = Store::open_in_memory().unwrap();
        let f = finding("http://t.test/a?q=1", "q", "probe reflected");
        let rec = store
            .record_scan("http://t.test", 3, std::slice::from_ref(&f))
            .unwrap();

        assert_eq!(rec.run.target, "http://t.test");
        assert_eq!(rec.run.pages, 3);
        assert_eq!(rec.run.findings_count, 1);
        assert!(rec.run.finished_at.is_some());
        assert_eq!(rec.delta.previous_run, None);
        assert_eq!(rec.delta.new.len(), 1);
        assert!(rec.delta.persisting.is_empty());
        assert!(rec.delta.resolved.is_empty());

        let stored = store.run_findings(rec.run.id).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].issue_def_id, 2097920);
        assert_eq!(stored[0].severity, Severity::High);
        assert_eq!(stored[0].confidence, Confidence::Certain);
        assert_eq!(stored[0].url, "http://t.test/a?q=1");
        assert_eq!(stored[0].parameter.as_deref(), Some("q"));
        assert_eq!(stored[0].cwe, vec!["CWE-79".to_string()]);

        let evidence = store
            .evidence_blobs(rec.run.id, &stored[0].fingerprint)
            .unwrap();
        assert_eq!(evidence.len(), 1);
        assert!(String::from_utf8_lossy(&evidence[0].request).starts_with("GET /a?q=1"));
        let resp = evidence[0]
            .response
            .as_ref()
            .expect("response evidence blob");
        assert!(String::from_utf8_lossy(resp).contains("<p>echo</p>"));
    }

    #[test]
    fn delta_classifies_new_persisting_and_resolved() {
        let store = Store::open_in_memory().unwrap();
        let stable = finding("http://t.test/stable?q=1", "q", "stable");
        let fixed = finding("http://t.test/flaky?q=1", "q", "flaky");
        let fresh = finding("http://t.test/fresh?q=1", "q", "fresh");

        let first = store
            .record_scan("http://t.test", 2, &[stable.clone(), fixed.clone()])
            .unwrap();
        assert_eq!(first.delta.previous_run, None);
        assert_eq!(first.delta.new.len(), 2);

        let second = store
            .record_scan("http://t.test", 2, &[stable.clone(), fresh.clone()])
            .unwrap();
        assert_eq!(second.delta.previous_run, Some(first.run.id));
        assert_eq!(second.delta.new.len(), 1);
        assert_eq!(second.delta.new[0].url, "http://t.test/fresh?q=1");
        assert_eq!(second.delta.persisting.len(), 1);
        assert_eq!(second.delta.persisting[0].url, "http://t.test/stable?q=1");
        assert_eq!(second.delta.resolved.len(), 1);
        assert_eq!(second.delta.resolved[0].url, "http://t.test/flaky?q=1");
    }

    #[test]
    fn delta_is_per_target() {
        let store = Store::open_in_memory().unwrap();
        let f = finding("http://a.test/x?q=1", "q", "d");
        store.record_scan("http://a.test", 1, &[f]).unwrap();

        let other = store.record_scan("http://b.test", 1, &[]).unwrap();
        assert_eq!(other.delta.previous_run, None);
        assert!(other.delta.resolved.is_empty());
    }

    #[test]
    fn blob_store_is_content_addressed() {
        let store = Store::open_in_memory().unwrap();
        let h1 = store.put_blob(b"one").unwrap();
        let h2 = store.put_blob(b"one").unwrap();
        let h3 = store.put_blob(b"two").unwrap();
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64, "sha256 hex digest");
        assert_eq!(store.blob_count().unwrap(), 2);
        assert_eq!(store.get_blob(&h1).unwrap().as_deref(), Some(&b"one"[..]));
        assert!(store.get_blob("missing").unwrap().is_none());
    }

    #[test]
    fn checkpoints_round_trip_and_survive_reopen() {
        let path = temp_path("checkpoints");
        {
            let store = Store::open(&path).unwrap();
            let run = store.start_run("http://t.test").unwrap();
            store.set_checkpoint(run, "phase", "active").unwrap();
            store.set_checkpoint(run, "cursor", "p2").unwrap();
            store.set_checkpoint(run, "phase", "done").unwrap();
            assert_eq!(
                store.checkpoint(run, "phase").unwrap().as_deref(),
                Some("done")
            );
            assert_eq!(
                store.checkpoints(run).unwrap(),
                vec![
                    ("cursor".to_string(), "p2".to_string()),
                    ("phase".to_string(), "done".to_string())
                ]
            );
        }
        {
            let store = Store::open(&path).unwrap();
            assert_eq!(
                store.checkpoint(1, "phase").unwrap().as_deref(),
                Some("done")
            );
            assert_eq!(
                store.checkpoint(1, "cursor").unwrap().as_deref(),
                Some("p2")
            );
            assert!(store.checkpoint(1, "missing").unwrap().is_none());
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn latest_run_ignores_unfinished_runs() {
        let store = Store::open_in_memory().unwrap();
        let first = store.start_run("http://t.test").unwrap();
        store.finish_run(first, 1).unwrap();
        let _unfinished = store.start_run("http://t.test").unwrap();

        let latest = store.latest_run("http://t.test").unwrap().unwrap();
        assert_eq!(latest.id, first);
        assert!(latest.finished_at.is_some());
    }

    #[test]
    fn crawl_pages_round_trip_through_blobs() {
        let store = Store::open_in_memory().unwrap();
        let run = store.start_run("http://t.test").unwrap();
        let pages = vec![
            StoredPage {
                url: "http://t.test/".into(),
                depth: 0,
                request: b"GET / HTTP/1.1\r\nHost: t.test\r\n\r\n".to_vec(),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\n<html></html>".to_vec()),
            },
            StoredPage {
                url: "http://t.test/missing".into(),
                depth: 1,
                request: b"GET /missing HTTP/1.1\r\n\r\n".to_vec(),
                response: None,
            },
        ];
        store.save_crawl_pages(run, &pages).unwrap();
        assert_eq!(store.crawl_pages(run).unwrap(), pages);

        // Re-archiving replaces the set rather than appending.
        store.save_crawl_pages(run, &pages[..1]).unwrap();
        assert_eq!(store.crawl_pages(run).unwrap().len(), 1);
    }

    #[test]
    fn load_findings_reconstructs_evidence_and_oast() {
        let store = Store::open_in_memory().unwrap();
        let mut f = finding("http://t.test/a?q=1", "q", "probe reflected");
        f.oast.push(OastInteraction {
            payload_id: "abc".into(),
            protocol: "http".into(),
            remote: "127.0.0.1:5555".into(),
            detail: "GET /abc".into(),
            at: std::time::UNIX_EPOCH + std::time::Duration::from_secs(42),
        });
        let rec = store
            .record_scan("http://t.test", 1, std::slice::from_ref(&f))
            .unwrap();

        let loaded = store.load_findings(rec.run.id).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].issue_def_id, f.issue_def_id);
        assert_eq!(loaded[0].name, f.name);
        assert_eq!(loaded[0].severity, f.severity);
        assert_eq!(loaded[0].confidence, f.confidence);
        assert_eq!(loaded[0].url, f.url);
        assert_eq!(loaded[0].parameter, f.parameter);
        assert_eq!(loaded[0].cwe, f.cwe);
        assert_eq!(loaded[0].oast, f.oast);
        assert_eq!(loaded[0].evidence.len(), 1);
        assert_eq!(
            loaded[0].evidence[0].request.raw(),
            f.evidence[0].request.raw()
        );
        assert_eq!(
            loaded[0].evidence[0].response.as_ref().unwrap().raw(),
            f.evidence[0].response.as_ref().unwrap().raw()
        );
    }

    #[test]
    fn unfinished_run_and_complete_run_support_resume() {
        let store = Store::open_in_memory().unwrap();
        let a = finding("http://t.test/a?q=1", "q", "a");
        let b = finding("http://t.test/b?q=1", "q", "b");
        let prior = store
            .record_scan("http://t.test", 1, std::slice::from_ref(&a))
            .unwrap();

        let run = store.start_run("http://t.test").unwrap();
        let unfinished = store.unfinished_run("http://t.test").unwrap().unwrap();
        assert_eq!(unfinished.id, run);
        assert!(!store.phase_done(run, "crawl").unwrap());
        store.mark_phase_done(run, "crawl").unwrap();
        store.mark_phase_done(run, "passive").unwrap();
        assert!(store.phase_done(run, "crawl").unwrap());
        assert!(store.phase_done(run, "passive").unwrap());
        assert!(!store.phase_done(run, "active").unwrap());

        let rec = store.complete_run(run, 2, &[a.clone(), b.clone()]).unwrap();
        assert_eq!(rec.run.id, run);
        assert!(rec.run.finished_at.is_some());
        assert_eq!(rec.delta.previous_run, Some(prior.run.id));
        assert_eq!(rec.delta.new.len(), 1);
        assert_eq!(rec.delta.new[0].url, "http://t.test/b?q=1");
        assert_eq!(rec.delta.persisting.len(), 1);
        assert!(store.unfinished_run("http://t.test").unwrap().is_none());
    }
}
