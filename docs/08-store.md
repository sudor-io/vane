# Persistence, Resume & Delta Scans — As-Built (Phases 4f–4g)

`vane-store` is an embedded SQLite database (via `rusqlite`, bundled SQLite)
that records scan runs, their findings and evidence, and computes deltas
between runs of the same target. It also provides a content-addressed blob
store, per-run checkpoints, and archived crawl pages used for resuming an
interrupted scan.

```
vane scan ... --store vane.db
        │
        ▼
record_scan(target, pages, findings)
        ├─ previous = latest finished run for target
        ├─ insert run → save findings (fingerprint key)
        ├─ save evidence exchanges as SHA-256 blobs
        ├─ finish run (timestamps, page/finding counts)
        └─ delta = new / persisting / resolved
```

## 1. Schema (`crates/vane-store/src/lib.rs`)

| Table | Purpose |
|---|---|
| `meta(key, value)` | schema version (`schema_version = 2`) |
| `runs(id, target, started_at, finished_at, pages, findings_count)` | one row per scan; `finished_at IS NULL` means unfinished |
| `findings(run_id, fingerprint, issue_def_id, name, severity, confidence, url, parameter, detail, remediation, cwe_json, oast_json)` | consolidated findings, PK `(run_id, fingerprint)` |
| `finding_evidence(run_id, fingerprint, seq, request_blob, response_blob)` | evidence exchanges referencing blob hashes |
| `crawl_pages(run_id, seq, url, depth, request_blob, response_blob)` | archived crawl pages for resume |
| `blobs(hash, size, data)` | content-addressed store, `hash` = SHA-256 hex |
| `checkpoints(run_id, key, value, updated_at)` | resumable progress values, PK `(run_id, key)` |

The fingerprint key is the JSON form of `Finding::fingerprint()`
(`issue_def_id`, `url`, `parameter`) — unambiguous even when parameters
contain separators. It matches the in-memory consolidation key. Opening a
store created by schema v1 migrates it in place (adds `oast_json`, creates
`crawl_pages`) and updates the version stamp.

## 2. Store API

```rust
let store = vane_store::Store::open("vane.db")?;        // or open_in_memory()
let recorded = store.record_scan(&target, page_count, &findings)?;

recorded.run            // RunMeta { id, target, timestamps, pages, findings_count }
recorded.delta.new      // fingerprint not present in previous finished run
recorded.delta.persisting // fingerprint present in both runs
recorded.delta.resolved // fingerprint in previous run, absent now
recorded.delta.previous_run // Option<i64>
```

Lower-level calls for orchestrators and resume: `start_run`, `save_findings`,
`finish_run`, `complete_run`, `run`, `latest_run` (finished runs only),
`unfinished_run` (newest run for the target if still unfinished), `run_findings`,
`load_findings` (reconstructs full `Finding`s with evidence + OAST from the
blob store), `save_crawl_pages` / `crawl_pages`, `phase_done` /
`mark_phase_done`, `evidence_blobs`, `schema_version`.

Blob store: `put_blob(&[u8]) -> sha256_hex` deduplicates identical content;
`get_blob(hash) -> Option<Vec<u8>>`; `blob_count()`. Saving a finding stores
its evidence request bytes and (when present) response bytes as blobs; saving
crawl pages stores request/response bytes the same way.

Checkpoints: `set_checkpoint(run_id, key, value)` (upsert),
`checkpoint(run_id, key)`, `checkpoints(run_id)` (ordered by key), plus phase
helpers using keys `phase:crawl`, `phase:passive`, `phase:active` with value
`done`.

## 3. Delta semantics

- Deltas compare against the target's most recent **finished** run, matched
  by exact target string (the seed URL as scanned).
- Runs for different targets never diff against each other.
- An unfinished run is ignored by `latest_run`; if a process dies mid-scan,
  the next completed scan diffs against the last completed one.
- `new` and `persisting` preserve the current run's consolidation order;
  `resolved` preserves the previous run's order.
- `persisting` carries the previous run's stored snapshot for the matching
  fingerprint.

## 4. Resume (`run_resumable_scan`)

`vane_audit::run_resumable_scan(target, config, store, resume, cancel, progress)`
returns `ResumableScanOutput { scan, recorded, resumed }`.

Phase flow and checkpoints:

1. Run selection: on `resume = true`, `store.unfinished_run(target)` returns
   the target's newest run only if it is unfinished (a newer finished run
   makes an older interrupted run stale and unresumable). Otherwise a fresh
   run is started.
2. **Crawl**: if `phase:crawl` is done, the archived pages are loaded from
   `crawl_pages` + blobs and rebuilt into a `SiteMap` — no network crawl runs,
   proven in tests by the robots.txt request count not increasing. Otherwise
   the crawl runs, pages are archived, and `phase:crawl` is marked.
3. **Passive**: if `phase:passive` is done, findings are reconstructed with
   `load_findings` (metadata, evidence exchanges, OAST) and passive checks are
   skipped. Otherwise passive checks run, the consolidated snapshot is saved,
   and `phase:passive` is marked.
4. **Active** (plus stored-XSS revisit and OAST correlation): always runs on
   resume; active partial results are not checkpointed.
5. **Finish**: consolidated final findings upsert into the run, the run is
   marked finished with page/finding counts, and the delta is computed against
   the latest finished run with a smaller id.

Cancellation: when `cancel` fires in a store-backed scan, the runner does not
finish the run and returns an error naming the resumable run id
(`scan cancelled: run #N left unfinished …`). In the non-store API,
cancellation keeps its original partial-`ScanOutput` behaviour. On resume the
crawl errors list is not restored (failed pages are archived with no response
and appear as unsent exchanges in the sitemap).

## 5. CLI

```sh
vane scan http://127.0.0.1:18088/ \
  --preset examples/delta-demo/preset.toml \
  --store /tmp/vane-delta.db \
  --out /tmp/delta-run2
```

With `--store`, the scan is recorded after consolidation, and the CLI prints:

```
store: run #2 in /tmp/vane-delta.db (7 findings)
delta vs run #1: 1 new, 6 persisting, 1 resolved
  [new] [high] Cross-site scripting (reflected) — http://127.0.0.1:18088/fresh?q=hello
  [resolved] [high] Cross-site scripting (reflected) — http://127.0.0.1:18088/flaky?q=hello
```

A first run prints `delta: first recorded run for this target`. Without
`--store`, scans stay entirely in memory and no database is touched.

`--resume` (requires `--store`) continues the target's unfinished run:

```sh
vane scan http://127.0.0.1:18089/ \
  --preset examples/resume-demo/preset.toml \
  --store /tmp/vane-resume.db --resume --out /tmp/resume-run2
```

The CLI installs a Ctrl-C handler that cancels the token; a store-backed
cancelled run exits non-zero with the unfinished run id, and the rerun prints
`store: run #1 … [resumed]` along with resumed/skipped progress lines.

## 6. Verification

- Unit tests in `vane-store`: schema version + migration, run/finding/evidence
  round trip, finding reconstruction (evidence + OAST), delta classification
  (new/persisting/resolved), per-target isolation, content-addressed blob
  dedup, checkpoint round trip across reopen, crawl-page archive round trip,
  `unfinished_run` / `complete_run` resume lifecycle, unfinished runs ignored
  by `latest_run`.
- `crates/vane-audit/tests/e2e_store.rs`: scans a fixture twice while one XSS
  sink is fixed and another introduced, then asserts the three delta buckets
  and resolves the new finding's evidence through the blob store.
- `crates/vane-audit/tests/e2e_resume.rs`: cancels a store-backed scan right
  after crawl (resume rehydrates pages, robots.txt is not re-requested, active
  finishes with the XSS finding) and right after passive (resume loads the
  passive snapshot, skips passive, and finishes active).
- Live demos: `examples/delta-demo/` and `examples/resume-demo/`.
