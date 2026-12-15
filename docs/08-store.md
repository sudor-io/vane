# Persistence & Delta Scans — As-Built (Phase 4f)

`vane-store` is an embedded SQLite database (via `rusqlite`, bundled SQLite)
that records scan runs, their findings and evidence, and computes deltas
between runs of the same target. It also provides a content-addressed blob
store and a per-run checkpoint table.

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
| `meta(key, value)` | schema version (`schema_version = 1`) |
| `runs(id, target, started_at, finished_at, pages, findings_count)` | one row per scan; `finished_at IS NULL` means unfinished |
| `findings(run_id, fingerprint, issue_def_id, name, severity, confidence, url, parameter, detail, remediation, cwe_json)` | consolidated findings, PK `(run_id, fingerprint)` |
| `finding_evidence(run_id, fingerprint, seq, request_blob, response_blob)` | evidence exchanges referencing blob hashes |
| `blobs(hash, size, data)` | content-addressed store, `hash` = SHA-256 hex |
| `checkpoints(run_id, key, value, updated_at)` | resumable progress values, PK `(run_id, key)` |

The fingerprint key is the JSON form of `Finding::fingerprint()`
(`issue_def_id`, `url`, `parameter`) — unambiguous even when parameters
contain separators. It matches the in-memory consolidation key.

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

Lower-level calls for orchestrators: `start_run`, `save_findings`,
`finish_run`, `run`, `latest_run` (finished runs only), `run_findings`,
`evidence_blobs`, `schema_version`.

Blob store: `put_blob(&[u8]) -> sha256_hex` deduplicates identical content;
`get_blob(hash) -> Option<Vec<u8>>`; `blob_count()`. Saving a finding stores
its evidence request bytes and (when present) response bytes as blobs.

Checkpoints: `set_checkpoint(run_id, key, value)` (upsert),
`checkpoint(run_id, key)`, `checkpoints(run_id)` (ordered by key). These hold
progress cursors (e.g. `phase=active`, `cursor=p2`) and survive reopening the
file. Wiring a resume path in the runner (rehydrating crawled pages and
skipping completed phases) remains roadmap; the storage primitives are in
place.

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

## 4. CLI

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

## 5. Verification

- Unit tests in `vane-store`: schema version, run/finding/evidence round trip,
  delta classification (new/persisting/resolved), per-target isolation,
  content-addressed blob dedup, checkpoint round trip across reopen,
  unfinished runs ignored by `latest_run`.
- `crates/vane-audit/tests/e2e_store.rs`: scans a fixture twice while one XSS
  sink is fixed and another introduced, then asserts the three delta buckets
  and resolves the new finding's evidence through the blob store.
- Live demo: `examples/delta-demo/` (`vulnerable` run then `fixed` run into
  the same `--store` file).
