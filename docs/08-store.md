# Persistence, Resume, and Delta Scans Guide

Vane supports an optional local SQLite database for teams and pipelines that
need run history beyond a single set of report files. Using `--store <path>`
enables three related workflows:

- **Run records:** retain completed scan metadata, consolidated findings,
  request/response evidence, and archived crawl pages.
- **Delta scans:** compare the current scan with the previous completed run for
  the same target and classify findings as new, persisting, or resolved.
- **Checkpointed resume:** continue an interrupted scan without repeating the
  crawl, the passive stage, and active checks that already finished.

This guide explains how to configure and operate these workflows, how delta and
resume decisions are made, and how to troubleshoot common store issues.

> **Data sensitivity:** A store database contains findings, request/response
> evidence, and archived crawl pages that may include cookies, tokens, personal
> data, or internal response content. Treat the database as sensitive assessment
> data, restrict access, and apply your organization's retention and handling
> policies.

---

## Quick start

### Record a run and compare deltas

Run a scan with `--store` pointing to a local database file:

```sh
vane scan https://staging.example.test/ \
  --preset medium \
  --store /path/to/vane-store.db \
  --out reports/staging-run1
```

On the first completed scan for a target, the CLI output includes a store
summary and a first-run delta message:

```text
store: run #1 in /path/to/vane-store.db (12 findings)
delta: first recorded run for this target
reports: reports/staging-run1.html, reports/staging-run1.json, reports/staging-run1.sarif
```

After changing or retesting the application, run the same target URL into the
same store:

```sh
vane scan https://staging.example.test/ \
  --preset medium \
  --store /path/to/vane-store.db \
  --out reports/staging-run2
```

The second completed run includes a delta against the previous completed run:

```text
store: run #2 in /path/to/vane-store.db (11 findings)
delta vs run #1: 1 new, 10 persisting, 1 resolved
  [new] [high] Cross-site scripting (reflected) — https://staging.example.test/search?q=hello
  [resolved] [low] Backup file / source code disclosure — https://staging.example.test/app.js
reports: reports/staging-run2.html, reports/staging-run2.json, reports/staging-run2.sarif
```

The report files always describe the current run's full finding set. The delta
summary compares the current findings against the previous completed run for
the same target.

### Resume an interrupted scan

Start a store-backed scan and interrupt it with `Ctrl-C` if it needs to stop
before completion:

```sh
vane scan https://staging.example.test/ \
  --preset medium \
  --store /path/to/vane-store.db \
  --out reports/staging-resume
```

When a store-backed scan is cancelled, Vane leaves the run unfinished and
prints an error naming the unfinished run:

```text
· interrupt received; leaving the run unfinished
scan cancelled: run #1 left unfinished for https://staging.example.test/; re-run with --resume to continue
```

Re-run the same target with the same store path and add `--resume`:

```sh
vane scan https://staging.example.test/ \
  --preset medium \
  --store /path/to/vane-store.db \
  --resume \
  --out reports/staging-resumed
```

Progress output shows the continuation and any skipped stages, for example:

```text
resume: continuing unfinished run #1 for https://staging.example.test/
resume: rehydrated 12 page(s) from run #1; crawl skipped
resume: loaded 10 finding(s) from completed passive stage; passive skipped
store: run #1 in /path/to/vane-store.db (12 findings) [resumed]
```

> **Note:** If `--resume` is provided but no unfinished run exists for the target
> (or the previous unfinished run is older than a newer completed run for that
> target), Vane starts a fresh run for that target. `--resume` requires
> `--store`; using it without a store path fails before network work begins.

---

## What the store retains

With `--store`, Vane records the following information in the local SQLite
database:

| Data | Purpose |
|---|---|
| **Run metadata** | Run identifier, target URL, start and finish timestamps, page count, finding count, and whether the run is unfinished. |
| **Consolidated findings** | Finding metadata such as rule ID, name, severity, confidence, URL, parameter, detail, remediation, CWE entries, and OAST summary. |
| **Evidence exchanges** | Request and response bytes associated with findings, retained for report reconstruction and history. |
| **Archived crawl pages** | Request/response archives for pages fetched during discovery, used to resume without re-crawling when crawl completed. |
| **Phase checkpoints** | Completion markers for crawl and passive stages so resume knows which phases can be skipped. |
| **Audit progress** | Names of the active checks that have finished, removed when the run is complete. |
| **Content-addressed blobs** | Deduplicated storage for archived evidence and page content. |

The store is embedded: no separate database server or account is required.
Vane creates the SQLite database file at the path supplied to `--store` when
the store does not already exist.

> **Important:** Only store-backed scans write to the database. Scans run
> without `--store` remain in memory and do not create or modify a database file.

---

## Delta scans

### Delta semantics

A delta compares the current completed run with the most recent **completed**
run for the same target.

| Delta category | Meaning |
|---|---|
| **New** | Finding present in the current run and absent from the previous completed run. |
| **Persisting** | Finding present in both the current run and the previous completed run. |
| **Resolved** | Finding present in the previous completed run and absent from the current run. |

Important details:

- **Target matching uses the normalized URL.** Host case and a missing root
  slash are normalized, so `https://Example.test` and `https://example.test/`
  share one history. A different scheme, hostname alias, path, or query string
  creates a separate target history.
- **Only the latest completed run is used as the baseline.** Unfinished runs are
  ignored for comparison. If a scan process dies mid-run, the next completed
  scan compares against the last completed run, not the interrupted one.
- **Runs for different targets never compare against each other**, even when
  they share the same SQLite database file.
- **Findings are matched using issue identity, URL, and parameter.** Duplicate
  signals already consolidated into a single finding in each run are not counted
  as separate delta entries.
- **Ordering:** New and persisting findings follow the current run's
  consolidated order; resolved findings follow the previous run's order.
- **Reports vs. delta:** HTML, JSON, and SARIF reports contain the current run's
  findings; the delta summary is printed to CLI output and is not embedded as a
  separate section in the HTML/JSON/SARIF files.

### Example: release-over-release comparison

A common workflow uses a persistent store in a CI job or scheduled assessment:

```sh
# Run 1: establish a baseline on the main application
vane scan https://staging.example.test/ \
  --preset ci \
  --store "$CI_PROJECT_DIR/sec/vane-staging.db" \
  --out reports/vane-baseline

# Run 2: after deploying a candidate change, scan the same target
vane scan https://staging.example.test/ \
  --preset ci \
  --store "$CI_PROJECT_DIR/sec/vane-staging.db" \
  --out reports/vane-candidate
```

Choose a fixed start URL and keep it consistent across runs. If your pipeline
uses dynamic preview hostnames, pass a normalized, stable URL or run delta
comparisons only among runs that share the same exact URL.

### When to use a separate store

Consider separate stores for:

- Different environments (development, staging, production-like).
- Different target applications or business units.
- Different teams or access boundaries that require separate data retention.
- Isolated CI branches where baselines should not mix.

Each store can hold history for multiple exact target URLs, but a one-store-per-
environment or one-store-per-service pattern is often easiest to manage and
protect.

---

## Checkpointed resume

### What resume restores

Resume works in addition to normal report generation. When a store-backed run
is interrupted, Vane keeps the run open with whatever phase checkpoints have
already completed.

| Interrupted during | Completed checkpoints retained | Behavior on `--resume` |
|---|---|---|
| **Crawl stage** | Crawl is not interrupted by Ctrl-C; it finishes and its checkpoint is saved | Skips crawling and continues from the passive stage. |
| **After crawl, during passive stage** | Crawl pages and crawl completion checkpoint | Skips crawling, restores archived crawl pages, runs passive checks, then continues active stages. |
| **After passive, during active stage** | Crawl and passive completion checkpoints, finished active checks with their findings | Skips crawl, passive tests, and finished active checks, loads the saved findings, and runs the rest of the active stages, OAST correlation, consolidation, finish, and reporting. |
| **After completion** | Run is finished | Nothing to resume; a later `--resume` invocation starts a fresh run if no unfinished run exists. |

### Important resume details

- **Target and store must match.** Resume looks for the newest unfinished run
  for the same exact target string in the specified store. Use the same start
  URL and the same `--store` path as the interrupted scan.
- **Same run identifier.** Resuming continues the existing unfinished run and
  reports its run number with a `[resumed]` marker.
- **Newer completed run wins.** If a newer completed run exists for the target,
  an older unfinished run is considered stale and is not resumed.
- **Some active checks run again.** Progress is saved every few seconds and when
  the scan is interrupted. Checks that wait for out-of-band callbacks or for
  stored payloads run again, because only the run that sent the payloads can
  recognise them, and so do checks that lost requests to connection problems.
  The browser, WebSocket, and two-account tests are each repeated unless they
  had finished.
- **API and custom checks are loaded each invocation.** API descriptions,
  custom check YAML files, Nuclei templates, rewrite rules, TLS settings, and
  other configuration are validated and loaded on each scan command. Keep the
  same configuration available and consistent when resuming.
- **Crawl error details are not restored.** Archived pages are restored from
  completed crawl data; failed fetches that occurred in the original crawl
  appear as unsent exchanges in the restored site map rather than preserving the
  original error list.
- **Reports are written at completion.** Report files are generated when the
  scan completes or when a non-resumed cancellation path returns partial output;
  a store-backed interrupted scan does not write final reports until it finishes
  or is continued successfully.

### Interrupting and resuming safely

1. Use a store path on a filesystem that survives the interruption—for example,
   a persistent CI working directory or mounted volume.
2. Allow Vane to handle `Ctrl-C` once; it cancels work and leaves the run
   unfinished.
3. Re-run the same command with `--resume` added.
4. Review progress lines that state which stages were skipped and which are
   running again.
5. If resumption is not possible because the run state is unavailable or stale,
   run without `--resume` to create a new completed run and use delta output
   against the previous completed run.

---

## Store operations and security

### File permissions and location

- Choose a local path where the Vane process has read and write permissions.
- Ensure the parent directory exists; Vane writes the SQLite database file at
  the path you supply.
- Use absolute paths in scheduled jobs and CI workflows so the same database is
  used across working-directory changes.
- Avoid placing store databases in publicly accessible web directories or
  shared folders with broad access.

### Backup and retention

- Back up the store database using normal file-copy or SQLite-aware backup
  procedures while no scan is writing to it.
- Define a retention policy based on report evidence sensitivity and compliance
  obligations. Vane does not automatically prune old runs or evidence.
- Treat deleted databases as unrecoverable history: once removed, previous
  baselines and unfinished run state are gone.

### Concurrency

- Avoid running multiple scans that write to the same store database file at
  the same time. Use separate store files per concurrent job, then retain or
  merge workflows as required by your process.
- Do not modify the database file manually while scans are running.

### Sensitive data

- The store retains request/response evidence and archived crawl pages, which
  can include credentials, session cookies, tokens, and application data.
- Protect database files with filesystem permissions, access controls, and
  encryption-at-rest appropriate for your organization.
- Do not attach raw store files to public issues or share them outside approved
  channels.
- If you need to share reports externally, redact evidence according to your
  data handling policy.

---

## Troubleshooting store, delta, and resume workflows

| Symptom | Likely cause | Resolution |
|---|---|---|
| `--resume requires --store <path>` | `--resume` was used without a store path. | Supply both `--store <path>` and `--resume` on the scan command. |
| Store cannot be opened or reports a database error | Missing parent directory, permission denied, path points to a directory, disk full, or file is not a valid store database. | Verify the path, directory permissions, and available disk space. Use a new file or restore a valid backup rather than editing the database manually. |
| Every scan reports `delta: first recorded run for this target` | Different store path each run, target URL differs (scheme, hostname, path, query), or previous runs never completed. | Use the same store path and start URL. Confirm prior runs completed successfully and wrote the store summary. |
| Delta shows no `[new]` or `[resolved]` details | No findings were added or removed, or findings are persisting but only summary counts are shown when there are no changes. | Review the counts in `delta vs run #N` and compare report files if needed. |
| Rescan says `resume: no unfinished run for this target; starting fresh` | No unfinished run exists for the exact target, or a newer completed run supersedes an older unfinished one, or the store path differs. | Confirm the store path and target URL. If you want to continue a specific interrupted run, ensure no completed run for the same target was written after it. |
| `--resume` runs crawl again | The previous process was killed before crawling finished (for example, `kill -9` or a crash), so no crawl checkpoint was saved. | Expected behavior. Allow the resumed run to complete crawl and later stages. |
| `--resume` runs active checks again even though active was in progress | Active testing is not partially checkpointed; only completed crawl and passive stages are skipped. | Expected behavior. Resume is designed to avoid repeating crawl and passive work; active stages run to completion. |
| Interrupted scan exits with `scan cancelled: run #N left unfinished ...` | Cancellation is expected for a store-backed interrupted scan. | Re-run the same target with `--store <same-path> --resume`. |
| Resume succeeds but reports differ from original attempt | Configuration (preset, custom checks, API spec, rewrite rules, or session) changed between attempts, or target state changed. | Use consistent configuration and target state when resuming. If configuration changed, run without `--resume` and compare deltas against the previous completed run. |
| Store file grows quickly | Multiple runs with large responses, evidence, and archived crawl pages accumulate; Vane retains history until removed. | Apply a retention plan, keep evidence sizes manageable, or use separate stores per pipeline stage and archive/remove old databases according to policy. |
| Concurrent scan fails or store behaves unexpectedly | Two processes writing the same SQLite store simultaneously. | Run one scan per store file at a time or give concurrent jobs separate store files. |
| Disk fills during a scan | Evidence, crawl archives, and reports consume available space. | Free space or move `--store`/`--out` to a larger volume; keep report outputs and store databases on appropriately sized storage. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current store limitations

- **Single local database:** The store is a local SQLite file; remote database
  servers, shared team repositories, and automatic synchronization are not
  included.
- **Exact target matching only:** Delta comparisons require identical target URL
  strings. There is no URL normalization or alias mapping across environments.
- **No automatic retention or pruning:** Run history, evidence, and archived
  crawl pages remain until you remove the database or manage retention
  externally.
- **Active-stage checkpoints:** Resume skips completed crawl and passive stages;
  active progress is not checkpointed at finer granularity.
- **CLI workflow only:** Store, delta, and resume options are available through
  `vane scan`; the MCP tool surface currently manages task state in memory for
  the server session and does not expose persistent SQLite store or resume
  operations.
- **Report delta presentation:** Delta classification appears in CLI output;
  HTML, JSON, and SARIF reports contain the current run's findings rather than a
  combined historical diff view.
- **No built-in encryption:** Protect the database file with filesystem access
  controls and storage encryption appropriate to your environment.

---

## Related documentation

- [Architecture and Configuration Guide](02-architecture.md)
- [CI/CD and SARIF Reporting](09-ci.md)
- [Authenticated Scanning Guide](07-sessions.md)
- [Troubleshooting Guide](23-troubleshooting.md)
