# MCP Server — As-Built (Phase 5c)

`vane-mcp` exposes the engine library to agents as a Model Context Protocol
server: built-in preset discovery, background scan tasks, finding queries,
declarative DSL validation and execution, and an OAST payload/interaction
control plane. It is a thin adapter
built on the official Rust SDK (`rmcp` 3.x) — scanning, phase gating, DSL
compilation, and callback minting all stay in `vane-audit`, `vane-dsl`, and
`vane-oast`.

```sh
vane mcp [--preset <preset-id-or-path>]
```

The server speaks newline-delimited JSON-RPC over stdio. **stdout carries only
MCP traffic**; tracing and the startup line go to stderr, so the process can be
launched as a stdio MCP server by any client. `--preset` sets the default scan
configuration used when a tool call does not supply one (default: the registry
default, `light`) and the `[oast]` settings for the shared OAST listener.
`--preset` accepts a built-in id such as `medium` or `deep`, or a TOML path.

Example client entry:

```json
{
  "mcpServers": {
    "vane": {
      "command": "/absolute/path/to/vane",
      "args": ["mcp", "--preset", "medium"]
    }
  }
}
```

## 1. Tool surface

Ten tools are advertised (`tools/list`); all return structured JSON content
(`structuredContent`) with a text copy, and validation failures come back as a
tool result with `isError: true` and a readable message.

| Tool | Arguments | Result |
|---|---|---|
| `list_presets` | — | `{ count, presets: PresetView[] }`; built-in named presets with metadata and enabled phases |
| `start_scan` | `url` (required), `preset?`, `checks?` (array of YAML file/dir paths), `oast_enabled?` | `TaskView`; starts a background scan task |
| `list_tasks` | `status?` (`running\|cancelling\|completed\|cancelled\|failed`) | `{ count, tasks: TaskView[] }` |
| `get_task` | `task_id` | `{ task: TaskView, progress: string[] }` |
| `stop_task` | `task_id` | `TaskView`; cancels a running task (idempotent on finished tasks) |
| `query_findings` | `task_id?`, `severity?`, `confidence?`, `issue_def_id?`, `url_contains?`, `parameter?` | `QueryFindingsOutput` |
| `validate_dsl_checks` | `yaml?` (inline, multi-document), `paths?` | `{ count, checks: CheckSummary[] }` |
| `run_dsl_checks` | `url`, `yaml?`, `paths?`, `preset?`, `oast_enabled?` | `TaskView`; validates checks and starts a task with them |
| `mint_oast_payload` | `count?` (1..=32, default 1), `label?` (default `mcp`) | `MintOastOutput` |
| `list_oast_interactions` | — | `ListOastInteractionsOutput` |

`preset` arguments accept a built-in preset id from `list_presets` (for
example `ci` or `deep`) or a TOML path; omission uses the server's
`vane mcp --preset` default. Built-in preset metadata and resolution come from
the shared registry in [`12-presets.md`](12-presets.md).

### Task lifecycle

`start_scan` and `run_dsl_checks` return immediately after spawning the scan;
the returned task id is used to poll `get_task` / `list_tasks`, cancel with
`stop_task`, and query results. Statuses move `running → completed` or
`running → cancelling → cancelled`; a scan error lands in `failed` with
`error` populated. `TaskView` carries target, status, preset label, loaded DSL
check summaries, start/finish timestamps, crawled page count, finding count,
and the error (if any). `get_task` also returns up to the last 200 progress
lines from the runner.

Stopping a task flips it to `cancelling`, trips its `CancellationToken`, and
finishes as `cancelled` once the runner observes the token (crawl itself is not
interruptible mid-request, so a stop can wait for the in-flight crawl to
finish; passive/active stages stop at the next loop check). Stopping a task that
already completed/cancelled/failed returns its current view unchanged.

### Finding queries

`query_findings` reads the task's in-memory findings (populated when the scan
finishes, including partial findings from a cancelled scan that returned
output). When `task_id` is omitted it selects the most recent `completed` task.
Filters are ANDed:

- `severity` — exact `high | medium | low | info | false_positive`.
- `confidence` — exact `tentative | firm | certain` (case-insensitive).
- `issue_def_id` — exact catalog id.
- `url_contains` — case-insensitive substring of the finding URL.
- `parameter` — case-insensitive exact parameter match.

The response returns `total` (findings on the task before filters) and `count`
(matching findings), plus `FindingRow`s: `issue_def_id`, `name`, `severity`,
`confidence`, `url`, `parameter`, `detail`, `remediation`, `cwe`,
`evidence_count`, `oast_count`, and the `oast` interaction rows.

### DSL validation and execution

`validate_dsl_checks` parses `yaml` and/or loads YAML files/directories from
`paths` using `vane-dsl`, rejects duplicate ids across the combined set, and
checks every check's `issue_def_id` against the embedded catalog. Each
`CheckSummary` reports `id`, `issue_def_id`, `issue_name`, `phase`, and
`uses_oast`.

`run_dsl_checks` performs the same validation, returns a task whose `checks`
list records the compiled definitions, and appends them to the active corpus
via `vane_audit::run_scan_with_checks`; phase gating applies exactly as in
`vane scan --checks`. `start_scan` accepts the same YAML path list in `checks`.
`oast_enabled` overrides the preset's `[oast] enabled` flag for that scan.

### OAST control plane

`mint_oast_payload` lazily starts a single shared `OastServer` for the MCP
session using the server default preset's `[oast]` settings (zone,
advertised host, bind addresses, wait window) and mints payloads with the
generic callback spec. `MintOastOutput` includes the listener `zone`, `dns_addr`,
`http_addr`, and payload `url` / `domain` / `authority` strings.
`list_oast_interactions` reports whether the shared listener is active and
every callback seen (`payload_id`, `protocol`, `remote`, `detail`).

Scans that enable OAST start their own per-scan listener from the scan config
(as the normal runner does); callbacks from those scans are attached to the
resulting findings (`FindingRow.oast`) rather than the shared minting listener.

## 2. Implementation notes

- `crates/vane-mcp/src/lib.rs` defines `VaneMcp` with rmcp's `#[tool_router]` /
  `#[tool_handler]` macros, schemars-generated input/output schemas, and
  `Json<T>` structured results. `VaneMcp::new()` (registry default),
  `with_config(config, label)`, `from_preset(spec)` (built-in id, TOML path, or
  `None`), and `serve_stdio()` are the library entry points.
- Scan tasks run on a dedicated OS thread with a current-thread Tokio runtime.
  The audit runner future is intentionally `!Send` (the resumable path carries
  an optional `&Store` backed by `rusqlite`), so isolating each scan on its own
  runtime keeps the MCP server responsive on its runtime without changing the
  runner's API. Progress callbacks and completion update shared state under a
  `std::sync::Mutex`; the shared OAST handle uses a Tokio mutex.
- Task ids start at 1 per server process. The task registry, findings, and
  shared OAST listener live in memory for the MCP session; there is no SQLite
  persistence, pause/resume, or cross-process resume through MCP yet.
- Preset paths passed to `vane mcp --preset` or per-tool `preset` are read from
  the local filesystem at call time; invalid presets fail the tool call (or
  startup, for `--preset`).
- `crates/vane-cli` routes `vane mcp` to `VaneMcp::serve_stdio` and directs
  `tracing-subscriber` output to stderr so stdout stays protocol-clean.

## 3. Verification

- `vane-mcp` unit tests: task-status parsing, inline DSL loading/catalog
  validation, duplicate-id and empty-input rejection.
- `crates/vane-mcp/tests/e2e_mcp.rs`: a real rmcp client over a duplex
  transport lists the ten tools and checks schemas; checks `list_presets`
  metadata/phases plus the unknown-preset error; validates good/bad DSL;
  starts a scan against a live fixture, polls it to completion, and exercises
  finding queries and all filters; cancels a slow scan and observes the
  `cancelling → cancelled` transition; runs inline DSL checks with a live OAST
  callback finding and metadata overrides; mints payloads, triggers a real HTTP
  callback, and reads it back through `list_oast_interactions`.
- `crates/vane-cli/tests/mcp_stdio.rs`: spawns the built `vane mcp` binary,
  performs the JSON-RPC initialize handshake, lists tools, calls `list_tasks`
  and `list_presets`, verifies stdout stays pure JSON-RPC, and confirms the
  startup line is on stderr.
- Live demo: `examples/mcp-demo/` (prints the built-in presets and scans with
  the `ci` preset).

## 4. Limits (roadmap)

- Session-scoped in-memory state only; no persistence across `vane mcp`
  restarts and no task pause/resume.
- Shared OAST listener settings come from the server default preset; scans use
  their own listeners.
- Stdio transport only (no HTTP/SSE transport); trust boundary is the local
  client process that spawns `vane mcp`.
- MCP resources/prompts and the wider ~60-tool surface from the feature map
  beyond the control-plane subset remain future work; the task-spawn API for
  subtask agents is still roadmap.
