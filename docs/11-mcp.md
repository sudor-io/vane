# MCP Server Guide

Vane includes a Model Context Protocol (MCP) server that lets compatible AI
agents and automation clients control scans and review results over a local
stdio connection. The server exposes Vane's preset discovery, background scan
tasks, finding queries, declarative YAML check validation and execution, and
out-of-band callback tooling as MCP tools.

This guide explains how to start and connect to the server, documents every
tool and result field, shows common workflows, and covers security and
troubleshooting.

> **Transport and trust boundary:** `vane mcp` communicates over standard input
> and standard output using newline-delimited JSON-RPC. It does not expose an
> HTTP, SSE, or network listening endpoint. The MCP client launches the Vane
> process locally, and anyone who can invoke the configured server command can
> run scans and use the server's network access and local file permissions.

---

## Starting the server

```sh
vane mcp [--preset <preset-id-or-path>]
```

- `--preset` is optional. It selects the default scan configuration used when a
  tool call does not supply its own `preset` argument, and it supplies the
  `[oast]` settings used by the shared MCP OAST listener.
- `--preset` accepts a built-in preset ID such as `light`, `medium`, `ci`, or
  `deep`, or a path to a custom TOML preset file. If omitted, the default
  built-in preset (`light`) is used.
- Standard output carries only MCP JSON-RPC traffic. Startup messages, progress
  logs, and diagnostics are written to standard error so the protocol stream
  remains clean.
- An invalid `--preset` value fails at startup before the MCP handshake.

### Example MCP client configuration

Most MCP-compatible clients accept a server command and argument list like the
following. Use an absolute path to the `vane` executable on the machine where
the client runs.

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

> **Tip:** If your client supports working-directory or environment settings,
> configure them so relative paths supplied in tool calls (for example custom
> check files or TOML presets) resolve predictably. Using absolute paths for
> local files is recommended, especially when the MCP client and Vane run in a
> container or remote environment.

### Verify with the local example client

The repository includes a minimal stdlib Python MCP client and demo target:

```sh
# Terminal 1: start the local demo target
python3 examples/mcp-demo/target.py 18092

# Terminal 2: drive vane mcp over stdio
python3 examples/mcp-demo/client.py http://127.0.0.1:18092/
```

The client script demonstrates the initialize handshake, tool discovery, preset
listing, inline DSL validation, starting a scan task, polling task status,
querying findings, minting an OAST payload, and reading back an observed
callback. You can pass a specific Vane binary as the optional second argument
or set the `VANE_BIN` environment variable.

---

## Tool surface

The server advertises ten tools. All tools return structured JSON content with
a readable text copy. Validation and execution failures return a tool result
with an error flag and a human-readable message.

| Tool | Purpose |
|---|---|
| `list_presets` | List built-in named scan presets with metadata and enabled phases. |
| `start_scan` | Start a background scan task against a URL. |
| `list_tasks` | List scan tasks in the current server session, optionally filtered by status. |
| `get_task` | Retrieve one task's status, counters, error, and recent progress messages. |
| `stop_task` | Request cancellation of a running task. |
| `query_findings` | Query findings for a task with optional filters. |
| `validate_dsl_checks` | Validate inline YAML and/or YAML files of declarative checks. |
| `run_dsl_checks` | Validate and start a scan task with native YAML checks. |
| `mint_oast_payload` | Generate unique out-of-band callback payloads from the shared MCP listener. |
| `list_oast_interactions` | List callbacks observed by the shared MCP listener. |

### `list_presets`

**Arguments:** none.

**Result:**

```json
{
  "count": 6,
  "presets": [
    {
      "id": "light",
      "name": "Light active",
      "uuid": "395c64ee-85da-49da-8df9-6d974bb7cb12",
      "description": "Passive plus light active checks (A1/A2). The default profile.",
      "featured": true,
      "default": true,
      "order": 20,
      "tags": ["tier", "light"],
      "phases": ["P1", "P2", "S1", "A1", "A2"]
    }
  ]
}
```

Use the returned `id` values as `preset` arguments to `start_scan` and
`run_dsl_checks`, or pass a TOML path for a custom profile.

### `start_scan`

**Arguments:**

| Argument | Required | Type | Description |
|---|---|---|---|
| `url` | Yes | String | Target start URL (`http://` or `https://`). |
| `preset` | No | String | Built-in preset ID (from `list_presets`) or a TOML preset path. Omission uses the server's default preset. |
| `checks` | No | Array of strings | Paths to YAML check files or directories to add to the active corpus. |
| `oast_enabled` | No | Boolean | Overrides the preset's `[oast] enabled` setting for this scan. |

**Result:** a `TaskView` object describing the newly created background task.
`start_scan` returns immediately after the task is created; poll with
`get_task` or `list_tasks`.

### `list_tasks`

**Arguments:**

| Argument | Required | Description |
|---|---|---|
| `status` | No | Filter by `running`, `cancelling`, `completed`, `cancelled`, or `failed`. |

**Result:**

```json
{
  "count": 2,
  "tasks": [
    { "task_id": 1, "target": "https://app.example.test/", "status": "completed" }
  ]
}
```

Each task item has the `TaskView` fields described below.

### `get_task`

**Arguments:** `task_id` (required integer).

**Result:** `{ "task": TaskView, "progress": ["...", "..."] }`. Progress
contains up to the most recent 200 progress messages emitted by the scan
runner.

### `stop_task`

**Arguments:** `task_id` (required integer).

**Result:** the current `TaskView` for the task. If the task is running, it
moves to `cancelling` and then `cancelled` once the runner observes the
cancellation request. Stopping a task that is already completed, cancelled, or
failed returns its current view unchanged.

### `query_findings`

**Arguments:**

| Argument | Required | Description |
|---|---|---|
| `task_id` | No | Task to query. When omitted, the most recently completed task is used. |
| `severity` | No | Exact severity filter: `high`, `medium`, `low`, `info`, or `false_positive`. |
| `confidence` | No | Exact confidence filter: `tentative`, `firm`, or `certain` (case-insensitive). |
| `issue_def_id` | No | Exact public rule ID, such as `2097920`. |
| `url_contains` | No | Case-insensitive substring match against the finding URL. |
| `parameter` | No | Case-insensitive exact match against the finding parameter name. |

Filters are combined with logical AND. **Result:**

```json
{
  "task_id": 1,
  "target": "https://app.example.test/",
  "status": "completed",
  "total": 12,
  "count": 2,
  "findings": [
    {
      "issue_def_id": 2097920,
      "name": "Cross-site scripting (reflected)",
      "severity": "high",
      "confidence": "firm",
      "url": "https://app.example.test/search?q=hello",
      "parameter": "q",
      "detail": "Reflected input was confirmed in an executable browser context.",
      "remediation": "Escape output for the HTML context and apply contextual encoding.",
      "cwe": ["CWE-79"],
      "evidence_count": 3,
      "oast_count": 0,
      "oast": []
    }
  ]
}
```

- `total` is the number of findings on the selected task before filters are
  applied.
- `count` is the number of findings matching all supplied filters.
- Findings become available when the task finishes. A cancelled scan that
  returned partial findings may expose those findings; a failed scan does not
  provide a completed finding set.

### `validate_dsl_checks`

**Arguments:**

| Argument | Required | Description |
|---|---|---|
| `yaml` | One of `yaml` or `paths` | Inline YAML check text. A single string may contain one or multiple YAML documents separated by `---`. |
| `paths` | One of `yaml` or `paths` | Array of YAML file or directory paths to load. |

**Result:**

```json
{
  "count": 2,
  "checks": [
    {
      "id": "dsl.sqli-signature",
      "issue_def_id": 1049088,
      "issue_name": "SQL injection",
      "phase": "A2",
      "uses_oast": false
    }
  ]
}
```

Validation rejects invalid YAML, empty input, duplicate check IDs across inline
and file inputs, unknown `issue_def_id` values, unsupported fields, invalid
phases, and other rules documented in the [Declarative Check DSL](10-dsl.md)
guide.

### `run_dsl_checks`

**Arguments:**

| Argument | Required | Description |
|---|---|---|
| `url` | Yes | Target start URL. |
| `yaml` | One of `yaml` or `paths` | Inline YAML checks. |
| `paths` | One of `yaml` or `paths` | YAML file or directory paths. |
| `preset` | No | Built-in preset ID or TOML preset path. Omission uses the server default. |
| `oast_enabled` | No | Overrides the preset's `[oast] enabled` flag for this scan. |

**Result:** a `TaskView` for the background scan task. The task's `checks` list
contains summaries of the validated checks. Validation occurs before the task is
started; check phase gating works the same way as `vane scan --checks`.

### `mint_oast_payload`

**Arguments:**

| Argument | Required | Description |
|---|---|---|
| `count` | No | Number of unique payloads to generate, from `1` to `32` (default `1`). |
| `label` | No | Optional label stored with the payload metadata (default `"mcp"`). |

**Result:**

```json
{
  "zone": "oast.vane.test",
  "dns_addr": "127.0.0.1:15353",
  "http_addr": "127.0.0.1:18080",
  "count": 1,
  "payloads": [
    {
      "id": "0123456789ab",
      "domain": "0123456789ab.oast.vane.test",
      "url": "http://127.0.0.1:18080/0123456789ab",
      "authority": "127.0.0.1:18080"
    }
  ]
}
```

The shared listener starts lazily on first use with the `[oast]` configuration
from the server's default preset. Use the returned `url`, `domain`, or
`authority` value in a manual test (for example as a callback destination for a
suspected SSRF or command-injection input) and then call
`list_oast_interactions`.

### `list_oast_interactions`

**Arguments:** none.

**Result:**

```json
{
  "active": true,
  "zone": "oast.vane.test",
  "dns_addr": "127.0.0.1:15353",
  "http_addr": "127.0.0.1:18080",
  "count": 1,
  "interactions": [
    {
      "payload_id": "0123456789ab",
      "protocol": "http",
      "remote": "127.0.0.1",
      "detail": "GET /0123456789ab"
    }
  ]
}
```

When no payload has been minted yet, `active` is `false` and listener address
fields may be null/absent. Scans started with `start_scan` or `run_dsl_checks`
use their own per-scan OAST listener; callbacks from those scans are attached to
the scan's findings (each finding's `oast` field) rather than the shared listener returned
here.

---

## Task view reference

`start_scan`, `run_dsl_checks`, `list_tasks`, and `get_task` return task objects
with the following fields:

| Field | Type | Description |
|---|---|---|
| `task_id` | Number | Task identifier, starting at `1` for each server process. |
| `target` | String | Scan start URL. |
| `status` | String | `running`, `cancelling`, `completed`, `cancelled`, or `failed`. |
| `preset` | String or `null` | Resolved preset label or supplied TOML path. |
| `checks` | Array | Loaded declarative check summaries, each with `id`, `issue_def_id`, `issue_name`, `phase`, `uses_oast`. |
| `started_at_ms` | Number | Task start time as Unix epoch milliseconds. |
| `finished_at_ms` | Number or `null` | Task finish time in Unix epoch milliseconds when finished. |
| `pages` | Number | Pages discovered/crawled by the task. |
| `findings_count` | Number | Number of consolidated findings currently held for the task. |
| `error` | String or `null` | Failure reason when `status` is `failed`. |

### Task status lifecycle

```text
start_scan / run_dsl_checks
          |
          v
       running
       |     |
       |     +---- error ----> failed (error populated)
       |
       +---- completed (findings available)
       |
       +---- stop_task ----> cancelling ----> cancelled
```

- `running → completed`: the scan finished and findings are available through
  `query_findings`.
- `running → cancelling → cancelled`: cancellation was requested. A stop may
  wait for an in-flight crawl request or the next active/passive loop check
  before reaching `cancelled`.
- `running → failed`: the task returned an error; inspect `error` and progress
  messages.
- `stop_task` is idempotent on already finished tasks.
- Task state is scoped to the current `vane mcp` process. Restarting the server
  starts task IDs again at `1` and loses previous tasks, findings, and the
  shared OAST listener state.

---

## Common workflows

### Start a scan, monitor progress, and query findings

1. Start a scan by calling `start_scan` with arguments similar to:

   ```json
   {
     "url": "https://app.example.test/",
     "preset": "ci",
     "checks": ["/opt/vane/checks/custom.yaml"]
   }
   ```

2. Poll `get_task` using the returned `task_id`:

   ```json
   { "task_id": 1 }
   ```

   Read `task.status`, `task.pages`, `task.findings_count`, and the trailing
   `progress` messages while the task is `running`.

3. When `status` is `completed`, call `query_findings` with optional filters:

   ```json
   {
     "task_id": 1,
     "severity": "high",
     "url_contains": "/search"
   }
   ```

4. To cancel a long-running task, call `stop_task` with `{"task_id": 1}` and
   continue polling `get_task` until the status reaches `cancelled`.

### Validate custom checks before scanning

Call `validate_dsl_checks` with inline YAML:

```json
{
  "yaml": "id: dsl.example\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: \"'\"\n    match:\n      status: [200]\n"
}
```

Review the returned summaries (`id`, `issue_def_id`, `issue_name`, `phase`,
`uses_oast`) and fix validation errors before calling `run_dsl_checks` or
`start_scan`.

### Run a scan with custom checks and OAST enabled

Call `run_dsl_checks`:

```json
{
  "url": "http://127.0.0.1:18092/",
  "yaml": "id: dsl.ssrf-callback\nissue_def_id: 3146256\nphase: A2\ninsertion_kinds: [param_url]\nprobes:\n  - payload: \"{oast}\"\n    match:\n      oast: true\n",
  "preset": "ci",
  "oast_enabled": true
}
```

`oast_enabled` overrides the chosen preset's OAST setting for this task, which
is useful when running OAST-dependent custom checks under a fast profile such as
`ci`. For remote targets, use a custom preset with appropriate `[oast]`
`advertised_host` and bind settings so the target can reach the per-scan
listener.

### Generate and read manual OAST callbacks

1. Call `mint_oast_payload`:

   ```json
   { "count": 2, "label": "manual-ssrf-check" }
   ```

2. Use one of the returned `url` or `domain` values in your authorized manual
   test.
3. Call `list_oast_interactions` and look for the matching `payload_id` in the
   `interactions` list.
4. Repeat for additional callbacks if the target makes multiple requests.

### Use a custom preset with the MCP server

Start the server with a TOML profile path:

```sh
vane mcp --preset /etc/vane/staging-profile.toml
```

Then omit the per-tool `preset` argument to use that profile by default, or pass
a built-in ID / TOML path in an individual `start_scan` or `run_dsl_checks` call
to override it. Preset paths are read from the filesystem of the machine running
`vane mcp`.

---

## Presets and configuration in MCP

- The server's startup preset (`vane mcp --preset <id-or-path>`) controls all
  default scans and the `[oast]` settings for the shared listener.
- `start_scan` and `run_dsl_checks` accept a per-call `preset` argument. The
  resolved label is recorded in the task's `preset` field.
- `oast_enabled` provides a per-task boolean override for OAST, without editing
  the preset file.
- `checks` and `paths` reference YAML check files or directories reachable from
  the Vane process filesystem. Validate with `validate_dsl_checks` first.
- MCP tasks do not expose CLI flags for every transport option; configure TLS,
  HTTP/2, proxies, rewrite rules, sessions, crawl limits, and OAST addressing in
  the preset TOML passed at server startup or per-call `preset`.
- `start_scan` accepts `--checks`-equivalent YAML paths via its `checks`
  argument, but native Nuclei template loading, `--nuclei-templates`, CLI report
  file generation, `--store`/`--resume`, `--openapi`, and the fuzzer are not
  exposed as MCP tools in the current release. Use the CLI for those workflows.

See [Presets and Configuration Profiles](12-presets.md) and the
[Architecture and Configuration Guide](02-architecture.md).

---

## Security and operational considerations

- **Local process trust:** The stdio server runs with the operating-system
  permissions and network access of the account that launches it. Only connect
  trusted MCP clients and configure explicit executable paths in client
  settings.
- **Authorization and rate limits:** Agents can start scans programmatically.
  Restrict which targets are reachable, use suitable presets with bounded crawl
  and rate limits, and review authorization before allowing automated scans
  against shared or production-like environments.
- **Credentials and presets:** Presets can contain session credentials or refer
  to local certificate/key files. Protect preset files and avoid passing
  secrets directly in prompts or tool-call logs where possible.
- **Sensitive results:** Findings can include scan details, URLs, parameters,
  and remediation text; callback lists include remote addresses and request
  details. Client request/response logs may retain tool results—handle them
  according to your data policy.
- **Protocol-clean stdout:** Do not wrap `vane mcp` in a shell script that prints
  to standard output. Standard output must remain exclusively MCP JSON-RPC
  traffic; logs and diagnostics belong on standard error.
- **Session lifetime:** Tasks and findings live in memory for the lifetime of
  the server process. Restarting the server removes task history and shared
  OAST state. Stop long-running tasks and ensure clients close stdin cleanly
  when shutting down.
- **Concurrent tasks:** The server can manage multiple background scan tasks,
  but they share target-network resources and local machine capacity. Avoid
  launching overlapping scans against the same target or constrained test
  environment.
- **OAST listener exposure:** The shared listener uses the configured `[oast]`
  bind addresses and advertised host. For remote targets, supervise exposure
  and firewall rules the same way you would for CLI scans. See
  [Out-of-Band Testing Guide](06-oast.md).

---

## Troubleshooting MCP

| Symptom | Likely cause | Resolution |
|---|---|---|
| MCP client cannot start or discover the server | Incorrect executable path, missing execute permission, invalid JSON in client configuration, or startup failure before handshake. | Use an absolute path to `vane`, confirm `vane --version` works for that path, validate the client config JSON, and check server stderr for startup errors. |
| Server exits immediately | Invalid `--preset` argument, unreadable/invalid TOML file, or protocol failure during startup. | Run `vane phases <preset>` on the host to validate the preset. Check server stderr output. |
| Client reports protocol or JSON parse errors | Wrapper script writes non-protocol text to stdout, or client is not using stdio transport. | Launch `vane mcp` directly; do not interpose scripts that print to stdout. Ensure the MCP client supports stdio server transport. |
| Tool call returns an error for unknown preset | Preset ID is not one of the built-ins or TOML path does not exist on the server host. | Call `list_presets` to confirm built-in IDs; verify the TOML path relative to the server's working directory (use absolute paths). |
| `validate_dsl_checks` or `run_dsl_checks` rejects checks | YAML syntax/schema error, duplicate check IDs, unknown `issue_def_id`, invalid phase/field, or no `yaml`/`paths` provided. | Fix the YAML using the [Declarative Check DSL](10-dsl.md) validation table. Validate inline before running. |
| `start_scan` or `run_dsl_checks` task transitions to `failed` | Unreachable target, TLS/proxy/OAST startup failure, or another error while the scan runs. | Call `get_task` and inspect `error` and `progress`. Validate target connectivity on the server host. An invalid URL, invalid preset, or unreadable check path does not produce a `failed` task: the tool call returns an error immediately and no task is created. |
| `stop_task` leaves task in `cancelling` for a time | Cancellation is observed at safe boundaries; an in-flight crawl request or active operation may need to finish first. | Poll `get_task` until status becomes `cancelled`. Do not start duplicate stop requests; `stop_task` is idempotent. |
| `query_findings` returns zero results while task is running | Findings are populated when the task finishes. | Poll `get_task` until `completed` (or `cancelled` with partial output), then query again. |
| `query_findings` filters return fewer results than expected | One or more filters are too restrictive, `task_id` omitted selects the most recent completed task, or severity/confidence values are not exact. | Inspect `total` vs `count`, check exact severity/confidence strings, and pass the intended `task_id`. |
| `mint_oast_payload` fails to start listener | Bind address/port unavailable, insufficient permissions, or invalid `[oast]` settings in the default preset. | Check server stderr/tool error. Adjust `[oast] dns_bind`/`http_bind` in the startup preset, use free ports above 1024, and restart the server. |
| `list_oast_interactions` is empty | No callback reached the shared listener, or callbacks belong to a scan task's separate listener. | Confirm the target can reach the payload URL/domain. Review scan task findings for per-scan callback results. See [Out-of-Band Testing Guide](06-oast.md). |
| Callback runs but `count` stays 0 right after triggering | Listener records interactions asynchronously; poll briefly. | Wait briefly and call `list_oast_interactions` again. Also confirm the callback used the minted `url`/`domain` value exactly. |
| Old tasks disappeared after restart | Task and finding state is in-memory per server process. | Expected behavior. Keep the server process alive for session continuity; use CLI `--store` workflows when persistent history is required. |
| Client stops reading and server appears hung | Client closed stdout or did not read JSON-RPC responses; server may block on write. | Ensure the MCP client follows the protocol and drains responses. Restart the server if the connection is broken. |
| OAST callbacks from scan findings not visible via `list_oast_interactions` | Scan tasks use separate per-scan listeners and attach callbacks to findings. | Query findings for the task (`query_findings`) and inspect each finding's `oast` array and `oast_count`. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current MCP limitations

- **Stdio transport only:** No HTTP, WebSocket, or SSE transport is provided.
  Clients must launch the process and communicate over standard input/output.
- **In-memory state:** Tasks, findings, progress logs, and shared OAST state live
  only for the lifetime of the server process. There is no persistence across
  restarts and no pause/resume support.
- **Limited tool surface:** The server exposes scan orchestration, preset
  listing, finding queries, YAML DSL validation/execution, and shared OAST
  payload tools. It does not expose the fuzzer, `send` raw request command,
  OpenAPI CLI flag, TLS/HTTP/proxy/rewrite CLI overrides, report file generation,
  SQLite store/delta/resume, or Nuclei template loading directly; use TOML
  presets and the CLI for those workflows.
- **Per-scan OAST isolation:** Scans use their own per-scan listener;
  `mint_oast_payload` and `list_oast_interactions` operate on a separate shared
  listener configured by the server's default preset.
- **No authentication layer:** Trust is based on the local client's ability to
  launch and communicate with the process. Do not expose the stdio server
  through unauthenticated network wrappers.
- **No MCP resources or prompts surface:** The server currently exposes tools
  only.
- **No persistent reports:** MCP task findings are returned through
  `query_findings`; CLI report artifacts (`.html`, `.json`, `.sarif`) are not
  generated by MCP tasks.

---

## Related documentation

- [Declarative Check DSL](10-dsl.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Troubleshooting Guide](23-troubleshooting.md)
