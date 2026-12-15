# MCP server demo

`vane mcp` serves the engine library over the Model Context Protocol (stdio).
This demo drives it with a minimal stdlib Python client:

1. `list_presets` — prints the built-in preset ids.
2. `validate_dsl_checks` — validates three inline YAML checks (SQL signature,
   marker echo, OAST callback) against the embedded catalog.
3. `run_dsl_checks` — starts a background scan task with those checks appended
   under the `ci` named preset (with OAST re-enabled for the demo).
4. `get_task` — polls until the task completes; `query_findings` then returns
   the built-in reflected XSS (`2097920`) on `/vuln`, the SQL injection
   (`1049088`) on `/sqli`, the declarative marker finding (`9000001`) on
   `/echo`, and the OAST finding (`3146256`) on `/proxy`.
5. `mint_oast_payload` / `list_oast_interactions` — mints a payload from the
   shared MCP listener, fetches its callback URL, and reads the recorded HTTP
   interaction back.

## Run

```sh
# terminal 1 — target
python3 examples/mcp-demo/target.py 18092

# terminal 2 — drive `vane mcp` over stdio
cargo build --release
python3 examples/mcp-demo/client.py http://127.0.0.1:18092/
```

Expected output:

- `connected to vane 0.1.0`
- `tools: get_task, list_oast_interactions, list_presets, list_tasks,
  mint_oast_payload, query_findings, run_dsl_checks, start_scan, stop_task,
  validate_dsl_checks`
- `presets: passive, light, medium, intrusive, ci, deep`
- `validated 3 DSL check(s): dsl.sqli-signature, dsl.marker-echo,
  dsl.ssrf-callback`
- `task #1 completed: 5 page(s), 10 finding(s)` with the four target findings printed
- `minted OAST payload ... -> http://127.0.0.1:...`
- `observed callback: http ... from 127.0.0.1 (GET /...)`
- `ok`

The test equivalents are `crates/vane-mcp/tests/e2e_mcp.rs` and
`crates/vane-cli/tests/mcp_stdio.rs`.
