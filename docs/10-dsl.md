# Declarative Check DSL — As-Built (Phase 5b)

`vane-dsl` compiles YAML check definitions into `ActiveCheck` implementations
so the active corpus can be extended without recompiling. CLI:

```sh
vane scan $TARGET --checks ./checks/ --checks extra.yaml
```

This native Vane YAML format is unchanged. For ProjectDiscovery Nuclei HTTP
templates, see the additive compatibility layer in
[`17-nuclei.md`](17-nuclei.md) and `vane scan --nuclei-templates <path>`; both
can be used in the same scan.

`--checks` is repeatable and accepts a YAML file or a directory (all
`*.yaml` / `*.yml` files, sorted). Every loaded check is validated, its
`issue_def_id` is checked against the embedded catalog by the CLI, and it is
appended to the built-in active corpus before the runner selects checks by
phase — so tier gating applies unchanged.

## 1. Schema

```yaml
id: dsl.sqli-signature        # required, must start with "dsl."
issue_def_id: 1049088         # required, catalog id used for name/severity/CWE/remediation
phase: A2                     # required, active phase: A1-A5, S2, or S3
scope: insertion_point        # optional, only "insertion_point" supported
name: "Custom finding name"   # optional metadata overrides
severity: medium              # optional: high|medium|low|info
confidence: firm              # optional: tentative|firm|certain (default firm; Certain for OAST hits)
remediation: "..."            # optional replacement guidance
cwe: ["CWE-89"]               # optional replacement CWE list
uses_oast: false              # optional; inferred true when any probe uses {oast*}
insertion_kinds: [param_url, param_body, param_json]   # optional allowlist
skip_parameters: [csrf, q]    # optional, case-insensitive (matches nested suffixes too)
detail: "..."                 # optional default detail template
probes:                       # required, at least one
  - payload: "'"              # required; value spliced into the insertion point
    detail: "..."             # optional per-probe detail template override
    match:                    # required; one or more conditions
      status: [200, 500]      # optional, any listed exact status
      body_contains: ["a"]    # optional, ALL substrings must appear
      body_contains_any: []   # optional, at least one substring must appear
      body_not_contains: []   # optional, NONE may appear
      body_regex: ["..."]     # optional, at least one regex matches
      body_contains_marker: true   # optional, requires {marker} in payload
      header_contains:        # optional, each header must match one listed substring
        Server: [nginx]
      oast: true              # optional, wait for a callback from the {oast*} payload
```

Multiple YAML documents in one file are supported (`---`). Duplicate check
ids within a file, directory, or set of `--checks` paths are rejected.

Validation rejects: ids without the `dsl.` prefix or empty, `issue_def_id: 0`,
passive phases, unsupported scopes, invalid severity/confidence/insertion-kind
names, empty probe lists or payloads, probes with no matcher conditions, invalid
regexes, `body_contains_marker` without `{marker}` in the payload, `oast: true`
without an `{oast*}` placeholder or combined with response matchers, and
`uses_oast: true` when nothing references OAST.

## 2. Payload placeholders

| Placeholder | Expands to |
|---|---|
| `{marker}` | fresh unique canary per probe send (`vaneDsl…`) |
| `{original}` | the original insertion-point value (lossy UTF-8) |
| `{oast}` / `{oast_url}` | minted OAST callback URL (`http://host:port/id`) |
| `{oast_domain}` | minted OAST DNS name (`<id>.<zone>`) |
| `{oast_authority}` | `host:port` authority for shell payloads |

JSON insertion points are re-quoted/escaped exactly like built-in checks;
other kinds splice raw bytes. Probes run in listed order; the first response
match for a parameter reports one finding and stops further probes for that
parameter. A parameter can be filtered by `insertion_kinds` and
`skip_parameters`.

## 3. Matching semantics

Every configured condition must hold (AND across condition types):

- `status`: OR over listed status codes.
- `body_contains`: AND across listed substrings.
- `body_contains_any`: OR across listed substrings.
- `body_not_contains`: none of the substrings may appear.
- `body_regex`: OR across regexes (Rust `regex` syntax).
- `body_contains_marker`: body contains the probe's `{marker}` canary.
- `header_contains`: each named header must exist and contain at least one of
  its listed substrings.
- `oast: true`: the probe succeeded when the minted payload receives a callback
  (combined with no response matchers). All OAST probes for one parameter share
  one `wait_any` across `oast.timeout()`; hits produce `Certain` findings with
  the interaction list attached as `Finding.oast`.

## 4. Findings & evidence

Findings are built through `ActiveCheckContext::finding`, so catalog metadata
is the baseline; `name`, `severity`, `remediation`, and `cwe` from the YAML
override it when present. The finding is anchored at the base request URL and
the insertion-point parameter name, with evidence `[base exchange, probe
exchange]`.

Detail templates support `{id}`, `{param}`, `{payload}`, `{marker}`, and
`{status}`. With no template, response matches render `Declarative check
'<id>' matched on parameter '<param>' with payload '<payload>' (status N).`
and OAST hits render `Declarative check '<id>' received an out-of-band callback
for parameter '<param>' (<protocols>).`; a custom template on an OAST hit gets
` Callback(s): <protocols>` appended.

`vane_report::sarif` uses any catalog entry's metadata; `dsl.generated`
(`9000001`) is the generic INFO definition for custom checks that want inline
metadata overrides.

## 5. Runner & CLI integration

- `vane_audit::run_scan_with_checks(target, config, cancel, progress, extra)`
  and `run_resumable_scan_with_checks(..., extra)` append compiled checks to
  `all_active_checks()`; phase gating uses each check's `phase()`.
- CLI `--checks` loads via `vane_dsl::load_checks_paths`, validates
  `issue_def_id` against `TomlCatalog::embedded()`, prints `loaded N
  declarative check(s)`, and passes them to the store/no-store scan paths.
- `ActiveCheck::id` now returns `&str` (runtime-loaded checks have owned ids).
- MCP `validate_dsl_checks` / `run_dsl_checks` perform the same load,
  duplicate-id, and catalog validation, and pass compiled checks to
  `run_scan_with_checks` (see [`11-mcp.md`](11-mcp.md)).

## 6. Limits (roadmap)

- Only `CheckScope::InsertionPoint`; request-scope (headers/JWT) DSL checks are
  future work. Host-scope and multi-request templates are available through the
  separate Nuclei compatibility layer ([`17-nuclei.md`](17-nuclei.md)).
- No request/response variable extraction, conditional chains (`if`/`else`),
  or loops; keep definitions small.
- No YAML-defined passive checks yet.

## 7. Verification

- `vane-dsl` unit tests: parsing, multi-document YAML, 12 validation-rejection
  cases, matcher condition matrix, placeholder expansion, OAST inference,
  insertion-kind/skip filtering, unique markers.
- `crates/vane-audit/tests/e2e_dsl.rs`: runs four DSL checks against a live
  fixture covering response signature match, marker match with metadata
  overrides, phase gating (A3 check absent under light), and an OAST callback
  finding with interactions.
- `crates/vane-cli/tests/ci_mode.rs` (`checks_flag_loads_declarative_yaml`):
  spawns the binary with `--checks`, verifies the finding lands in the JSON
  report.
- Live demo: `examples/dsl-demo/`.
