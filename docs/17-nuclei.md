# Nuclei HTTP Template Compatibility — As-Built (Phase 5f)

Vane keeps its native declarative YAML format (`vane-dsl`, `--checks`, see
[`10-dsl.md`](10-dsl.md)) and adds a compatibility layer for common
ProjectDiscovery **Nuclei HTTP templates**. Each template compiles into an
`ActiveCheck` in `vane-dsl::nuclei` and runs through the same scoped HTTP/OAST
paths, phase gates, throttling, consolidation, and report renderers as native
checks.

```sh
vane scan $TARGET --nuclei-templates ./templates/ --nuclei-templates extra.yaml
vane scan $TARGET --nuclei-templates ./templates/ --nuclei-phase A2
# native Vane YAML and Nuclei templates can be mixed in one scan
vane scan $TARGET --checks ./vane-checks/ --nuclei-templates ./nuclei-templates/
```

`--nuclei-templates` is repeatable and accepts a YAML file or a directory of
`*.yaml` / `*.yml` files (sorted). `--nuclei-phase` overrides every loaded
template's Vane phase gate (`A1|A2|A3|A4|A5|S2|S3`). The CLI prints
`loaded N Nuclei template(s)` and per-file skip reasons on stderr.

## 1. Supported template subset

Templates are single YAML documents (multi-document files with `---` are also
accepted). Supported top-level keys:

| Key | Behavior |
|---|---|
| `id` | Required non-empty template id without whitespace. Duplicate ids across loaded files are rejected. |
| `info` | `name` (fallback: id), `severity` (`critical`/`high` → High, `medium`, `low`, everything else Info), `description`, `remediation`, `classification.cwe-id` (scalar or list; numeric ids normalized to `CWE-N`). |
| `variables` | Map of scalar template variables, resolved with the same `{{...}}` interpolation/helpers as request strings. |
| `http` / `requests` | One or more HTTP request blocks (required; HTTP templates only). |
| `x-vane-phase` | Optional Vane active phase gate (`A1`–`A5`, `S2`, `S3`; default `A2`). |

Top-level non-HTTP protocol/feature keys (`dns`, `network`, `tcp`, `ssl`,
`websocket`, `file`, `code`, `javascript`, `headless`, `whois`, `workflows`,
`flow`) are rejected with a clear error. For an explicit file or directory
loaded strictly (library API), any unsupported template fails the load; the
CLI uses the lenient loader, which skips unsupported/broken files inside
directories with a warning on stderr while still failing on explicit bad files
and duplicate ids.

Each HTTP block supports:

- `method` (default `GET`) and `path` (scalar or list), or `raw` (raw HTTP/1.1
  request string or list of strings). At least one `path` or `raw` is required.
  `path` requests interpolate `{{BaseURL}}`/`{{RootURL}}` etc. into an
  origin-form target; absolute target URLs are reduced to path+query and stay
  bound to the scanned target origin. `path` requests add a `Host` header and
  `Content-Length` (for a body) when the template does not provide one. Raw
  requests are normalized to CRLF framing and use the raw request line's
  verb/target.
- `headers` (map of scalar header values) and `body` (string).
- `payloads` (map of name → list of scalar values) plus `attack`:
  - `batteringram`: one payload set, each value used alone;
  - `pitchfork`: multiple sets zipped to the shortest set;
  - `clusterbomb`: cartesian product (safety cap: 10,000 combinations).
  When `attack` is omitted, one payload set defaults to `batteringram` and
  multiple sets default to `clusterbomb`.
- `matchers` + `matchers-condition` (default `or`), see §2.
- `extractors` (regex extractors, see §3).
- `stop-at-first-match`: stop checking further probes in that block after the
  first matching finding.

Nuclei blocks run sequentially, so variables extracted in earlier blocks are
available to later requests/blocks. Unsupported matcher/extractor types and
unknown placeholders fail validation at load time. `info.reference`,
`info.tags`, and unknown benign fields are accepted for compatibility but are
not rendered in findings yet.

## 2. Matchers

Matchers are evaluated per probe response. `matchers-condition` combines
matcher results (`or` default, or `and`). Each matcher has an optional
`condition` (`or` default / `and` across its values), `negative` (invert the
whole matcher), `part`, and type:

| Type | Fields | Behavior |
|---|---|---|
| `status` | `status: [200, 500]` | Response status is in the list. |
| `size` | `size: [123]` | Response body byte length is in the list. |
| `word` | `words: [...]`, `case-insensitive` | Substring match in the selected part; placeholders in words interpolate at match time. |
| `regex` | `regex: [...]` | Rust-regex match in the selected part; placeholders in patterns interpolate at match time. |
| `dsl` | `dsl: [...]` | Safe Nuclei matcher DSL expressions evaluated to truthy. |
| `binary` | `binary: [base64...]` | Base64-decoded byte needle presence in the selected part. |

Supported `part` values: `body` (default), `header`/`headers`/`all_headers`
(response head), `all`/`raw` (full response bytes), `status_code`/`status`,
and the OAST parts `interactsh_protocol`, `interactsh_request`,
`interactsh_response`.

### Matcher DSL subset

Boolean operators `&&`, `||`, `!`; comparisons `==`, `!=`, `<`, `<=`, `>`,
`>=`; parentheses; string/number/boolean literals; template/extracted/payload
variables; and these functions: `contains`, `icontains`, `contains_any`,
`contains_all`, `starts_with`, `ends_with`, `equals`, `regex`, `len`,
`to_lower`, `to_upper`, `trim`, `concat`, `replace`, `url_encode`, `base64`,
`base64_decode`, `sha256`, `hex_encode`, `rand_base`, `randstr`, `rand_int`,
`unix_time`, `to_number`. Available response fields:

- `status_code`, `content_length`, `duration` (milliseconds)
- `body`, `header`, `all_headers`, `raw`, `all`
- `interactsh_protocol`, `interactsh_request`, `interactsh_response`
  (derived from the probe's OAST interactions; empty without a callback)
- template variables, payload variables, and named extractor variables

Unknown variables/fields and unsupported functions are rejected at template
load. There is no ternary operator or arithmetic in this DSL subset.

## 3. Extractors and expression interpolation

Only `type: regex` extractors are supported. Fields: optional `name` (unnamed
extractors are ignored), `part` (default `body`), `regex` list, `group`
(default `0`, validated against static capture groups). The first regex that
matches stores its capture group into the named variable for subsequent
requests and blocks.

`{{...}}` placeholders are validated at load time and interpolated at request
time from built-ins plus template `variables`, payload combinations, named
extractor results, and OAST values:

- Built-ins: `BaseURL`, `RootURL`, `Hostname`, `Host`, `Port`, `Scheme`,
  `Path`, `File`, `unix_time`, `randstr`, `interactsh-url`,
  `interactsh_domain`, `interactsh-id`.
- Helpers: `rand_base`, `randstr`, `rand_int`, `url_encode`, `base64`,
  `base64_decode`, `sha256`, `hex_encode`, `to_lower`, `to_upper`, `trim`,
  `replace`, `concat`, `len`, `unix_time`, `contains`, `icontains`,
  `contains_any`, `contains_all`, `starts_with`, `ends_with`, `equals`,
  `regex`, `to_number`.

## 4. OAST / `interactsh` integration

A block is marked as using OAST when any of its paths, raw requests, headers,
body, template variables, payload values, or matchers mentions `interactsh`.
For each request probe in such a block Vane mints a fresh OAST payload and
exposes `{{interactsh-url}}`, `{{interactsh_domain}}`, and
`{{interactsh-id}}`; after the block's probes complete it waits once (up to
`[oast] wait_ms`) for callbacks to any minted payload id, attaching matched
interactions to the finding. Matchers with `interactsh_protocol` /
`interactsh_request` / `interactsh_response` parts or DSL fields evaluate
against those interactions. Templates using OAST are inert when no OAST
listener is available; the CLI auto-enables `[oast] enabled` when a loaded
Nuclei template needs it.

## 5. Findings, phases, and scope

- **Synthetic issue ids**: Vane keeps Nuclei templates separate from its
  built-in catalog without schema changes by deriving a deterministic id in a
  reserved namespace:
  `0x4E00_0000 | (fnv1a32(template_id) & 0x00FF_FFFF)`.
  Id collisions across loaded templates are rejected. The id is used for JSON
  reporting, SARIF rules, consolidation/fingerprinting, and OAST payload
  binding.
- **Metadata**: finding name = `info.name` (or template id); severity per
  §1 (Critical maps to High); confidence `Firm`; detail = `info.description`
  plus `(Nuclei template '<id>')`; remediation = `info.remediation` or a
  generic template guidance fallback; CWE set from `info.classification.cwe-id`.
- **Evidence**: each finding carries the matched request/response exchange
  and any OAST interactions; URL is the probe URL (or origin fallback if a raw
  target cannot parse), parameter is `None`.
- **Scope/gating**: each template is a Host-scope `ActiveCheck` (runs once per
  discovered scheme/host/port) with default phase `A2`; `x-vane-phase` or
  `--nuclei-phase` adjusts gating. Probes go through `AuditHttp`/the scoped
  HTTP stack, so throttling, timeouts, redirect policy, and the traffic path
  are shared with native checks.

## 6. Library API

```rust
use vane_dsl::nuclei::{
    load_nuclei_templates,              // YAML string -> Vec<NucleiCheck>
    load_nuclei_templates_path,         // strict file/dir loader
    load_nuclei_templates_paths,        // strict multiple paths, duplicate check
    load_nuclei_templates_lenient,      // CLI-style dir skip report
    parse_active_phase,
};

let checks = load_nuclei_templates_path(std::path::Path::new("templates/"))?;
let check = checks.into_iter().next().unwrap().with_phase(vane_core::Phase::A2);
// pass Box::new(check) as an extra ActiveCheck into
// vane_audit::run_scan_with_checks(...)
```

`NucleiLoadReport { checks, skipped: Vec<(PathBuf, String)> }` is returned by
the lenient loader. `NucleiCheck` exposes `template_id()`, `template_name()`,
and `with_phase(...)`; it implements `ActiveCheck` (`id`, `phase`, `scope`,
`issue_def_id`, `uses_oast`, `run`).

## 7. Limits (documented non-goals for now)

- HTTP templates only; DNS/network/TCP/TLS/file/code/headless templates and
  top-level workflows/flow are rejected (skipped inside directories by the CLI
  lenient loader).
- No request chaining `flow`, `req-condition` expression language, `cookie-reuse`
  session handling between template requests, redirect-following controls
  (`redirects`/`max-redirects`), `race`, or template `self-contained` features.
  The scan stack observes the first response (`RedirectPolicy::AuditOnlyFirst`).
- Extractors are regex-only (no JSON/kval/xpath/dsl extractors); matcher
  types are status/size/word/regex/dsl/binary (no xpath, xml, jq, etc.).
- Template helper/DSL expressions cover the documented subset only (no
  ternary, arithmetic, or arbitrary JavaScript/Go templates).
- Late OAST callbacks arriving after the block wait window are correlated by
  the runner as generic synthetic-id findings because synthetic template ids
  are outside the built-in catalog; callbacks inside the wait window receive
  the full template metadata.
- MCP tools currently expose native `--checks` DSL validation/execution only;
  Nuclei templates are available through the CLI and library APIs.

## 8. Verification

- `vane-dsl` unit tests: template parsing/validation, unsupported protocol/
  matcher/extractor rejection, payload attack combinations and cap, phase
  extension/override, YAML multi-document handling, strict vs lenient directory
  loading and duplicate ids, request building and response matcher helpers,
  expression interpolation/helpers, and DSL operator/function/wildcard checks.
- `crates/vane-audit/tests/e2e_nuclei.rs` (4 tests against a live fixture):
  variables + payloads + AND matchers; raw requests + helper interpolation +
  multi-block regex extractor chain; `interactsh` OAST callback + phase gating;
  native Vane YAML DSL and Nuclei templates coexisting in one scan.
- `crates/vane-cli/tests/nuclei_cli.rs` (3 tests spawning the binary):
  directory loading with skip reporting and `--nuclei-phase` override,
  synthetic-id/metadata assertions in JSON + SARIF, `--checks` + Nuclei
  coexistence, and explicit invalid-template/invalid-phase errors.
- Live demo: `examples/nuclei-demo/` (SQL signature template, multi-block token
  extraction template, and OAST interactsh template). Full workspace: 226 tests
  green, `cargo fmt --all`, clippy `-D warnings`, release build ok.
