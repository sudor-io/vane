# Declarative Check DSL Guide

Vane's native YAML check DSL lets you add custom active checks without
rebuilding or modifying the Vane executable. You can use declarative checks to
validate application-specific response signatures, reflected markers, header
behavior, custom error conditions, and out-of-band callbacks, and to control how
those findings appear in HTML, JSON, SARIF, and MCP output.

This guide provides the complete YAML schema, placeholders, matching behavior,
validation rules, working examples, and troubleshooting.

> **Before you begin:** Confirm your `issue_def_id` selection. Custom checks
> reference a built-in rule ID from the
> [Detection Catalog](03-detection-catalog.md) for baseline metadata, or use
> the generic declarative rule ID `9000001` (shared by every check that uses it)
> and override metadata inline.
> Unknown rule IDs are rejected during loading.

---

## Quick start

### 1. Create a checks directory or YAML file

```text
checks/
└── custom-checks.yaml
```

### 2. Write a check definition

```yaml
id: dsl.sqli-signature
issue_def_id: 1049088
phase: A2
confidence: firm
insertion_kinds: [param_url]
probes:
  - payload: "'"
    detail: "Single quote on '{param}' triggered a database error signature."
    match:
      status: [200]
      body_contains: ["VANE_SQL_SIGNATURE"]
```

### 3. Load the checks into a scan

```sh
vane scan https://app.example.test/ \
  --checks ./checks \
  --out reports/custom-checks \
  --fail-on high
```

`--checks` is repeatable and accepts either a YAML file or a directory:

```sh
vane scan https://app.example.test/ \
  --checks ./checks/base.yaml \
  --checks ./checks/extra-directory/ \
  --out reports/custom-checks
```

When loading succeeds, the CLI prints a progress line such as:

```text
· loaded 1 declarative check(s) from 1 path(s)
```

Checks are validated before scanning and appended to the active check set.
Whether each check runs is then controlled by its `phase` and the selected
preset's enabled phases.

---

## Loading and validation behavior

### Files and directories

- A `--checks` path can be a single YAML file or a directory.
- Directories load all `*.yaml` and `*.yml` files in sorted order.
- A single file may contain multiple YAML documents separated by `---`.
- Multiple `--checks` paths may be combined in one scan.
- Duplicate check IDs across all loaded files and paths are rejected.
- Checks are validated before any target network work begins.

### Pre-scan validation checks

Vane rejects a check definition when it finds any of the following:

| Validation rule | Reason |
|---|---|
| `id` is missing, empty, or does not start with `dsl.` | Ensures custom checks use the reserved declarative namespace. |
| Duplicate `id` across loaded files/paths | Prevents ambiguous findings and execution. |
| `issue_def_id` is `0` or not present in the built-in rule catalog | Guarantees every finding can be rendered with known metadata or resolved overrides. |
| `phase` is a passive phase or an unsupported value | DSL checks are active checks; `phase` must be `A1`–`A5`, `S2`, or `S3`. |
| `scope` is supplied with a value other than `insertion_point` | Only insertion-point-scoped declarative checks are supported. |
| Invalid `severity` or `confidence` value | Values must match the documented enums. |
| Unrecognised insertion kind name in `insertion_kinds` | Use one of the supported kind names listed below. |
| `probes` is missing or empty | A check must contain at least one probe. |
| A probe has an empty or missing `payload` | Every probe needs a payload value. |
| A probe has missing or empty `match` conditions | A probe must define at least one matching condition. |
| Invalid regular expression in `body_regex` | Regex patterns must compile before scanning. |
| `body_contains_marker: true` without `{marker}` in the payload | Marker matching requires the marker placeholder to exist. |
| `match.oast: true` without an `{oast*}` placeholder in the payload | OAST matching requires an OAST callback placeholder. |
| `match.oast: true` combined with response matchers in the same match block | OAST probes use callback presence as their sole match condition. |
| `uses_oast: true` when no probe references an OAST placeholder | Explicit OAST declaration must match probe usage. |
| Unsupported or misspelled YAML fields | Unknown schema fields fail validation instead of being silently ignored. |

> **Tip:** You can validate YAML checks without running a scan by using the MCP
> `validate_dsl_checks` tool with inline `yaml` or file `paths`. See the
> [MCP Server Guide](11-mcp.md).

---

## Complete schema reference

### Top-level check fields

```yaml
id: dsl.example
issue_def_id: 1049088
phase: A2
scope: insertion_point
name: "Custom finding name"
severity: medium
confidence: firm
remediation: "Remediation guidance text."
cwe: ["CWE-89"]
uses_oast: false
insertion_kinds: [param_url, param_body, param_json]
skip_parameters: [csrf, preview]
detail: "Default detail template for findings."
probes:
  - payload: "'"
    detail: "Per-probe detail template."
    match:
      status: [200]
      body_contains: ["syntax error"]
```

| Field | Required | Type / allowed values | Default | Description |
|---|---|---|---|---|
| `id` | Yes | String starting with `dsl.` | — | Unique check identifier. Must start with `dsl.` and be unique across all loaded checks. |
| `issue_def_id` | Yes | Non-zero integer rule ID present in the built-in catalog | — | Base rule metadata for finding name, typical severity, CWE list, remediation, and SARIF rule identity. Use a matching built-in rule ID, or `9000001` (a generic ID shared by all custom checks that use it) with inline overrides. Checks with the same ID share one SARIF rule and can merge findings; see [JSON, SARIF, and MCP output](#json-sarif-and-mcp-output). |
| `phase` | Yes | `A1`, `A2`, `A3`, `A4`, `A5`, `S2`, `S3` | — | Active phase gate. The check runs only when the selected preset enables this phase. |
| `scope` | No | `insertion_point` | `insertion_point` | Execution scope. Only insertion-point scope is supported for YAML DSL checks. |
| `name` | No | String | Base rule name | Overrides the finding name. |
| `severity` | No | `high`, `medium`, `low`, `info` | Base rule typical severity | Overrides finding severity. |
| `confidence` | No | `tentative`, `firm`, `certain` | `firm` (`certain` for OAST callback findings) | Confidence for the check's findings. When set, it is used as is for both response-matched and OAST callback findings. When omitted, response-matched findings are `firm` and OAST callback findings are `certain`. |
| `remediation` | No | String | Base rule remediation | Overrides remediation guidance. |
| `cwe` | No | Array of strings | Base rule CWE list | Replaces the finding CWE list. |
| `uses_oast` | No | Boolean | Inferred `true` when any probe payload uses an OAST placeholder | Declares that the check uses OAST. If set to `true`, at least one probe must reference an OAST placeholder. |
| `insertion_kinds` | No | Array of kind names | All configured kinds | Restricts which derived insertion point kinds this check targets. |
| `skip_parameters` | No | Array of strings | Empty | Excludes parameter names from testing. A name is skipped when it equals an entry (case-insensitive) or ends with `.` plus the entry (nested dot-path names). Unlike the preset-level `skip_parameters`, location-swapped points (`name@kind`) are not matched. |
| `detail` | No | String template | Generated default | Default finding detail when a matching probe does not supply its own `detail`. For OAST callback findings, this is the only detail template used. |
| `probes` | Yes | Array of one or more probe objects | — | Ordered list of payload tests. |

### Supported `insertion_kinds` values

| Kind | Targets |
|---|---|
| `param_url` | URL query parameter values. |
| `param_body` | Form-urlencoded body fields. |
| `param_cookie` | Cookie values. |
| `param_json` | Top-level JSON string and number values. The payload is always inserted as a quoted JSON string, so a number field becomes a string. |
| `header` | Eligible request headers (`User-Agent`, `Referer`, `X-Forwarded-For` when present). |
| `entire_body` | Complete request body. |
| `url_path_filename` | Final segment of the request path. |

Location-swapped points and nested points inherit the underlying kind of the
location they target. Their parameter names include the documented `@` suffix or
dot-path notation.

Only these seven kinds are derived from requests. Validation also accepts a few
other kind names, but Vane never produces insertion points of those kinds, so
they never match.

### Probe fields

| Field | Required | Description |
|---|---|---|
| `payload` | Yes | Value inserted into the selected insertion point. Must be non-empty. May contain a placeholder such as `{marker}` or `{oast}`. |
| `detail` | No | Per-probe detail template for response-matched findings, overriding both `detail` at the check level and the default generated detail. Ignored for OAST callback findings, which use only the check-level `detail`. |
| `match` | Yes | One or more matcher conditions. All configured condition categories are ANDed. |

### Match conditions

| Condition | Type | Semantics |
|---|---|---|
| `status` | Array of integers | Matches when the response status equals any listed code. |
| `body_contains` | Array of strings | Every listed substring must appear in the response body. |
| `body_contains_any` | Array of strings | At least one listed substring must appear in the response body. |
| `body_not_contains` | Array of strings | None of the listed substrings may appear in the response body. |
| `body_regex` | Array of regex strings | At least one regex must match the response body. Patterns must compile before scanning. |
| `body_contains_marker` | Boolean | Requires the response body to contain the probe's `{marker}` canary. Only valid when the probe payload includes `{marker}`. |
| `header_contains` | Map of header name → array of strings | For each configured header, the response must contain that header and its value must contain at least one listed substring. |
| `oast` | Boolean | When `true`, the probe is considered matched when an out-of-band callback arrives for the minted payload. Must be used with an `{oast*}` placeholder and as the sole matcher condition in that probe. |

All configured condition categories are combined with logical AND. For example,
a match with `status: [200]` and `body_contains: ["error"]` requires both a
`200` status and the substring `error` in the body.

Substring and regex matching are case-sensitive. Use regex constructs such as
`(?i)` when case-insensitive matching is required.

### Detailed check behavior

- **Probe order:** Probes run in the order listed in YAML.
- **Stop on first match:** For a given parameter, the first probe whose match
  succeeds reports one finding and stops further probes for that parameter.
- **Filtering:** `insertion_kinds` restricts eligible positions; `skip_parameters`
  removes matching parameter names before probing.
- **JSON handling:** For JSON insertion points (string or number values), Vane
  inserts the payload as a quoted, escaped JSON string so the modified request
  remains valid JSON. A number field therefore becomes a string.
- **Other positions:** URL, form, cookie, header, body, and path positions are
  spliced into the request appropriately for that location.
- **OAST behavior:** All OAST probes for a parameter can share the callback wait
  window. A callback produces a finding with callback interactions attached; its
  confidence is `certain` unless the check sets `confidence`. For custom OAST
  checks, ensure the active preset enables OAST (for example `medium`,
  `intrusive`, or `deep`, or a custom TOML profile with
  `[oast] enabled = true`). A custom `--checks` YAML check does not automatically
  turn on the OAST listener for a preset such as `light` that has OAST disabled.

---

## Payload placeholders

| Placeholder | Expansion |
|---|---|
| `{marker}` | A fresh unique canary value generated for the probe send (for example a `vaneDsl...` identifier). |
| `{original}` | The original value of the insertion point, as UTF-8 text. For `param_json` string values this includes the surrounding JSON quotes. |
| `{oast}` / `{oast_url}` | The minted OAST HTTP callback URL. By default this is the listener form `http://host:port/<id>`; with `advertised_host` set it is `http://<id>.<zone>:<port>/`. |
| `{oast_domain}` | The minted OAST DNS hostname in the form `<id>.<zone>`. |
| `{oast_authority}` | The `host:port` authority for callback payloads, useful in shell or network expressions. |

> **Note:** Placeholder names are case-sensitive. `{marker}` can be combined with
> additional text in a payload, for example `vane-{marker}-context`. Every probe
> send receives its own fresh marker value.

### Detail template placeholders

Finding detail templates support:

| Placeholder | Replaced with |
|---|---|
| `{id}` | The declarative check ID. |
| `{param}` | The affected parameter name. |
| `{payload}` | The payload value sent for the matching probe. |
| `{marker}` | The probe's unique marker value. |
| `{status}` | The matched response status code (`0` for OAST callback findings). |

When no custom detail is configured:

- Response-matched findings use a generated description of the form:
  `Declarative check '<id>' matched on parameter '<param>' with payload '<payload>' (status N).`
- OAST callback findings use a generated description naming the check ID,
  parameter, and callback protocols. If the check-level `detail` is set, it is
  used instead (a probe's own `detail` is ignored for callback findings) and the
  callback protocol list is appended to it.

---

## Working examples

### Example 1: Multiple checks in one YAML file

```yaml
# SQL error signature check on URL parameters only.
id: dsl.sqli-signature
issue_def_id: 1049088
phase: A2
confidence: firm
insertion_kinds: [param_url]
probes:
  - payload: "'"
    detail: "Single quote on '{param}' triggered a database error signature."
    match:
      status: [200]
      body_contains: ["VANE_SQL_SIGNATURE"]

---
# Custom reflected marker check using generic rule metadata and inline overrides.
id: dsl.marker-echo
issue_def_id: 9000001
phase: A2
confidence: firm
name: "Reflected marker (declarative)"
severity: medium
cwe: ["CWE-74"]
remediation: "Escape or reject reflected marker input."
skip_parameters: [q, endpoint]
probes:
  - payload: "{marker}"
    match:
      body_contains_marker: true

---
# OAST callback check.
id: dsl.ssrf-callback
issue_def_id: 3146256
phase: A2
confidence: certain
insertion_kinds: [param_url]
skip_parameters: [q, token]
detail: "Callback received for parameter '{param}' from the injected URL."
probes:
  - payload: "{oast}"
    match:
      oast: true
```

### Example 2: Regex and header response check

```yaml
id: dsl.server-error-regex
issue_def_id: 9000001
phase: A2
name: "Application debug error disclosure (custom)"
severity: medium
confidence: firm
remediation: "Disable detailed error responses in production and log correlation IDs instead."
cwe: ["CWE-209"]
detail: "Payload '{payload}' on '{param}' produced a debug stack marker (status {status})."
insertion_kinds: [param_url, param_body, param_json, header]
skip_parameters: [csrf_token]
probes:
  - payload: "vane-probe-{marker}"
    match:
      body_regex:
        - "(?i)stack\\s+trace"
        - "(?i)debug\\s+mode\\s+enabled"
      body_not_contains:
        - "Request blocked"
      header_contains:
        Server: ["debug", "development"]
```

### Example 3: OAST-only check with a dedicated rule identity

```yaml
id: dsl.callback-probe
issue_def_id: 9000001
phase: A3
name: "Server-side callback to injected input (custom)"
severity: high
confidence: certain
remediation: "Validate and restrict server-side URL and hostname resolution for user-controlled input."
cwe: ["CWE-918"]
uses_oast: true
insertion_kinds: [param_url, param_json, header]
skip_parameters: [csrf, lang]
detail: "Target contacted the generated callback address for parameter '{param}'."
probes:
  - payload: "{oast_url}"
    match:
      oast: true
```

> **Important:** Example 3 uses `phase: A3`, so it runs only under `medium` or
> higher (or a custom preset enabling `A3`). Ensure the selected preset also
> enables OAST.

### Example 4: Loading multiple paths

```sh
vane scan https://app.example.test/ \
  --preset medium \
  --checks ./checks/base.yaml \
  --checks ./checks/team-specific/ \
  --out reports/custom-medium
```

---

## Findings, metadata, and report mapping

### Finding construction

Each finding created by a declarative check is anchored to:

- The base request URL.
- The affected insertion-point parameter name.
- Evidence containing the baseline exchange and the matching probe exchange (or
  callback interactions for OAST hits).

### Metadata precedence

1. Start from the rule metadata selected by `issue_def_id` in the built-in
   catalog.
2. Override `name`, `severity`, `remediation`, and `cwe` when those fields are
   provided in the YAML check.
3. Use `confidence` when it is set, for both response-matched and OAST callback
   findings. When it is omitted, response-matched findings are `firm` and OAST
   callback findings are `certain`.
4. For response-matched findings, use per-probe `detail` if present, otherwise
   check-level `detail`, otherwise the generated default detail. For OAST
   callback findings, use check-level `detail` (with the callback list appended)
   or the generated default; per-probe `detail` is not used.

### JSON, SARIF, and MCP output

- **JSON reports** use the finding's effective name, severity, confidence, URL,
  parameter, detail, CWE list, evidence count, and OAST rows.
- **HTML reports** include the effective metadata, remediation guidance,
  evidence exchanges, and callback details.
- **SARIF** creates one rule per `issue_def_id`. All findings with the same ID
  share that SARIF rule, whose name and metadata come from the first such
  finding. `9000001` is a generic ID shared by every custom check that uses it,
  so those checks all appear under one SARIF rule. Findings are also
  consolidated by ID, URL, and parameter, so two checks with the same ID that
  hit the same parameter merge into one finding. Give each custom check its own
  `issue_def_id` when its findings and SARIF rule must stay separate.
- **MCP** findings expose the same fields; `validate_dsl_checks` reports each
  check's `id`, `issue_def_id`, base issue name, `phase`, and `uses_oast` flag.

---

## Phase gating and scan profiles

YAML checks follow the same phase gates as built-in active checks:

| Check `phase` | Runs when |
|---|---|
| `A1` or `A2` | A preset enables light active phases (`light`, `ci`, `medium`, `intrusive`, `deep`) or a custom profile sets the corresponding selection flag. |
| `A3` or `A4` | A preset enables medium active phases (`medium`, `intrusive`, `deep`) or a custom profile enables `medium_active = true`. |
| `A5` | A preset enables intrusive active phases (`intrusive`, `deep`) or a custom profile sets `intrusive_active = true`. Only use in authorized environments. |
| `S2` or `S3` | Medium or higher profiles enable these extension/second-order phases. |

If a loaded check's phase is disabled, the check is loaded but does not execute.
Use `vane phases <preset>` to confirm enabled phases, and choose a higher
profile when a custom check is not running.

---

## Operational best practices

- **Use narrow insertion kinds.** Restricting `insertion_kinds` to the exact
  locations your check expects reduces noise and scan time.
- **Skip CSRF and destructive parameters.** Add `csrf_token`, logout, delete,
  payment, or workflow-confirmation parameters to `skip_parameters` unless the
  test specifically requires them.
- **Prefer unique markers and specific matchers.** Use `{marker}` with
  `body_contains_marker` when verifying reflection or storage, and combine status
  and body conditions to avoid reporting generic error pages.
- **Keep regexes anchored and bounded.** Use precise patterns and avoid
  excessively broad expressions that match every page or every error response.
- **Validate patterns before CI runs.** Test YAML checks with
  `validate_dsl_checks` or a harmless test target before deploying to shared
  pipelines.
- **Use OAST only with reachable network paths.** Confirm the target can resolve
  and contact the callback listener before relying on OAST-based custom checks.
- **Keep check files under version control.** Store checks in a dedicated
  repository directory, review changes like code, and avoid embedding secrets in
  payloads or detail templates.
- **Prefer one finding per issue type.** Reuse an appropriate built-in rule ID
  when the check represents that vulnerability class; use `9000001` with clear
  overrides for organization-specific checks. Checks that share an ID (including
  `9000001`) share a SARIF rule and merge findings on the same parameter, so use
  a distinct ID for each check you need reported separately.

---

## Troubleshooting declarative checks

| Symptom | Likely cause | Resolution |
|---|---|---|
| YAML parse or validation error before scan starts | Indentation error, missing `---` between documents, misspelled field, unsupported option value, missing required field, invalid regex, duplicate check ID, or unknown `issue_def_id`. | Review the error message and the validation table above. Validate with MCP `validate_dsl_checks` or run a scan with a small target to confirm loading. |
| `unknown issue_def_id` error | `issue_def_id` does not match any public rule ID in the catalog. | Use a rule ID from the [Detection Catalog](03-detection-catalog.md), or use `9000001` with inline metadata overrides. |
| Check loads (`loaded N declarative check(s)`) but produces no findings | Its phase is not enabled by the selected preset, the target has no matching insertion kind, `skip_parameters` excluded the parameter, the match conditions are too strict, or the application is not vulnerable. | Confirm preset phases with `vane phases <preset>`. Inspect derived positions with `vane fuzz --list-positions` if helpful. Review status/body matcher conditions and case sensitivity. |
| Check never targets a parameter | Parameter is skipped, kind not in `insertion_kinds`, request content type not supported for that kind (for example JSON body requires a JSON content type), or derived points exceeded `max_per_request`. | Adjust `insertion_kinds`/`skip_parameters`, raise `max_per_request` carefully, or target the parameter via a raw request workflow. |
| OAST check using `match: { oast: true }` produces no finding | OAST is disabled in the preset, target cannot reach the listener, payload does not use an OAST placeholder, or matcher block combines OAST with response matchers. | Enable OAST via `medium`/custom preset, use `{oast}`/`{oast_url}`/`{oast_domain}` placeholder, and make `oast: true` the only matcher condition in that probe. See [Out-of-Band Testing Guide](06-oast.md). |
| JSON body probes cause application parse errors | Payload contains unescaped JSON syntax or the app's JSON parser rejects the resulting document for another reason. | Vane automatically quotes/escapes payloads for JSON insertion points. Verify the request has a JSON content type and that the payload is intended as a JSON string value, not a raw JSON object. |
| Findings consolidate with built-in or other custom checks | Same `issue_def_id`, URL, and parameter produce one consolidated finding. | Review combined evidence; use a different base rule ID and metadata when separate reporting is intentionally required. |
| Header-based check does not test headers you expected | Only `User-Agent`, `Referer`, and `X-Forwarded-For` headers are derived as header insertion points when present, and the header must exist on the request. | Ensure the discovered request contains the header, or use a raw request/fuzzer workflow for custom header testing. |
| `body_regex` does not match even though the pattern looks correct | YAML double-quoted backslashes are interpreted as escapes; matching is case-sensitive. | Use single-quoted YAML strings or escape backslashes properly (for example `'(?i)stack\s+trace'` with attention to YAML escaping rules), and test regex patterns carefully. |
| Duplicate IDs or load failure from directory | Multiple files contain the same `id`, or a file extension is not `.yaml`/`.yml`. | Ensure IDs are unique across all loaded paths and files use supported extensions. |
| Detail text shows placeholders literally | Placeholder name is unsupported or misspelled, or was used in a field that does not expand templates. | Use documented detail placeholders (`{id}`, `{param}`, `{payload}`, `{marker}`, `{status}`) and payload placeholders (`{marker}`, `{original}`, OAST placeholders). |
| MCP validation fails while CLI works or vice versa | Same validation rules apply; inline YAML passed through JSON may have escaping differences, or file paths may differ on the MCP server host. | Validate the exact YAML content and paths visible to each process. See [MCP Server Guide](11-mcp.md). |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current DSL limitations

- **Insertion-point scope only:** YAML DSL checks operate on derived insertion
  points. Request-scoped checks (for example custom JWT or whole-response
  logic), host-scoped checks, and multi-request sequences are not supported
  through the native DSL; Nuclei HTTP template compatibility offers some
  multi-block and extractor capabilities.
- **No passive checks:** Passive custom checks are not defined in YAML.
- **No variable extraction or control flow:** The native DSL does not provide
  response variable extraction, conditional chains (`if`/`else`), loops, or
  request chaining. Keep checks focused and deterministic.
- **No proc script runtime:** Payloads are literal strings with the documented
  placeholders; arbitrary scripting or payload generation is not available.
- **No persistent check state:** Checks do not persist custom state between
  probes beyond the documented marker and OAST correlation behavior.
- **OAST enablement is separate:** Loading an OAST-using check does not by
  itself enable the OAST listener for a preset where OAST is disabled.
- **Rule ID sharing:** Declarative checks must use a rule ID from the built-in
  catalog. Checks with the same `issue_def_id`, including the generic `9000001`,
  share one SARIF rule and merge findings on the same URL and parameter. Give
  each check its own `issue_def_id` when it needs a distinct rule identity.

---

## Related documentation

- [Detection Catalog](03-detection-catalog.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [MCP Server Guide](11-mcp.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Nuclei Template Compatibility](17-nuclei.md)
- [Troubleshooting Guide](23-troubleshooting.md)
