# Nuclei HTTP Template Compatibility Guide

Vane supports a documented subset of ProjectDiscovery **Nuclei HTTP templates**
in addition to its native YAML check DSL. You can load Nuclei templates
alongside built-in checks and native Vane custom checks, run them through
Vane's transport, phase gating, OAST listener, consolidation, and reports, and
use the same presets and security controls as any other assessment.

This guide explains how to load templates, which Nuclei features are supported,
how placeholders, matchers, extractors, and `interactsh` OAST work, how findings
map to Vane reports, and how to troubleshoot template validation or execution.

> **Scope:** Only HTTP templates within the documented compatibility subset are
> supported. Templates using DNS, TCP, network, SSL, WebSocket, file, code,
> JavaScript, headless, WHOIS, workflows, or flow features are rejected or
> skipped with clear messages.

---

## Quick start

### Run a scan with a Nuclei template directory

```sh
vane scan https://app.example.test/ \
  --preset medium \
  --nuclei-templates ./nuclei-templates/ \
  --out reports/nuclei-scan
```

`--nuclei-templates` is repeatable and accepts a YAML file or a directory of
`*.yaml`/`*.yml` files. The CLI reports loaded templates and skip reasons:

```text
· loaded 3 Nuclei template(s) from 1 path(s)
```

### Mix native Vane checks and Nuclei templates

```sh
vane scan https://app.example.test/ \
  --checks ./vane-checks/ \
  --nuclei-templates ./nuclei-templates/ \
  --out reports/combined-checks
```

Native Vane YAML checks and Nuclei templates coexist in the same scan. Both
follow the selected preset's enabled phases.

### Override the phase gate for loaded templates

```sh
vane scan https://app.example.test/ \
  --preset medium \
  --nuclei-templates ./nuclei-templates/ \
  --nuclei-phase A3 \
  --out reports/nuclei-a3
```

`--nuclei-phase` overrides every loaded template's phase gate. Accepted values
are `A1`, `A2`, `A3`, `A4`, `A5`, `S2`, and `S3`.

### Run the local demo

The repository includes three example templates—a signature check, a sequential
token-extraction flow, and an OAST callback check—along with a local target and
preset:

```sh
# Terminal 1: start the demo target
python3 examples/nuclei-demo/target.py 18098

# Terminal 2: scan with the template directory
vane scan http://127.0.0.1:18098/ \
  --preset examples/nuclei-demo/preset.toml \
  --nuclei-templates examples/nuclei-demo/templates \
  --out /tmp/nuclei-report \
  --fail-on high
```

The scan reports findings from all three templates, including the OAST
interaction attached to the callback template's finding.

---

## Loading behavior

### Files and directories

- Each `--nuclei-templates <path>` may be a file or a directory.
- Directories load `*.yaml` and `*.yml` files in sorted order.
- Templates are parsed as YAML; multi-document files separated by `---` are
  accepted.
- Duplicate template `id` values across loaded files are rejected.
- The CLI prints skip reasons to standard error for templates in a directory
  that cannot be loaded. Explicitly supplied invalid files fail loading with an
  error rather than being skipped.
- Template metadata and placeholders are validated at load time. Unsupported
  protocols/features, invalid matcher or extractor types, unknown helper
  functions, unknown variables, and malformed payload combinations fail
  validation.

> **Note:** A directory containing some unsupported templates can still load
> its compatible templates under the CLI's lenient directory loader; review the
> skip messages and remove or replace unsupported templates so coverage is not
> silently reduced.

### Template phase gating

Each loaded template is assigned a Vane phase:

1. `--nuclei-phase <phase>` applies to **every** loaded template when provided.
2. Otherwise, a template's optional `x-vane-phase` value is used.
3. If neither is present, the template defaults to phase `A2`.

Templates run only when the selected preset enables their phase. For example:

- `A2` runs under `light`, `ci`, `medium`, `intrusive`, and `deep`.
- `A3`/`A4` require `medium` or higher.
- `A5` requires `intrusive` or `deep` and must only be used where authorized.

Use `vane phases <preset>` to confirm enabled phases, and avoid using
`--nuclei-phase` to bypass tier safety unless you intentionally want every
loaded template to run at that phase.

---

## Supported template structure

### Top-level keys

| Key | Support | Behavior |
|---|---|---|
| `id` | Required | Non-empty template identifier without whitespace. Duplicate IDs across loaded templates are rejected. |
| `info` | Required | Finding metadata from `info.name` (fallback: template ID), `info.severity`, `info.description`, `info.remediation`, and `info.classification.cwe-id`. |
| `variables` | Supported | Map of scalar template variables resolved with the same `{{...}}` interpolation and helper functions as request strings. |
| `http` / `requests` | Required | One or more HTTP request blocks. At least one HTTP request block must be present, and the template must define at least one matcher across its blocks; otherwise it is rejected with `has no matchers`. |
| `x-vane-phase` | Optional | Phase gate for the template: `A1`–`A5`, `S2`, or `S3`. Defaults to `A2`. |
| `info.reference`, `info.tags`, unknown benign fields | Accepted for compatibility | Accepted without error but not rendered in finding metadata in this release. |

### Unsupported top-level protocols and features

The following top-level keys are rejected with a clear error:

- `dns`, `network`, `tcp`, `ssl`, `websocket`
- `file`, `code`, `javascript`, `headless`, `whois`
- `workflows`, `flow`

Because only HTTP templates are supported, non-HTTP template types are skipped
when encountered inside directories and rejected when explicitly loaded.

### Severity and metadata mapping

| Nuclei `info.severity` | Vane finding severity |
|---|---|
| `critical`, `high` | `high` |
| `medium` | `medium` |
| `low` | `low` |
| Any other value (`info`, `unknown`, etc.) | `info` |

- **Finding name:** `info.name`, or the template `id` when `info.name` is absent.
- **Confidence:** `firm`.
- **Detail:** `info.description` plus a reference to the template ID in the form
  `(Nuclei template '<id>')`.
- **Remediation:** `info.remediation` when provided; otherwise a generic
  template remediation fallback.
- **CWE:** From `info.classification.cwe-id`, accepting a scalar or list; numeric
  identifiers are normalized to `CWE-<number>` form.
- **Rule identity:** Each loaded template receives a deterministic rule identity
  derived from its template `id`; collisions across loaded templates are
  rejected. The identity is used consistently in JSON reports, SARIF rules, and
  finding consolidation. See the [Detection Catalog](03-detection-catalog.md) for
  rule metadata behavior.

---

## HTTP request blocks

Each template's `http` (or `requests`) list contains one or more request blocks.
Blocks run sequentially, and variables extracted in earlier blocks are
available to later requests and blocks.

### Supported block fields

| Field | Behavior |
|---|---|
| `method` | HTTP method; defaults to `GET`. |
| `path` | Scalar or list of request path expressions. Combine with `{{BaseURL}}`/`{{RootURL}}` and other placeholders. At least one `path` or `raw` entry is required. |
| `raw` | Scalar or list of raw HTTP/1.1 request strings. Raw requests are normalized to CRLF framing and use the raw request line's method and target. At least one `path` or `raw` entry is required. |
| `headers` | Map of scalar header values. |
| `body` | Request body string. |
| `payloads` | Map of payload set name to list of scalar values. Used with attack modes and `{{name}}` placeholders. |
| `attack` | Payload combination strategy: `batteringram`, `pitchfork`, or `clusterbomb`. Defaults to `batteringram` for one payload set and `clusterbomb` for multiple sets. |
| `matchers` | Matcher definitions evaluated per probe response. |
| `matchers-condition` | How matcher results combine: `or` (default) or `and`. |
| `extractors` | Regex extractor definitions that capture values for later blocks. |
| `stop-at-first-match` | Stop evaluating matchers and reporting findings for further probes in that request block after the first match. All probes in the block are still sent. |

Other request-block keys (for example `cookie-reuse`, `req-condition`,
`redirects`, `max-redirects`, or `race`) are silently ignored rather than
rejected. A template that uses them loads without error but may behave
differently than intended; review such templates before running them.

### Path and raw request behavior

- **`path` requests:** Placeholders such as `{{BaseURL}}`, `{{RootURL}}`, and
  other documented built-ins are interpolated into an origin-form request
  target. If the path resolves to an absolute URL, only its path and query are
  used and the request stays bound to the scan target origin. `Host` and
  `Content-Length` headers are added when the template does not provide them.
- **`raw` requests:** Raw HTTP/1.1 request text is normalized to CRLF framing
  and sent using its request line verb/target. Requests remain routed through
  the scan target's transport and origin scope.
- **Transport controls:** All probes go through Vane's shared request path, so
  throttling, timeouts, redirect policy, TLS settings, proxy routing, rewrite
  rules, and session behavior follow the active scan configuration. Templates
  cannot change the destination origin beyond the scan target.

### Payloads and attack modes

A `payloads` map defines named lists, for example:

```yaml
payloads:
  user:
    - admin
    - guest
  pass:
    - password
    - admin
attack: pitchfork
```

| Attack | Behavior |
|---|---|
| `batteringram` | Uses one payload set, iterating each value through all payload placeholders together. |
| `pitchfork` | Iterates multiple payload sets in lockstep to the shortest set length. |
| `clusterbomb` | Evaluates the Cartesian product of multiple payload sets. |

For `clusterbomb`, Vane enforces a safety cap of 10,000 payload combinations
per template block; plans exceeding the cap fail validation rather than sending excessive traffic.
When `attack` is omitted, one payload set defaults to `batteringram` and
multiple sets default to `clusterbomb`.

---

## Matchers

Matchers are evaluated for each probe response. `matchers-condition` combines
the results of all configured matchers with logical OR (default) or AND.

Each matcher supports:

| Field | Description |
|---|---|
| Type-specific value | Matcher type data such as `status`, `words`, `regex`, `dsl`, etc. |
| `condition` | How multiple values inside this matcher combine: `or` (default) or `and`. |
| `negative` | Inverts the final result of the matcher. |
| `part` | Which response region to inspect. Defaults to `body`. |

### Supported matcher types

| Type | Fields | Behavior |
|---|---|---|
| `status` | `status: [200, 500]` | Matches when the response status code is in the list. |
| `size` | `size: [123]` | Matches when the response body byte length is in the list. |
| `word` | `words: [...]`, optional `case-insensitive` | Substring match in the selected part. Placeholders in words are interpolated at match time. |
| `regex` | `regex: [...]` | Regular expression match in the selected part. Placeholders in patterns are interpolated at match time. |
| `dsl` | `dsl: [...]` | Evaluates safe Nuclei-style DSL expressions to truthy values. |
| `binary` | `binary: [base64...]` | Base64-decoded byte needle presence in the selected part. |

### Supported `part` values

| `part` | Region inspected |
|---|---|
| `body` (default) | Response body bytes. |
| `header`, `headers`, `all_headers` | Response head/header region. |
| `all`, `raw` | Full response bytes. |
| `status_code`, `status` | Response status value. |
| `interactsh_protocol`, `interactsh_request`, `interactsh_response` | OAST interaction fields for probes that received callbacks; empty without a callback. |

### Matcher DSL subset

The DSL matcher supports:

- Boolean operators: `&&`, `||`, `!`.
- Comparisons: `==`, `!=`, `<`, `<=`, `>`, `>=`.
- Parentheses and string, number, and boolean literals.
- Template variables, payload variables, extractor variables, and response
  fields.
- Supported helper functions: `contains`, `icontains`, `contains_any`,
  `contains_all`, `starts_with`, `ends_with`, `equals`, `regex`, `len`,
  `to_lower`, `to_upper`, `trim`, `concat`, `replace`, `url_encode`, `base64`,
  `base64_decode`, `sha256`, `hex_encode`, `rand_base`, `randstr`, `rand_int`,
  `unix_time`, and `to_number`.

Available response fields in DSL expressions:

- `status_code` — numeric response status.
- `content_length` — response content length.
- `duration` — response duration in milliseconds.
- `body` — response body.
- `header`, `all_headers` — header text.
- `raw`, `all` — raw/full response.
- `interactsh_protocol`, `interactsh_request`, `interactsh_response` — callback
  interaction fields for probes with callbacks.
- Any template, payload, or named extractor variables.

> **Important:** Unknown variables/fields and unsupported functions fail
> template validation at load time. The DSL subset does not include a ternary
> operator or arithmetic operators.

---

## Extractors and expression interpolation

### Regex extractors

Only `type: regex` extractors are supported.

| Extractor field | Behavior |
|---|---|
| `name` | Variable name that receives the captured value. Optional; unnamed extractors are ignored. |
| `part` | Region to search; defaults to `body`. |
| `regex` | List of regular expressions. |
| `group` | Capture group index; defaults to `0`. Validated against the static number of capture groups in the regex. |

The first matching regex stores its capture group into the named variable. That
variable is then available to subsequent requests and blocks through
`{{name}}` interpolation.

### Built-in placeholders

`{{...}}` placeholders are validated at load time and interpolated at request
time from built-ins, template variables, payload combinations, named extractor
results, and OAST values.

Built-in placeholders include:

| Placeholder | Meaning |
|---|---|
| `{{BaseURL}}` | Target origin (`scheme://host[:port]`), without the scanned path. |
| `{{RootURL}}` | Target origin (`scheme://host[:port]`); same value as `{{BaseURL}}`. |
| `{{Hostname}}` | Target host, with `:port` when the URL has a non-default port. |
| `{{Host}}` | Bare target host, without port. |
| `{{Port}}` | Target port. |
| `{{Scheme}}` | Target URL scheme. |
| `{{Path}}` | Request path. |
| `{{File}}` | File component where applicable. |
| `{{unix_time}}` | Current Unix timestamp. |
| `{{randstr}}` | Random string value. |
| `{{interactsh-url}}` | OAST callback URL for the current probe. |
| `{{interactsh_domain}}` | OAST callback domain for the current probe. |
| `{{interactsh-id}}` | OAST payload identifier for the current probe. |

> **Note:** Unlike upstream Nuclei, where `{{BaseURL}}` includes the scanned
> path, Vane's `{{BaseURL}}` and `{{RootURL}}` are both the origin only. Ported
> templates that rely on `{{BaseURL}}` carrying a path may need adjusting.

### Expression helpers

The following helpers are available in interpolation expressions:

`rand_base`, `randstr`, `rand_int`, `url_encode`, `base64`, `base64_decode`,
`sha256`, `hex_encode`, `to_lower`, `to_upper`, `trim`, `replace`, `concat`,
`len`, `unix_time`, `contains`, `icontains`, `contains_any`, `contains_all`,
`starts_with`, `ends_with`, `equals`, `regex`, and `to_number`.

Helper syntax and variable names are validated at load time. Expressions use
the documented subset only; unsupported helper functions, variables, or
arbitrary scripting fail validation.

---

## OAST and `interactsh` integration

When a request block uses any `interactsh` placeholder or matcher field in its
paths, raw requests, headers, body, template variables, payload values, or
matcher definitions, Vane treats that block as OAST-enabled.

For each request probe in an OAST-enabled block:

1. Vane generates a fresh OAST payload for that probe.
2. Placeholders `{{interactsh-url}}`, `{{interactsh_domain}}`, and
   `{{interactsh-id}}` resolve to the probe's callback values.
3. After the block's probes complete, Vane waits once—up to `[oast] wait_ms`—for
   callbacks to any generated payload IDs.
4. Matched interactions are attached to the finding. Matchers or DSL expressions
   that use `interactsh_protocol`, `interactsh_request`, or
   `interactsh_response` parts or fields evaluate against these callback
   interactions.

When the CLI loads a Nuclei template that requires OAST and the selected preset
has OAST disabled, the CLI automatically enables the scan's OAST listener and
prints:

```text
· OAST listener enabled for Nuclei interactsh placeholders
```

> **Important:** Auto-enabling starts the listener using the active preset's
> `[oast]` settings. For remote targets, still configure `advertised_host`,
> listener binds, callback DNS, and firewall access as described in the
> [Out-of-Band Testing Guide](06-oast.md).

---

## Findings, scope, and report mapping

- **Execution scope:** Each loaded Nuclei template runs as a Host-scope check:
  once per discovered scheme, host, and port authority, not once per page.
- **Finding location:** The finding URL is the probe URL. For raw requests whose
  target cannot be parsed normally, Vane falls back to the target origin.
- **Parameter:** Nuclei template findings do not carry a parameter name
  (`parameter` is `null` / absent).
- **Evidence:** Findings include the matched request/response exchange and any
  OAST callback interactions.
- **Consolidation:** Findings are consolidated by template rule identity, URL,
  and parameter like other findings. `stop-at-first-match` also limits duplicate
  findings in a block; it does not reduce the probes sent.
- **Phases:** Template phase follows `--nuclei-phase`, `x-vane-phase`, or the
  default `A2`; phase gating applies before sending probes.
- **Reports:** Findings appear in HTML, JSON, and SARIF output with the template
  finding name, severity mapping, detail, remediation, CWE metadata, and
  evidence details.

---

## Practical template examples

### Basic matcher template

```yaml
id: example-sqli-signature
info:
  name: Example SQL error signature
  severity: high
  description: Detects a SQL error signature in a parameter response.
  remediation: Use parameterized queries and suppress database error details.
  classification:
    cwe-id: CWE-89
variables:
  marker: vane-nuclei-marker
http:
  - method: GET
    path:
      - "{{BaseURL}}/?search={{marker}}"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words:
          - "{{marker}}"
        part: body
```

### Sequential regex extractor template

```yaml
id: example-token-replay
info:
  name: Extracted token accepted
  severity: medium
http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    extractors:
      - type: regex
        name: csrf
        part: body
        group: 1
        regex:
          - 'name="csrf" value="([^"]+)"'
  - method: POST
    path:
      - "{{BaseURL}}/verify"
    headers:
      Content-Type: application/x-www-form-urlencoded
    body: "csrf={{csrf}}"
    matchers:
      - type: status
        status: [200]
```

### OAST callback template

```yaml
id: example-interactsh-callback
info:
  name: Target fetched callback URL
  severity: high
  description: Confirms the target requested an injected callback URL.
  remediation: Restrict server-side URL fetching to approved destinations.
  classification:
    cwe-id: CWE-918
http:
  - method: GET
    path:
      - "{{BaseURL}}/?url={{interactsh-url}}"
    matchers:
      - type: dsl
        dsl:
          - "contains(interactsh_protocol, 'http')"
```

> **Tip:** Use `--nuclei-phase A3` or `x-vane-phase: A3` when you want a
> template to run only on medium or higher profiles. Do not rely on phase
> overrides to run templates that require OAST or intrusive authorization unless
> the target environment is approved for that activity.

---

## Troubleshooting Nuclei templates

| Symptom | Likely cause | Resolution |
|---|---|---|
| `loaded 0 Nuclei template(s)` | Every `.yaml`/`.yml` file in the given directory was skipped (unsupported feature, YAML parse failure, or invalid template). | Check standard error skip messages for file paths and reasons. Verify YAML syntax and supported HTTP template structure. |
| Scan stops with `no .yaml/.yml Nuclei templates in …`, a duplicate ID error, or an explicit file error | The directory has no `.yaml`/`.yml` files, two templates share an `id`, or an explicitly named template file is invalid. These are hard errors, not skips. | Check the path and extensions, make IDs unique, or fix the named file. |
| Template file skipped inside a directory | Unsupported protocol/top-level feature, unsupported matcher/extractor type, invalid placeholder/function, malformed payload configuration, or broken YAML. | Review skip message. Remove/replace unsupported template or convert to supported HTTP syntax. Explicitly invoking a bad file fails the scan. |
| Duplicate template ID error | Two loaded files define the same `id`. | Ensure every template ID is unique across all loaded files and directories. |
| Template loaded but never produces a finding | Phase disabled by selected preset, request path/payload does not match target, matchers too strict/negative, matcher condition wrong, extractor variable missing, or target is not vulnerable. | Confirm phases with `vane phases <preset>`, check whether `x-vane-phase` or `--nuclei-phase` moved the template above the enabled phases, and validate matcher logic on a known test response. |
| Matchers that worked in another tool behave differently | Matcher DSL subset lacks unsupported operators/functions, variables are unknown/failed validation, condition/part semantics differ, or regex/word matching case sensitivity differs. | Use only documented matcher types, parts, fields, and helper functions. Check `condition`, `negative`, and `case-insensitive` settings. Unknown functions/variables fail validation. |
| Extractor variables empty in later blocks | Extractor regex did not match, `group` invalid for the pattern, unnamed extractor, wrong `part`, or blocks not executed in sequence/stopped early. | Verify `name`, `group`, regex pattern, and response body/part. Remember first matching regex stores the value for subsequent blocks. |
| `interactsh` template has no callback finding | Target cannot reach callback listener, OAST addressing is loopback for a remote target, matcher conditions on `interactsh_protocol`/DSL fields are not satisfied, or callback arrived after the wait window. | Review listener startup/skip messages, configure `[oast] advertised_host`/binds/DNS/firewall, increase `wait_ms`, and verify callback matcher conditions. See [Out-of-Band Testing Guide](06-oast.md). |
| Raw request template behaves unexpectedly | Request not using CRLF after normalization expectations, missing Host/Content-Length, absolute target stripped to path/query, or template attempts to change destination origin. | Follow raw HTTP/1.1 structure, include needed headers, and keep requests bound to scan target origin. Use path-based requests where possible. |
| Redirect responses instead of final page | Template probes observe the first response and do not follow redirects by default; template redirect controls are unsupported. | Model target paths directly or design matchers against the observed redirect response; scan-level redirect policy behavior follows the active stack context. |
| Unsupported feature error: `flow`, `dns`, `headless`, etc. | Template uses a top-level protocol or feature outside the supported HTTP subset. | Rewrite the template using supported sequential blocks, variables, extractors, and matchers; see limitations below. |
| Template using `cookie-reuse`, `req-condition`, `redirects`, `race`, etc. behaves unexpectedly | These request-block keys are silently ignored, not rejected. | Remove the keys and rework the template logic with supported features; see limitations below. |
| Findings lack template `info.reference` or `info.tags` | These fields are accepted for compatibility but not currently rendered in finding metadata. | Include important context in `info.name`, `info.description`, or `info.remediation`, or attach documentation outside the report. |
| MCP agent cannot load Nuclei templates | Current MCP tools expose native YAML DSL checks only; Nuclei template loading is available through CLI `--nuclei-templates`. | Run Nuclei scans through CLI and use MCP for tasks/DSL workflows, or port simple checks to native YAML DSL. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current Nuclei compatibility limitations

- **HTTP templates only:** DNS, network, TCP, SSL, WebSocket, file, code,
  JavaScript, headless, WHOIS, workflows, and flow templates are rejected or
  skipped.
- **No request chaining `flow`:** Templates using top-level `flow` request
  orchestration are rejected; sequential HTTP blocks with extractors are
  supported.
- **Unsupported request-block keys are ignored:** Keys such as `req-condition`,
  `cookie-reuse`, `redirects`, `max-redirects`, and `race` are silently ignored,
  not rejected, so a template using them may behave differently than intended.
- **No `req-condition` expression language:** Advanced cross-request condition
  expressions are not supported.
- **No `cookie-reuse` session handling:** Reusing cookies between template
  requests is not implemented; scan-level sessions can still provide session
  cookies to probes.
- **Redirect controls not supported:** Template-level redirect following and
  max-redirect settings are not available; probes observe the first response in
  the active scan context.
- **No `race` or self-contained templates:** Concurrency race features and
  self-contained template packaging are not supported.
- **Regex extractors only:** JSON, key-value, XPath, DSL, and other extractor
  types are not supported.
- **Subset matcher types:** Status, size, word, regex, DSL, and binary matchers
  are supported; XPath, XML, JQ, and other matcher types are not.
- **Limited expression language:** Template helpers and DSL expressions cover
  the documented subset only; no ternary operator, arithmetic, or arbitrary
  JavaScript/Go template execution is available.
- **Limited metadata rendering:** `info.reference` and `info.tags` are accepted
  but not displayed in finding metadata.
- **Late OAST callbacks:** Callbacks arriving after the block wait window may be
  correlated with reduced template detail; choose appropriate `wait_ms` and
  verify callback timing.
- **No MCP Nuclei tools:** The MCP server currently exposes native YAML DSL
  validation/execution only; Nuclei templates are available through the CLI.

---

## Related documentation

- [Declarative Check DSL](10-dsl.md)
- [Detection Catalog](03-detection-catalog.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Check Coverage and Tuning Guide](16-check-corpus.md)
- [Troubleshooting Guide](23-troubleshooting.md)
