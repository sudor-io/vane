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
> JavaScript, headless, WHOIS, workflows, or script `flow` features are
> rejected or skipped with clear messages. Run `vane templates check <dir>` to
> see exactly what loads.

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

## Checking a template library

Before scanning with a large template collection, measure what Vane can run:

```sh
vane templates check ~/templates/http --top 20
vane templates check ~/templates/http --json > compat.json
```

The report counts templates that load fully supported, templates that load
but use request keys Vane ignores (for example redirect settings), and
templates that are skipped. It then lists the most common skip reasons and the
most-needed missing capabilities (template features, helper functions,
variables, matcher parts, extractor types). Nothing is sent to any target.

## Loading behavior

### Files and directories

Directories are walked recursively (hidden folders such as `.git` are
skipped), so a whole template library can be passed as one path. When two
templates share an id, the first is kept and the rest are reported as skipped.

- Each `--nuclei-templates <path>` may be a file or a directory.
- Directories load `*.yaml` and `*.yml` files recursively, in sorted order.
- Templates are parsed as YAML; multi-document files separated by `---` are
  accepted.
- Duplicate template `id` values: the lenient directory loader keeps the first
  and skips the rest; explicitly listed files with duplicate ids are rejected.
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

### Which templates run

A few templates send more requests than all others together, because they try
long lists of names. By default:

- Templates tagged for WordPress run only if a page of the site, or
  `/wp-login.php`, shows signs of WordPress.
- Templates that send more than 300 requests run only if a page mentions the
  product named in their tags, or if their tags name no product.
- Templates that send more than 5000 requests do not run.

The scan says how many templates it left out. `--all-templates` runs all of
them. A template file passed by name, instead of in a directory, always runs.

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
- `workflows`

Because only HTTP templates are supported, non-HTTP template types are skipped
when encountered inside directories and rejected when explicitly loaded.

### `flow`

`flow` is supported for block orchestration: `http(N)` (1-based block index)
or `http('id')` (a block's `id`), combined with `&&`, `||`, parentheses, and
`;` sequencing. Evaluation short-circuits, so a gate block that does not match
prevents later blocks from being sent. `http(N)` is true when that block's
matchers matched (for an extractor-only block, when it extracted a value).
Script flows (loops, `set`, `iterate`, `javascript(...)`, `tcp(...)`) are
rejected with a clear message.

### Request-block options

| Key | Behavior |
|---|---|
| `redirects` | Follow redirects on the same host. |
| `host-redirects` | Follow redirects. During a scan, redirects that leave the scan target are not followed. |
| `max-redirects` | Hop limit for either option (default 10, capped at 20). |
| `id` | Block name for `flow` references. |
| `req-condition` | Accepted; numbered per-request fields are always available. |
| `cookie-reuse` | Accepted; the scan's cookie jar always carries cookies between requests. |

Other block keys (for example `unsafe`, `threads`, `max-size`) are accepted
but ignored; `vane templates check` lists them.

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
| `dsl` | `dsl: [...]` | Evaluates safe Nuclei-style DSL expressions to truthy values. The list is combined with `condition` (default `or`). |
| `binary` | `binary: ["504B0304"]` | Hex-encoded byte needle presence in the selected part. Text that is not hex is read as base64. |

Any matcher can set `internal: true`: it still decides whether the block
matched (for `flow` and `matchers-condition`) but never produces a finding on
its own.

### Supported `part` values

| `part` | Region inspected |
|---|---|
| `body` (default) | Response body bytes. |
| `header`, `headers`, `all_headers` | Response head/header region. |
| `all`, `raw` | Full response bytes. |
| `status_code`, `status` | Response status value. |
| `interactsh_protocol`, `interactsh_request`, `interactsh_response` | OAST interaction fields for probes that received callbacks; empty without a callback. |
| `response` | Same as `all`. |
| Any header name in snake case (`content_type`, `location`, `server`, `set_cookie`) | That response header's value. |
| `<part>_<N>` (`body_1`, `header_2`, `location_3`) | The part of the N-th response in this template run. |

### Matcher DSL subset

The DSL matcher supports:

- Boolean operators: `&&`, `||`, `!`.
- Comparisons: `==`, `!=`, `<`, `<=`, `>`, `>=`.
- Arithmetic: `+`, `-`, `*`, `/`, `%`; `+` concatenates when either side is a
  string (`username + ":" + password`).
- Parentheses and string, number, and boolean literals.
- Template variables, payload variables, extractor variables, and response
  fields.
- Supported helper functions: see [Expression helpers](#expression-helpers).

Available response fields in DSL expressions:

- `status_code` — numeric response status.
- `content_length` — response content length.
- `duration` — response duration in milliseconds.
- `body` — response body.
- `header`, `all_headers` — header text.
- `raw`, `all` — raw/full response.
- `interactsh_protocol`, `interactsh_request`, `interactsh_response` — callback
  interaction fields for probes with callbacks.
- Every response header by snake-case name (`content_type`, `server`,
  `location`, `set_cookie`); absent headers read as an empty string.
- Numbered fields of earlier requests in the same run: `status_code_N`,
  `body_N`, `header_N`, `all_headers_N`, `raw_N`, `content_length_N`,
  `duration_N`, and `<header>_N`.
- Any template, payload, `--var`, or named extractor variables.

> **Important:** Unsupported functions and unknown names (for example DNS data
> such as `cname`) fail template validation at load time.
> The DSL subset does not include a ternary operator.

---

## Extractors and expression interpolation

### Extractors

| Type | Fields | Behavior |
|---|---|---|
| `regex` | `regex: [...]`, `group` | First matching regex; `group` defaults to `0` and is validated against the pattern. |
| `kval` | `kval: [content_type, x_app_server]` | Response header values (and cookie values set by the response) by key; `-` and `_` are equivalent. |
| `json` | `json: [".data.token", ".items[].id"]` | `jq`-style paths: `.key`, `["odd key"]`, `[N]`, `[]`, and `|` between paths. Filters and functions are not supported. |
| `dsl` | `dsl: [...]` | Expressions evaluated against the response; non-empty results are extracted. |

Common fields: `name` stores the first value as a variable for later requests
and blocks (`{{name}}`); `part` selects the region (default `body`, `header`
for `kval`); `internal: true` keeps values out of findings.

Templates without any reporting (non-internal) matcher, such as technology
and version detection templates, report a finding whenever a non-internal
extractor produces a value, with the values in the finding detail. In
templates that do have matchers, extractors only feed variables to later
requests, and extracted values are appended to matched findings.

### Payload files

A payload given as a path to a `.txt`, `.csv`, or `.lst` file loads one value
per line. The path must be relative and inside the template library: next to
the template, in a parent folder up to the path you passed, or in the
library's `helpers/` folder. Anything else is rejected, because templates are
third-party content and payloads are sent to the target.

### Runtime variables

Templates that expect user input (`{{username}}`, `{{password}}`,
`{{token}}`) load when the values are supplied:

```sh
vane scan https://app.example.test --preset medium \
  --nuclei-templates ~/templates/http \
  --var username=scanner --var password=change-me
```

`--var` values override a template's own `variables` defaults. The same
option works with `vane templates check`.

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
| `{{randstr_1}}` … `{{randstr_5}}` | Random strings that stay stable for the whole template run. |
| `{{interactsh-url}}` | OAST callback URL for the current probe. |
| `{{interactsh_domain}}` | OAST callback domain for the current probe. |
| `{{interactsh-id}}` | OAST payload identifier for the current probe. |

> **Note:** Unlike upstream Nuclei, where `{{BaseURL}}` includes the scanned
> path, Vane's `{{BaseURL}}` and `{{RootURL}}` are both the origin only. Ported
> templates that rely on `{{BaseURL}}` carrying a path may need adjusting.

### Expression helpers

The following helpers are available in interpolation and DSL expressions:

| Group | Helpers |
|---|---|
| Strings | `to_lower`/`tolower`, `to_upper`/`toupper`, `trim`, `trim_space`, `trim_left`, `trim_right`, `trim_prefix`, `trim_suffix`, `replace`, `replace_regex`, `concat`, `join`, `len`, `substr`, `repeat`, `padding`, `reverse`, `remove_bad_chars`, `to_string` |
| Tests | `contains`, `icontains`, `contains_any`, `contains_all`, `starts_with`, `ends_with`, `equals`, `regex`, `compare_versions` |
| Encoding | `url_encode`, `url_decode`, `base64`, `base64_decode`, `base64_py`, `hex_encode`, `hex_decode`, `html_escape`, `html_unescape` |
| Hashing | `md5`, `sha1`, `sha256`, `sha512`, `mmh3`, `hmac` (`sha1`, `sha256`) |
| Numbers | `to_number`, `dec_to_hex`, `hex_to_dec`, `rand_int` |
| Random and time | `rand_base`, `randstr`, `rand_text_alpha`, `rand_text_alphanumeric`, `rand_text_numeric`, `rand_char`, `unix_time`, `date_time` |

`compare_versions(version, '< 2.0.0', '>= 1.4')` is true when every
constraint holds. Placeholders may be nested (`{{md5({{num}})}}`).

Helper syntax and variable names are validated at load time. Unsupported
helpers (for example `generate_jwt`, `aes_gcm`, `zip`, `wait_for`) fail
validation, and `vane templates check` reports them.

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

Measured with `vane templates check` against the public HTTP template
library: about 88% of web-application templates load fully supported with no
inputs, and about 95% when credentials and tokens are supplied with `--var`.
The remaining gaps:

- **HTTP templates only:** DNS, network, TCP, SSL, WebSocket, file, code,
  JavaScript, headless, WHOIS, and workflow templates are rejected or skipped.
- **No DNS data:** templates that compare DNS records, which includes nearly all
  subdomain-takeover templates, are skipped.
- **Scan target only:** templates cannot send requests to other hosts, so
  templates that query third-party services find nothing. A request line that
  names another URL (an open-proxy test) is sent to the target as written.
- **Script flows:** `flow` supports block calls with `&&`, `||`, parentheses,
  and `;` only; loops, `set`, `iterate`, and protocol calls other than `http`
  are rejected.
- **Extractors and matchers:** XPath extractors and XPath/XML/JQ matchers are
  not supported. JSON extractors support paths only, not `jq` filters or
  functions.
- **Helpers:** JWT generation, encryption (`aes_*`), compression (`zip`),
  `wait_for`, Java gadget generation, and the ternary operator are not
  supported.
- **Ignored block keys:** `unsafe`, `threads`, `max-size`, `race`, and similar
  keys are accepted but have no effect.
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
