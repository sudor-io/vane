# Rewrite Rules Guide

Vane can apply ordered request and response match/replace rules inside its
normal transport path. Rewrite rules let you inject test-only headers, normalize
environment-specific values, adjust request or response bodies, or modify
headers and bodies for assessment workflows without building a separate proxy
or scripting layer.

This guide explains where rewrite rules run, the TOML schema, ordering and
matching behavior, practical examples, security considerations, and
troubleshooting.

> **Important:** Rewrite rules can change what is sent to the target and what
> Vane sees in responses. Rules affect redirects, cookies, checks, evidence, and
> reports. Test rules with `vane send` on a non-production target before using
> them in a full scan or pipeline.

---

## Quick start

### 1. Create a rule file

CLI rule files use top-level `[[rules]]` tables:

```toml
# rules.toml
[[rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Assessment-Job: staging"
regex = true
enabled = true
```

### 2. Apply rules to `vane send`

```sh
vane send request.txt \
  --url http://127.0.0.1:18300/ \
  --rewrite ./rules.toml
```

### 3. Apply rules to a scan

```sh
vane scan https://staging.example.test/ \
  --rewrite ./rules.toml \
  --out reports/rewrite-demo
```

### 4. Apply rules to fuzzing

```sh
vane fuzz request.txt \
  --url https://staging.example.test/ \
  --rewrite ./rules.toml \
  --position param_url:q \
  --payload hello \
  --match-status 200
```

`--rewrite` is repeatable on `scan`, `send`, and `fuzz`. Rule files are loaded
and validated before any network traffic starts.

---

## Configuration and rule schema

### Where rules come from

Rewrite rules can be supplied in two ways:

1. **Preset rules** — a `[rewrite]` section with `[[rewrite.rules]]` entries in
   a custom TOML preset file.
2. **CLI rule files** — TOML files passed with `--rewrite <PATH>`, each
   containing one or more top-level `[[rules]]` tables.

Ordering:

- Rules from the selected preset run first, in the order they appear.
- Then each `--rewrite` file is applied in command-line order.
- Within each file, rules run from top to bottom.
- Rules of the opposite direction (`response` vs `request`) are ignored for a
  given message.

### Rule fields

| Field | Type | Default | Behavior |
|---|---|---|---|
| `direction` | `"request"` or `"response"` | `"request"` | Chooses whether the rule rewrites outbound requests or incoming responses. |
| `part` | `"headers"`, `"body"`, or `"all"` | `"all"` | Region of the message the rule operates on. |
| `pattern` | String | Required | Rust-compatible regular expression by default, or a literal byte substring when `regex = false`. Empty patterns are rejected. |
| `replacement` | String | `""` | Text replacing each match. Empty replacement deletes matched text. Regex mode expands captures such as `$1` or `${name}`. |
| `regex` | Boolean | `true` | When `true`, `pattern` is a regular expression with capture expansion; when `false`, literal non-overlapping byte-substring replacement is used with no capture expansion. |
| `enabled` | Boolean | `true` | When `false`, the rule is ignored and is not applied or regex-validated. |

`match` and `replace` are accepted as TOML aliases for `pattern` and
`replacement`, but `pattern` and `replacement` are the recommended canonical
keys.

### Preset configuration example

```toml
# rewrite-preset.toml
[selection]
passive = true
light_active = true

[[rewrite.rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Assessment-Job: staging"
regex = true
enabled = true
```

### CLI rule file example

```toml
# request-and-response-rules.toml
[[rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Rewrite-Demo: enabled"

[[rules]]
direction = "response"
part = "headers"
pattern = '(?mi)^x-demo-response: [^\r\n]*'
replacement = 'x-demo-response: rewritten'

[[rules]]
direction = "response"
part = "body"
pattern = "RAW_BODY_MARKER"
replacement = "REWRITTEN_BODY_MARKER"
regex = false
```

> **Tip:** Use double-quoted TOML basic strings for replacements containing
> escape sequences such as `\r\n`. Single-quoted TOML literal strings preserve
> backslashes literally, which is useful for regex patterns and literal
> replacements.

### Validation behavior

Vane validates rules before scanning or sending:

- Missing or unparseable `--rewrite` file.
- A rule file with no `[[rules]]` entries.
- Empty `pattern` values.
- Invalid regular expression syntax for enabled rules.
- Invalid field types or unknown values.

Errors identify the file or rule position and explain the failure. Invalid
patterns are reported as `rewrite rule #N`, where `N` counts all rules in the
resolved preset followed by all `--rewrite` files (disabled rules included); the
message does not name the file the rule came from. Disabled
rules (`enabled = false`) are skipped and do not fail validation for an invalid
pattern. Validation fails before target traffic is sent or reports are written.

> **Note:** In preset files, a `[rewrite]` section merges as documented in the
> [Architecture and Configuration Guide](02-architecture.md). A non-empty preset
> rule list replaces the base rule list; CLI `--rewrite` files append after the
> resolved preset's rules.

---

## Rule matching regions

### `part = "headers"`

Applies to the first line of the message (request line or response status line),
all header lines, and the blank line preceding the body. It does not include
body bytes.

What this means in practice:

- **Request messages:** Raw request header text before the transport builds the
  outbound exchange. The request line and header lines are CRLF-terminated in
  the raw message.
- **Response messages:** Normalized response status line and header lines.
  Header names are lowercased in the normalized response, and HTTP/2 headers are
  represented in HTTP/1.1-style line form.

### `part = "body"`

Applies only to the message body bytes. Use this for JSON/text replacement,
marker substitution, or payload-body modifications.

### `part = "all"`

Applies to the entire message bytes—request/status line, headers, blank line,
and body. This is the default when `part` is omitted.

---

## How rewriting works at each stage

### Request rewriting

- Request rules run before the request is sent on the wire, including before
  proxy routing, TLS, and HTTP/2 framing decisions.
- The rewritten request is what is sent to the target and recorded as request
  evidence.
- Request rules apply across direct connections, forward-proxied HTTP,
  `CONNECT`-tunneled HTTPS, HTTP/1.1, dual HTTP/2, h2c, and fuzz requests.
- **Cookies and proxy credentials:** The session cookie jar and configured proxy
  credentials are applied after request rules, just as for requests without
  rules. A cookie jar session remains authoritative for cookie names it manages.
- **Request-line/target rewrites:** Changing the request line target changes the
  outbound request target sent on the connection. Routing follows the rewritten
  target: rewriting it to an absolute URL (for example
  `GET http://other.example.test/ HTTP/1.1`) sends the request to that host and
  port. The original request URL is still used for redirect resolution and
  cookie scoping.
- **Host routing:** A path-only target is sent to the host and port of the
  request URL. A rule that changes a `Host` header does not move the connection to a different backend; supply the desired
  hostname in the target URL when virtual-host testing is required.
- **Body framing:** Body rewrites receive updated request framing automatically
  (a fresh `Content-Length`). `Host`, `Content-Length`, `Connection`, and
  `Transfer-Encoding` are transport-owned and are not taken from raw rewritten
  header lines.
- **Transport-owned headers:** Rules can add or modify application headers, but
  transport framing headers remain controlled by the HTTP transport.
- **Login/re-auth exchanges:** Requests sent during session login and
  re-authentication pass through the same request-rule path when configured.

### Response rewriting

- Response rules run on the normalized response—status line, header lines, and
  body—before redirect processing, cookie-jar storage, traffic logging, check
  evaluation, evidence handling, and CLI output generation.
- This timing means:
  - Rewriting a `Location` header influences redirect resolution and whether
    redirects are followed.
  - Rewriting a `Set-Cookie` header feeds the session cookie jar.
  - Rewritten headers and bodies are what passive and active checks inspect,
    what appears in report evidence, and what `vane send` prints.
  - Login/re-authentication responses also pass through response rules.
- **Header casing:** Normalized response headers are lowercased (for example
  `location:`, `x-demo-response:`). Use case-insensitive regex patterns such as
  `(?mi)` when matching response header names.
- **Content-Length updates:** When a response body rewrite changes the body
  length and the response has a `Content-Length` header, Vane updates existing
  `Content-Length` header lines in place to the new body length. If the response
  had no `Content-Length` header, Vane does not add one.

### Header line endings and regex anchors

Header lines in `part = "headers"` regions are CRLF-terminated. Patterns that
match a complete header line should avoid anchoring to a bare `$` without
accounting for `\r\n`, or should match the line content up to the line ending:

```toml
pattern = '(?mi)^x-powered-by: [^\r\n]*'
replacement = 'x-powered-by: hidden'
```

This pattern preserves surrounding CRLF framing while replacing the header
value.

### Proxy interaction

Request rules run before proxy routing, so forwarded HTTP and `CONNECT`-tunneled
HTTPS/h2c traffic carry the rewritten request (raw framing probes bypass rewrite
rules; see below); response rules see the
response returned through either path. Proxy `CONNECT` handshake bytes are not
rewritten by user rules. See the [HTTP Proxy Guide](20-proxy.md).

### Responses over HTTP/2

Response rewrite rules operate on Vane's normalized response representation
rather than raw HTTP/2 wire bytes. Header names are lowercased, and HTTP/2
headers are represented in HTTP/1.1-style line form. HTTP/2 wire framing itself
is not preserved or rewritten byte-for-byte.

### Raw framing probes

The intrusive framing probes used by `A5` smuggling and client-side desync
checks bypass request/response rewrite rules so their malformed HTTP/1.1 bytes
remain exact. If request rewrite rules are active, raw framing probes still send
their original bytes unchanged.

---

## Practical examples

### Add a static authorization or assessment header

```toml
[[rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nAuthorization: Bearer assessment-only-token\r\nX-Assessment-Job: weekly"
regex = true
enabled = true
```

This injects headers following the `Host` line in raw requests. For login or
authenticated scanning, ensure the injected value is appropriate for the
environment and protect rule files containing credentials.

### Normalize an environment-specific header on responses

```toml
[[rules]]
direction = "response"
part = "headers"
pattern = '(?mi)^x-powered-by: [^\r\n]*'
replacement = "x-powered-by: removed"
enabled = true
```

Header names in normalized responses are lowercase; the `(?mi)` flags make the
pattern case-insensitive.

### Rewrite a response body unconditionally with literal matching

```toml
[[rules]]
direction = "response"
part = "body"
pattern = "staging.internal.example"
replacement = "public.example.test"
regex = false
enabled = true
```

Literal replacement avoids regex escaping issues for domains, file paths, and
binary-ish markers. Existing `Content-Length` response headers are updated if the
body length changes.

### Rewrite a JSON request body field with regex capture

```toml
[[rules]]
direction = "request"
part = "body"
pattern = '"role"\s*:\s*"viewer"'
replacement = '"role":"admin"'
regex = true
enabled = true
```

Use request-body rewrites when testing authorization or role handling behavior
with a controlled test environment. Keep target scope and test account
permissions aligned with your authorization.

### Disable a rule without deleting it

```toml
[[rules]]
direction = "request"
part = "body"
pattern = "temporary-old-value"
replacement = "temporary-new-value"
regex = false
enabled = false
```

Disabled rules are ignored entirely and are not applied during validation or
request/response processing.

### Combine preset rules and a CLI rule file

Rules in the selected preset run first, followed by rules in the CLI file:

```sh
vane scan https://staging.example.test/ \
  --preset ./preset-with-rewrite.toml \
  --rewrite ./job-specific-rules.toml \
  --out reports/combined-rewrites
```

Use this pattern for stable baseline rules in a preset and short-lived
environment/job adjustments in CLI files. Remember that rules run sequentially,
so a later rule can match text produced by an earlier replacement.

### Test rules with `vane send` before scanning

```sh
vane send request.txt \
  --url http://127.0.0.1:18300/ \
  --rewrite ./rules.toml
```

Confirm response status, headers, and body preview show the expected rewritten
behavior before using the rules in a multi-page scan. For example rules that
inject an access header to unlock a gated page, verify the response contains the
unlocked marker before scanning.

---

## Best practices

- **Test with a single request first.** Use `vane send` to confirm header/body
  replacements, capture expansion, and line-ending behavior.
- **Use case-insensitive header patterns.** Normalized response headers are
  lowercase, and request header casing can vary between raw files and outgoing
  requests; `(?mi)` avoids brittle matches.
- **Prefer literal replacement for opaque values.** Set `regex = false` for
  markers, domains, file paths, and binary content unless capture expansion is
  needed.
- **Scope rules tightly.** Every enabled rule runs against every matching
  request or response in the scan. There are no per-URL, method, or status
  predicates; use separate presets/rule files for different targets or
  environments.
- **Keep rules small and predictable.** Avoid broad patterns that match common
  substrings across all headers or bodies; review rule order when combining
  multiple files.
- **Protect credential-bearing rules.** Rules that inject `Authorization`,
  API keys, or session values should live in protected files or be generated
  from a secret store, not committed to source control.
- **Understand the effect on findings.** Response rewrites change the responses
  checks evaluate and evidence reports include. Do not rewrite away security
  headers or response behaviors during an assessment unless testing a specific
  scenario, and document rule usage alongside scan results.
- **Be careful with body encodings.** Rewrites operate on raw bytes as
  exchanged. Compressed or binary response bodies may not match text patterns
  and could be corrupted if rewritten without decompression handling; configure
  the target or test harness appropriately.
- **Do not use `Host` header rules for routing.** Supply the correct hostname
  in the target URL for virtual-host routing; transport-owned headers are
  managed by the HTTP layer.
- **Avoid accidental duplicate rules.** Preset rules and CLI rules are both
  applied; if the same rule appears in both, it may run twice.
- **Remember raw probes bypass rewriting.** Use rewrite rules for normal scan,
  send, and fuzz traffic, not to normalize smuggling/desync raw framing probes.

---

## Troubleshooting rewrite rules

| Symptom | Likely cause | Resolution |
|---|---|---|
| Missing, unparseable, or empty rule file error before network work | File path wrong, TOML syntax error, or CLI rule file has no top-level `[[rules]]` entries. | Verify the path and TOML syntax. CLI files use `[[rules]]` tables; preset files use `[[rewrite.rules]]` inside `[rewrite]`. Ensure at least one rule is present. |
| Invalid regular expression or empty pattern error | Enabled rule has invalid regex syntax or an empty pattern. | Fix or escape the regex, use `regex = false` for literal text, or disable the rule with `enabled = false` if it should be skipped. |
| Rule appears to have no effect | Wrong `direction` (default is `request`), wrong `part` (default is `all`), pattern does not match actual bytes, case sensitivity, disabled rule, or later rule reverses earlier change. | Verify direction/part, test with `vane send`, use `(?mi)` for headers, inspect rule order, and check `enabled = true`. |
| Response header rule does not match | Response header names are lowercased in normalized responses; pattern expected original casing or includes wrong line ending handling. | Use a case-insensitive pattern such as `(?mi)^x-header-name: [^\r\n]*` and replace only line content or include CRLF correctly. |
| TOML replacement inserts literal `\r\n` or loses backslashes | Used single-quoted literal string or over-escaped double-quoted string. | Use double-quoted TOML basic strings for real `\r\n`/escape sequences; use single-quoted strings only for literal backslashes. |
| Rewriting `Host` header does not change target or virtual host | Destination host/port routing is controlled by the target URL; transport-owned headers are managed by the HTTP layer. | Put the desired hostname in the target URL (`--url` or scan URL). Use rewrite rules for application headers, not routing. |
| Request body rewrite causes unexpected framing or rejected request | Body rewrite changed size/content; transport re-frames requests, but malformed content or content-type mismatch can still cause rejection. | Check rewritten body validity, `Content-Type`, and target expectations. Use `vane send` to inspect. Avoid rewriting transport framing headers. |
| Response body rewrite corrupts a compressed response | Rewrites operate on raw bytes; compressed body was rewritten without decompression. | Test against an uncompressed endpoint, adjust request headers so the target returns uncompressed content where supported, or rewrite headers instead of compressed bytes. |
| Existing `Content-Length` does not match rewritten response body | Response had no `Content-Length` header (for example chunked/close-delimited): Vane updates existing `Content-Length` headers but does not add missing ones. | Use a response with `Content-Length` or ensure consumer handles framing correctly. Do not rely on rewrite to invent missing length headers. |
| Rewritten `Location` not followed or `Set-Cookie` not applied | Response rules run before redirect and cookie handling; check whether rewrite actually matched normalized lowercase headers and whether redirect policy/session configuration is appropriate. | Test with `vane send` and inspect normalized headers. Ensure `(?mi)` pattern matches and target follows redirects/session as configured. |
| Rules apply during `vane send` test but not during scan (or vice versa) | Preset contains different `[rewrite]` rules, CLI `--rewrite` file not passed to the scan, or rule matched different message content/shape. | Confirm same rule file and preset configuration across commands. Both preset and CLI rules apply in order during a scan. |
| Same replacement happens twice | Rule appears in both preset `[[rewrite.rules]]` and a `--rewrite` file (or duplicate rule in list), and both run sequentially. | Remove duplicate rules or disable one copy. Review effective preset rules. |
| Raw framing probe evidence shows original bytes despite active rules | `A5` raw probes intentionally bypass rewrite rules to preserve exact framing. | Expected behavior. Use normal traffic/`vane send` to test rule behavior. |
| HTTP/2 response rewrites differ from HTTP/1.1 | Response rules operate on normalized response representation; HTTP/2 headers are represented in HTTP/1.1-style form and wire framing is not byte-preserved. | Compare normalized header/body behavior, use case-insensitive patterns, and test with `--http1` to isolate protocol differences if needed. |
| MCP scan ignores CLI-style rewrite flags | MCP tasks do not expose `--rewrite`; transport rules come from the preset TOML. | Add `[[rewrite.rules]]` under `[rewrite]` in the preset used by `vane mcp` or passed to a tool call. |
| Rule file with disabled invalid regex fails unexpectedly | Disabled rules are skipped; error is likely from an enabled rule. | Check all enabled rules; rule error context identifies the offending position. Keep `enabled = false` for drafts. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current rewrite limitations

- **No conditional rule predicates:** Rules have no URL, method, status-code,
  content-type, or host conditions. Every enabled rule of the matching direction
  applies to every message through the transport unless its pattern fails to
  match.
- **Scan-global configuration:** `[rewrite]`/`--rewrite` applies to the whole
  scan, send, or fuzz invocation; there is no per-request scripted rewrite
  engine.
- **No dedicated header add/remove DSL:** Header changes are performed via
  pattern/replacement on the headers region. Transport-owned headers and request
  framing remain controlled by the HTTP layer.
- **No decompression pipeline:** Body rewrites operate on raw bytes as
  exchanged. Compressed response bodies should not be rewritten as plain text
  without accounting for compression.
- **Normalized response representation:** Response rewrites operate on
  normalized messages (lowercased header names, flattened HTTP/2-style header
  lines), not original wire bytes. HTTP/2 framing is not byte-preserved.
- **Raw framing probe bypass:** Raw probes for `A5` framing checks do not use
  rewrite rules, preserving exact raw HTTP/1.1 bytes.
- **Proxy handshake not rewritten:** User rules do not rewrite the configured
  proxy's `CONNECT` handshake.
- **Malformed rewrite responsibility:** Rules that inject raw framing bytes or
  invalid header line endings are the rule author's responsibility and may
  produce invalid or unexpected requests.
- **No per-rule hit/report output:** Vane does not print a rule-by-rule rewrite
  log to scan output; use `vane send` and report evidence to confirm rewritten
  requests/responses.

---

## Related documentation

- [Architecture and Configuration Guide](02-architecture.md)
- [HTTP Proxy Guide](20-proxy.md)
- [HTTP/2 and h2c Guide](19-http2.md)
- [Active Scanning Guide](05-active-audit.md)
- [Troubleshooting Guide](23-troubleshooting.md)
