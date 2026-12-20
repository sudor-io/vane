# Fuzzing Guide

`vane fuzz` is Vane's payload-driven request fuzzer. It reads a raw HTTP request
from a file, derives insertion positions inside that request, sends controlled
payload combinations through Vane's shared transport controls, and reports
response outcomes using configurable match rules.

Use the fuzzer when you need repeatable manual testing beyond built-in scan
checks—for example, validating an input validation weakness, testing custom
authentication headers, probing parameter-specific error behavior, or exploring
how an endpoint responds to a curated payload list.

---

## Quick start

### 1. Prepare a raw request file

Create a request file with a request line, headers, a blank line, and an
optional body:

```http
GET /search?q=hello HTTP/1.1
Host: example.test
User-Agent: vane/0.1
Accept: */*
```

The parser accepts `CRLF` or `LF` line endings and normalizes the request to
CRLF framing. Ensure headers are separated from any body by a blank line.

### 2. List derived insertion positions

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --preset light \
  --list-positions
```

Example output:

```text
#  KIND               NAME
-  -----------------  -----------
1  param_url          q
2  header             User-Agent
3  url_path_filename  (filename)
```

### 3. Fuzz a single position

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --preset light \
  --position param_url:q \
  --payload "hello" \
  --payload "'" \
  --payload admin \
  --match-status 500 \
  --match-body "VANE_SQL_ERROR"
```

Example table output:

```text
#  POSITION          PAYLOAD  STATUS  SIZE  TIME(ms)  MATCH  ERROR
-  ----------------  -------  ------  ----  --------  -----  -----
1  param_url:q       hello    200     1204  18.2      -      -
2  param_url:q       '        500     57    14.6      *      -
3  param_url:q       admin    200     1198  15.1      -      -
fuzz: 1/3 matched (attack=sniper, positions=1)
```

### 4. Emit JSON for automation

Add `--json` to emit the full fuzz output as JSON instead of the table:

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --position q \
  --payload "hello" \
  --payload "'" \
  --match-status 500 \
  --json
```

---

## Command overview

```text
vane fuzz [OPTIONS] <FILE>
```

| Area | Options |
|---|---|
| Request source | `<FILE>` (raw HTTP request), `--url <URL>` destination override, `--preset <id-or-path>` |
| Position discovery | `--list-positions`, `--position <SELECTOR>`, `--kind <KIND>`, `--all-positions`, `--json` (with list positions) |
| Payloads | `-p, --payload <VALUE>`, `--payload-file <PATH>`, `--processor <SPEC>` |
| Attack | `--attack <sniper\|battering-ram\|pitchfork\|cluster-bomb>` |
| Limits | `--max-cases <N>` |
| Match rules | `--match-status`, `--match-size`, `--match-body`, `--match-body-any`, `--match-body-not`, `--match-regex`, `--match-header` |
| Request behavior | `--follow-redirects`, `--preset` configuration |
| Transport | `--insecure`, `--ca-file`, `--client-cert`, `--client-key`, `--tls-min`, `--tls-max`, `--http1`, `--h2c`, `--proxy`, `--no-proxy`, `--rewrite` |
| Output | Default aligned table or `--json` |
| Terminal display | `--color`, `--no-banner` |

### Request file and destination URL

- The request file supplies the raw request line, headers, and body used for
  position discovery and request construction.
- If `--url` is provided, that URL defines the destination scheme, host, port,
  and default path scope for transport and session handling.
- If `--url` is omitted, Vane builds an `http://` destination from the `Host`
  header and request target path. Because the default derived scheme is HTTP,
  always pass `--url https://...` for HTTPS targets.
- Line endings are normalized to CRLF (including inside the body), and Vane
  appends a blank line unless the file already ends with one. For a request
  without a body this terminates the headers. For a request with a body, the
  appended line endings become part of the body: the body Vane sends ends with
  `\r\n\r\n` whether or not the file ends with a newline. Vane sets the
  request length from the body it actually sends, so the file's
  `Content-Length` value is not used.

### Using presets with fuzzing

`--preset` accepts a built-in preset ID or a custom TOML preset path.

- The preset's `[insertion_points]` settings determine which positions are
  derived (kind allowlist, nested derivation, location swapping, skip list, and
  per-request cap).
- The preset's `[execution]` settings control concurrency, request pacing,
  per-host concurrency, timeout, and redirect configuration.
- The preset's `[session]` configuration performs a login before fuzz cases if
  enabled. The login outcome is reported to standard error and included in JSON
  output as `session`.
- Transport settings come from the preset plus any CLI flags such as
  `--http1`, `--h2c`, `--proxy`, `--rewrite`, `--ca-file`, or `--insecure`.
- Redirects are disabled for fuzzing by default (`never`), regardless of the
  preset's scan redirect setting. Use `--follow-redirects` to follow redirects
  instead of showing the first response.

> **Tip:** If your raw request contains nested structured values (for example a
> URL inside a query parameter) or you want swapped parameter locations, use the
> `medium` preset or a custom TOML preset with `use_nested = true` /
> `use_location_swapping = true`, then inspect `--list-positions` output before
> running payloads.

---

## Positions

### Position discovery

```sh
vane fuzz request.txt --url https://app.example.test/ --list-positions
vane fuzz request.txt --url https://app.example.test/ --list-positions --json
```

`--list-positions` derives positions using the active preset's
`[insertion_points]` settings, prints them, and exits without requiring payloads
or a position selection.

Supported insertion point kinds:

| Kind | Target |
|---|---|
| `param_url` | URL query parameter value |
| `param_body` | Form-urlencoded request body field |
| `param_cookie` | Cookie value |
| `param_json` | Top-level JSON string or number value (the payload is inserted as a quoted JSON string) |
| `header` | Eligible request headers (`User-Agent`, `Referer`, `X-Forwarded-For` when present) |
| `entire_body` | Complete request body |
| `url_path_filename` | Final URL path segment |

### Selecting positions

Use one of the following selection modes:

```sh
# Select by exact name or kind:name selector (repeatable)
--position q
--position param_url:q
--kind param_url
--all-positions
```

Selection rules:

- `--position <SELECTOR>` accepts `NAME` or `KIND:NAME`. Position names are
  matched case-insensitively. If the prefix is not a recognized kind name, the
  entire selector is treated as a position name.
- Multiple `--position` selectors are combined with OR (a position matches if
  any selector matches).
- Multiple `--kind` filters are combined with OR across kinds and ANDed with
  `--position` selectors.
- `--all-positions` selects every derived point. It cannot be combined with
  `--position` or `--kind`.
- An empty selection or a filter that matches nothing fails with an error that
  lists the available positions.
- If no insertion positions are derived from the request, `--list-positions`
  reports that no points were found; a fuzz run without a usable selection
  fails before network activity.

### Multiple positions and overlap checks

- **Sniper** sends one selected position per request and can therefore handle
  any set of positions, including overlapping ones.
- **Battering-ram**, **pitchfork**, and **cluster-bomb** place values into
  multiple selected positions in the same request. Selected positions must have
  non-overlapping byte ranges.
- If selected positions overlap—for example, selecting `entire_body` together
  with a body parameter—multi-position attacks fail before sending requests.
  Use `sniper` or choose non-overlapping positions instead.
- Unselected positions keep their original values.

---

## Payloads and processors

### Inline payloads

```sh
--payload "hello" --payload "'" --payload "admin"
```

All values supplied with `-p, --payload` form one inline payload set. Inline
values come first in the payload set order.

### Payload files

```sh
--payload-file payloads.txt --payload-file sqli.txt
```

- Each payload file provides one payload set.
- Files contain one payload per line; blank lines are skipped.
- Inline payload values, if present, form the first set, followed by each
  `--payload-file` in command-line order.
- A payload file with no payloads fails before network activity.
- At least one inline payload or payload file is required for a fuzz run
  (except `--list-positions`).

Example payload file:

```text
hello
'
admin
```

### Payload processors

`--processor <SPEC>` is repeatable and applies processors in the order supplied
to every payload before attack planning and sending. Result rows show the
processed payload that was actually sent.

| Processor spec | Effect |
|---|---|
| `url-encode` / `url_encode` | Percent-encodes non-unreserved bytes (for example space becomes `%20`). |
| `base64` | Standard padded Base64 encoding. |
| `hex` | Lowercase hexadecimal byte representation. |
| `uppercase` / `upper` | Unicode uppercase conversion. |
| `lowercase` / `lower` | Unicode lowercase conversion. |
| `prefix=TEXT` | Prepends text to every payload. |
| `suffix=TEXT` | Appends text to every payload. |
| `replace=FROM=>TO` | Replaces occurrences of `FROM` with `TO`. `FROM` must be non-empty. |

Example:

```sh
vane fuzz request.txt \
  --url http://127.0.0.1:18094/ \
  --position param_url:q \
  --payload "' OR 1=1" \
  --processor url-encode \
  --processor prefix=0x \
  --match-status 500
```

An unknown processor spec or a malformed replacement expression fails before
network activity.

---

## Attack types

Choose an attack mode with `--attack <name>`. The default is `sniper`.

| Attack | Requests planned | Assignment behavior |
|---|---|---|
| `sniper` | Number of selected positions × total payloads | Tries every payload against one position at a time while other positions keep original values. All inline and file payload sets are flattened in order. |
| `battering-ram` | Total payloads | Places the same payload into every selected position in the same request. All payload sets are flattened in order. |
| `pitchfork` | Length of the shortest payload set | Walks one payload set per position in lockstep and stops when the shortest set ends. Requires one payload set per selected position, or one shared set that is reused for every position. |
| `cluster-bomb` | Product of payload set lengths | Sends the Cartesian product of one payload set per position. Requires one payload set per selected position, or one shared set that is reused for every position. |

### Examples

Suppose you select two positions and provide two payload files:

- `a.txt`: `one`, `two`, `three`
- `b.txt`: `x`, `y`

| Attack | Planned requests | Behavior |
|---|---:|---|
| `sniper` | 10 | 3+2 payloads × 2 positions. |
| `battering-ram` | 5 | Each flattened payload applied to both positions in one request. |
| `pitchfork` | 2 | Request 1: (`one`, `x`); request 2: (`two`, `y`). |
| `cluster-bomb` | 6 | Every combination of a value from `a` with a value from `b`. |

If you supply only **one** payload file or only inline payload values with
multiple selected positions:

- `pitchfork` reuses the same set for each position and sends as many requests as
  the set has payloads.
- `cluster-bomb` reuses the same set for each position and sends the Cartesian
  product across positions (for example, a two-value set across two positions
  yields 4 requests).

### Request construction behavior

- Multiple position assignments are composed into one modified request while
  keeping unselected inputs unchanged.
- JSON string positions are quoted and escaped so payloads remain valid JSON
  string values.
- Location-swapped points preserve their `<name>=` prefix; when a swapped form
  body or cookie header must be introduced, Vane adds the required
  `Content-Type: application/x-www-form-urlencoded` header/body framing as
  needed.
- Identical base requests are reconstructed from the raw request bytes so
  payload insertion does not depend on application-level serialization.

### Safety cap and validation

`--max-cases <N>` caps the total planned request count. The default is `10000`.

```sh
vane fuzz request.txt --url http://127.0.0.1:18094/ --position q \
  --payload hello --payload "'" --max-cases 500
```

If the plan would exceed the cap, Vane reports an error before sending any
requests. Other validation errors also stop before network activity:

- No selected positions or no matched positions.
- No payloads, empty payload file, or unusable payload set arrangement.
- Unknown attack name (expected `sniper`, `battering-ram`, `pitchfork`, or
  `cluster-bomb`).
- Unknown insertion kind or invalid position selector.
- Invalid regex or header matcher specification.
- Overlapping positions for a multi-position attack.
- Plan size overflow or exceeding `--max-cases`.

---

## Match rules

Match flags determine which fuzz results are marked as matched (`*` in the
table or `matched: true` in JSON). There is no requirement to specify a matcher:
an empty matcher set matches every completed response.

Match categories are ANDed; within each category the listed values follow the
semantics below.

| Flag | Semantics |
|---|---|
| `--match-status <CODE>` | Response status must equal one of the listed codes (repeatable; OR across codes). |
| `--match-size <BYTES>` | Response body byte length must equal one of the listed sizes (repeatable; OR across sizes). |
| `--match-body <TEXT>` | Every listed substring must appear in the response body (repeatable; ALL). |
| `--match-body-any <TEXT>` | At least one listed substring must appear in the response body (repeatable; ANY). |
| `--match-body-not <TEXT>` | None of the listed substrings may appear in the response body. |
| `--match-regex <REGEX>` | At least one listed regular expression must match the response body (repeatable; ANY). Invalid regexes fail before sending. |
| `--match-header <Name:substring>` | Response header `Name` must contain `substring` (header name is case-insensitive; the value is split at the first `:` and trimmed). Repeatable: repeated flags for the same header are ORed, and different headers are ANDed. Values are not split on commas. |

> **Important:** Body substring and regex matching are case-sensitive. Use
> regex inline flags such as `(?i)` for case-insensitive matching. Header names
> are matched according to normal HTTP header case-insensitivity. Escape regex
> metacharacters when matching literal text.

Example combining status, body, and header matchers:

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --position param_url:q \
  --payload "'" \
  --match-status 500 \
  --match-body "SQL" \
  --match-body-not "blocked" \
  --match-regex '(?i)mysql|postgres' \
  --match-header "Server:nginx"
```

A result is marked matched only when all configured categories succeed and no
transport error occurred.

---

## Output formats

### Default table output

The default output is an aligned table with these columns:

| Column | Description |
|---|---|
| `#` | 1-based request index in plan order. |
| `POSITION` | Selected position label(s) (`kind:name`), comma-separated for multi-position attacks. |
| `PAYLOAD` | Payload value(s) sent, comma-separated for multi-position attacks. Newlines/tabs are escaped for display. |
| `STATUS` | Response status code, or `ERR` for a transport error. |
| `SIZE` | Response body byte length, or `-` for errors. |
| `TIME(ms)` | Elapsed request time in milliseconds with one decimal place, or `-` for errors. |
| `MATCH` | `*` when the result matched all match rules; `-` otherwise. |
| `ERROR` | Transport error text, or `-` when none occurred. |

The final line summarizes results:

```text
fuzz: 1/3 matched (attack=sniper, positions=1)
```

If a session login occurred, the session message is printed to standard error
and included in JSON output.

### JSON output

`--json` prints the fuzz results as a structured JSON document instead of the table. It can
also be combined with `--list-positions` to print position metadata as JSON.

Top-level JSON fields:

| Field | Type | Description |
|---|---|---|
| `target` | String | Effective destination URL used for the requests. |
| `attack` | String | Attack mode (`sniper`, `battering-ram`, `pitchfork`, or `cluster-bomb`). |
| `positions` | Array | Selected positions, each with `kind` and `name`. |
| `results` | Array | One result object per planned request in plan order. |
| `request_count` | Number | Number of results returned (all planned requests unless cancelled). |
| `matched_count` | Number | Number of results with `matched: true`. |
| `cancelled` | Boolean | Whether the run was interrupted before all planned cases completed. |
| `session` | Object (optional) | Login outcome when a session is enabled: `authenticated`, `login_status`, `cookie_count`, `message`. |

Each result object contains:

| Field | Type | Description |
|---|---|---|
| `index` | Number | 1-based plan order index. |
| `assignments` | Array | One entry per assigned position: `position`, `kind`, `payload`. |
| `status` | Number or `null` | HTTP response status, or `null` on transport error. |
| `body_len` | Number or `null` | Response body byte length, or `null` on error. |
| `elapsed_ms` | Number or `null` | Request elapsed time in milliseconds, or `null` on error. |
| `matched` | Boolean | Whether all configured matchers succeeded. |
| `error` | String or `null` | Transport error description when the request failed. |

`--list-positions --json` produces:

```json
{
  "count": 3,
  "positions": [
    { "kind": "param_url", "name": "q" },
    { "kind": "header", "name": "User-Agent" },
    { "kind": "url_path_filename", "name": "(filename)" }
  ]
}
```

### Cancellation

Press `Ctrl-C` once to stop a fuzz run gracefully. Vane stops scheduling new
requests, allows in-flight requests to finish, prints a cancellation message to
standard error, and returns the completed results with `cancelled: true` in JSON
output.

> **Note:** The fuzzer records response status, size, elapsed time, match state,
> and error text. It does not persist full response bodies in results. To
> inspect a matched response body, resend the corresponding request with
> `vane send` or a targeted `vane fuzz` run using a single case.

---

## Transport and authentication options

Fuzzing uses the same transport configuration as scanning:

- **TLS:** `--ca-file`, `--client-cert`, `--client-key`, `--tls-min`,
  `--tls-max`, `--insecure`.
- **HTTP protocol:** `--http1`, `--h2c`.
- **Proxy:** `--proxy`, `--no-proxy`.
- **Rewrite rules:** `--rewrite` with TOML rule files.
- **Redirects:** disabled by default; `--follow-redirects` enables follow mode.
- **Session authentication:** configure `[session]` in the preset passed via
  `--preset`. Vane signs in once before sending payloads, stores cookies, and
  applies them to fuzz requests. See [Authenticated Scanning Guide](07-sessions.md).
- **Request pacing:** execution limits in the preset, including rate per second,
  per-host concurrency, parallelism, and request timeout, apply to fuzz traffic.

TLS/proxy/rewrite validation errors fail before any fuzz requests are sent.

---

## Examples

### Fuzz a form POST request

```http
POST /login-check HTTP/1.1
Host: app.example.test
Content-Type: application/x-www-form-urlencoded
Content-Length: 30
User-Agent: vane/0.1
Accept: */*

username=alice&password=secret
```

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --preset light \
  --list-positions

vane fuzz request.txt \
  --url https://app.example.test/ \
  --preset light \
  --position param_body:username \
  --payload admin \
  --payload "admin'" \
  --match-status 500
```

> **Tip:** Vane sets the length of each fuzz request from the body it actually
> sends, so you do not need to edit `Content-Length` for each payload. Because
> Vane appends a blank line to the request file, the body sent here is
> `username=alice&password=secret` followed by `\r\n\r\n`; see
> [Request file and destination URL](#request-file-and-destination-url).

### Fuzz JSON body fields

```http
POST /api/notes HTTP/1.1
Host: api.example.test
Content-Type: application/json
User-Agent: vane/0.1

{"title":"hello","tags":["demo"],"published":true}
```

```sh
vane fuzz json-request.txt \
  --url https://api.example.test/ \
  --position param_json:title \
  --payload "'" \
  --payload "\" OR 1=1 --" \
  --match-body "SQL" \
  --match-status 500
```

Vane inserts the payload as a quoted, escaped JSON string so it remains a valid
JSON string value. Top-level string and number fields are derived as
`param_json` positions; a number field becomes a string when fuzzed. Booleans,
nulls, arrays, and objects are not derived as `param_json` positions.

### Fuzz request headers

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --position header:User-Agent \
  --payload "vane-scan" \
  --match-status 403
```

Only `User-Agent`, `Referer`, and `X-Forwarded-For` headers are derived as header
positions when they are present in the base request.

### Use a custom preset with fuzzing

```toml
# fuzz-profile.toml
[execution]
parallelism = 2
max_requests_per_second = 5.0
request_timeout = { secs = 15, nanos = 0 }

[insertion_points]
use_nested = true
nested_depth = 2
use_location_swapping = true
```

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --preset ./fuzz-profile.toml \
  --list-positions
```

### Reproduce a matched request with `vane send`

1. Note the matched payload and position from the fuzz output.
2. Edit a copy of the raw request to contain that payload at the target
   position.
3. Send the request through the same transport controls:

```sh
vane send matched-request.txt \
  --url https://app.example.test/ \
  --ca-file ./internal-ca.pem
```

`vane send` prints the response status, headers, and a body preview so you can
inspect the full behavior that caused the matcher to fire.

---

## Best practices

- **Inspect positions before sending payloads.** Run `--list-positions` first to
  confirm how Vane parsed the request and which fields will be mutated.
- **Start with `sniper` for isolated attribution.** Sniper changes one position
  at a time, making it easiest to understand which input caused a response
  change.
- **Choose multi-position attacks deliberately.** `battering-ram`, `pitchfork`,
  and `cluster-bomb` are useful for testing parameter pollution or correlated
  inputs, but increase combinations quickly.
- **Control payload set sizes.** Use `--max-cases` as a guardrail and prefer
  curated payload lists over very large files when running interactively.
- **Use processors when target semantics require encoding.** Apply URL encoding,
  Base64, or prefixes explicitly and inspect the processed payloads shown in the
  output table.
- **Tune pacing for the target.** Use a custom preset with conservative
  `max_requests_per_second` and `per_host_concurrency` for shared or fragile
  applications.
- **Use HTTPS explicitly.** Always supply `--url https://...` for HTTPS targets
  because omitted `--url` derives an HTTP URL from the request Host header.
- **Authenticate carefully.** Use a dedicated test account, lower rates, and
  avoid fuzzing logout, delete, or account-lockout-sensitive parameters.
- **Respect authorization and data handling.** Fuzz only authorized inputs, and
  treat raw requests, response details, and matched evidence as sensitive.

---

## Troubleshooting fuzzing

| Symptom | Likely cause | Resolution |
|---|---|---|
| `error reading <file>` or request parsing error | Request file missing, empty, or malformed; request line lacks a target; no `Host` header and no `--url`. | Verify the request file path and first line, include a `Host` header, or pass `--url`. |
| `no insertion points derived` | Request has no supported positions for the active preset's `insertion_points.kinds` (for example JSON without JSON content type, or no eligible headers). | Check `insertion_points.kinds` in the preset file and the derived positions with `--list-positions`, confirm request structure/content type, adjust preset `insertion_points.kinds`, or use `--preset` with nested/swapping if desired. |
| `no positions selected` or filter matches nothing | Neither `--position`/`--kind`/`--all-positions` selected, or selector matches no derived position. | Copy an exact position label from `--list-positions`. Use `KIND:NAME` selectors or `--all-positions`. |
| `--all-positions cannot be combined with --position/--kind` | Conflicting selection options. | Use `--all-positions` alone, or remove it and use selectors/kinds. |
| `no payloads provided` or payload file contains no payloads | No `--payload`/`--payload-file` supplied, or payload file only had blank lines. | Supply inline payloads or a non-empty payload file with one payload per line. |
| `invalid attack` | Unsupported `--attack` value or typo. | Use `sniper`, `battering-ram`, `pitchfork`, or `cluster-bomb`. |
| `pitchfork/cluster-bomb requires one payload set per selected position ...` | Number of payload sets does not equal selected positions and is not one shared set. | Provide one payload set per selected position, or a single payload file/inline set to reuse across positions. |
| `selected insertion points overlap ... use sniper` | A multi-position attack selected overlapping ranges (for example `entire_body` plus body params, or swapped/derived ranges that overlap). | Switch attack to `sniper`, or choose non-overlapping positions. |
| `fuzz plan would send N request(s), exceeding max_cases M` | Planned requests exceed `--max-cases` (default `10000`). | Reduce payloads/positions, choose a more targeted attack, or raise `--max-cases` only when intentional. |
| Invalid regex or header matcher error | Bad regex syntax, malformed `--match-header` without `Name:value`, or empty header name. | Fix regex escaping and use `--match-header "Name:substring"` format. |
| Requests fail with `ERR` status in results | Target unreachable, TLS error, proxy failure, timeout, or connection reset. | Check `ERROR` column/JSON `error` field. Verify `--url` scheme, TLS/proxy flags, connectivity, and preset `request_timeout`. |
| HTTPS request fails certificate verification | Missing `--url` (default derived `http://`) or missing private CA/clients certs. | Pass `--url https://...`, `--ca-file`, `--client-cert`/`--client-key`, or lab-only `--insecure` as appropriate. See [HTTPS and TLS Configuration](18-https.md). |
| Session not applied to fuzz requests | Preset does not enable `[session]`, or login failed. | Configure `[session]` in the preset, check stderr session outcome and JSON `session` field, and confirm login URL/credentials. |
| Redirect response appears instead of final page | Fuzzing disables redirect following by default. | Add `--follow-redirects` if following redirects is intended and authorized. |
| Matched response body not visible | Fuzzer output intentionally reports status/size/time/match only. | Reproduce the matched request manually with `vane send` or a targeted single-case fuzz run with `--match-body` and inspect the response via `send`. |
| Ctrl-C leaves only some results | Cancellation stops scheduling new cases; in-flight cases finish and completed results are returned with `cancelled: true`. | Expected behavior. Re-run remaining targeted cases or reduce payload scope. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current fuzzer limitations

- **No response body persistence:** Results omit full response bodies and
  headers; use `vane send` to inspect a matched request.
- **No OAST placeholders in fuzzer payloads:** Payloads are literal strings with
  processors. Generate a callback address with MCP `mint_oast_payload` or your
  own listener and paste it as a payload value if needed.
- **No fuzzer state persistence or resume:** Fuzz plans run in one command
  invocation. There is no SQLite store integration, checkpointing, or resume for
  fuzz runs.
- **No content-discovery similarity filtering:** The fuzzer sends planned payload
  cases with explicit matchers; it is not a wordlist content-discovery scanner.
- **No MCP fuzz tool:** The current MCP tool surface exposes scanning, findings,
  DSL, presets, and OAST controls; `vane fuzz` is available through the CLI.
- **Position selection scope:** Only raw request positions derived by the active
  preset's insertion-point settings are available; unselected/unsupported
  request constructs such as multipart bodies or arbitrary non-allowlisted
  headers require crafting a request structure that Vane can parse or using
  custom tooling.

---

## Related documentation

- [Active Scanning Guide](05-active-audit.md)
- [Presets and Configuration Profiles](12-presets.md)
- [HTTPS and TLS Configuration](18-https.md)
- [HTTP/2 and h2c Guide](19-http2.md)
- [HTTP Proxy Guide](20-proxy.md)
- [Rewrite Rules Guide](21-rewrite.md)
- [Troubleshooting Guide](23-troubleshooting.md)
