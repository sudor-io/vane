# Match/Replace Rewrite Rules — As-Built (Phase 5k)

`vane-http` applies ordered, configurable request/response match-replace rules
inside the same scoped `HttpStack` that owns redirects, cookies, throttling,
and transport routing. Rules can rewrite headers/request line, bodies, or the
entire raw message, in either direction, using Rust regexes with capture
expansion or literal byte-substring replacement.

```sh
# Carry a rules file on send, scan, or fuzz
vane send request.txt --url http://127.0.0.1:18300/ \
  --rewrite examples/rewrite-demo/rules.toml

vane scan http://127.0.0.1:18300/ \
  --rewrite examples/rewrite-demo/rules.toml --out /tmp/rewrite-demo

vane fuzz request.txt --url http://127.0.0.1:8300/ \
  --rewrite rules.toml --position q --list-positions
```

## 1. Configuration

`ScanConfig.rewrite` (`[rewrite]` in TOML presets/configs) holds an ordered
`rules` list. Empty rules disable rewriting, so existing presets need no
changes. In TOML:

```toml
[[rewrite.rules]]
direction = "request"          # request (default) | response
part = "headers"               # headers | body | all (default)
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Rewrite-Demo: enabled"
regex = true                   # default true
enabled = true                 # default true
```

| Field | Default | Behavior |
|---|---|---|
| `direction` | `"request"` | `"request"` rewrites the outbound message; `"response"` rewrites the response after hyper collects it. |
| `part` | `"all"` | `"headers"` = first line (request/status line), header lines, and blank line before the body; `"body"` = body bytes only; `"all"` = entire raw message bytes. |
| `pattern` | required | Rust regex (`regex::bytes`, so arbitrary binary bodies are valid input) or literal byte substring when `regex = false`. Must not be empty. |
| `replacement` | `""` | Replacement text; empty deletes matches. Regex mode expands captures (`$1`, `${name}`). |
| `regex` | `true` | Set `false` for literal non-overlapping byte-substring replacement (no capture expansion). |
| `enabled` | `true` | Disabled rules are ignored entirely (an invalid disabled pattern does not fail stack init). |

- `match` / `replace` are accepted as serde aliases for `pattern` /
  `replacement`, but the canonical keys are `pattern` / `replacement`.
- **CLI rules files** (`--rewrite <PATH>`, repeatable) are TOML files with
  top-level `[[rules]]` tables using the same fields:

```toml
[[rules]]
direction = "request"
part = "body"
pattern = "hello"
replacement = "world"
regex = false
```

  Rules from preset `[[rewrite.rules]]` run first, followed by each
  `--rewrite` file in command-line order. A missing/unparseable file, or a file
  with no rules, fails before any network work. `--rewrite` is flattened onto
  `scan`, `send`, and `fuzz` (including `fuzz --list-positions`, which loads
  and checks the file shape).
- `[rewrite]` overlays merge like the other config sections: a preset with a
  non-empty `rules` list replaces the base rules; MCP/preset-driven scans
  inherit `[rewrite]` through `ScanConfig`; the library API remains
  `HttpStack::new(&ScanConfig)`.
- **Validation at stack init**: `RewriteRuntime::from_config` compiles rules
  before any network work and surfaces errors as
  `StackInitError::RewriteConfig`: empty patterns and invalid regex patterns
  name the rule number (1-based, including disabled rules in numbering) and
  explain the failure. Disabled rules are skipped. Hyper client construction
  and TLS/proxy setup are unchanged.
- **TOML string escapes**: for header insertion replacements, use a
  double-quoted TOML basic string so `\r\n` becomes real CRLF bytes
  (`replacement = "Host: $1\r\nX-Rewrite-Demo: enabled"`). Single-quoted TOML
  literal strings keep backslashes verbatim.

## 2. Wire behavior

- **Ordering and scope**: all rules run in list order. Request rules see the
  evolving outbound raw request; response rules see the evolving normalized
  response. Rules of the other direction are ignored. Each rule is applied to
  the current bytes, so an earlier replacement can be matched by a later rule.
- **Request timing**: request rules run in `HttpStack::send_once` before hyper
  builds the outbound request, and the rewritten request is both what goes on
  the wire and what the traffic log records (caller-owned `Request` is not
  mutated). The shared cookie jar and configured proxy credentials are
  applied afterwards, exactly as before.
  - Request-line/target rewrites change the outbound request target because
    hyper routes from the rewritten raw target; the logical destination URL
    (`--url` / request URL) is what redirect resolution and cookie scoping use.
  - `part = "headers"` body framing and transport headers remain owned by
    hyper: body rewrites get a fresh `Content-Length`, and `Host`,
    `Content-Length`, `Connection`, and `Transfer-Encoding` are not sent from
    the raw header list. Destination/host routing is not changed by rewrite
    rules (use `--url` or a different target URL); header rules on `Host`
    therefore do not alter the connected host or the `Host` header hyper sends.
  - Because request rules run before proxy routing and TLS/h2 handling, they
    apply identically to direct, proxy-forwarded, `CONNECT`-tunneled, HTTPS,
    HTTP/1.1, and HTTP/2 traffic.
- **Response timing**: response rules run on the normalized response
  (status line, lowercased header names from hyper, body) before redirect
  handling, cookie-jar storage, traffic logging, and check evaluation. A
  rewritten `Location` drives redirect following; a rewritten `Set-Cookie`
  feeds the session jar; rewritten headers and body are what passive/active
  checks, evidence, reports, and `vane send` output see. Login/re-auth
  exchanges also go through the stack, so rules apply to them too.
  - When a response body rewrite changes body length and the response has a
    `Content-Length` header, existing `Content-Length` header lines are updated
    in place to the new body length. If the response had no `Content-Length`,
    none is added.
- **Header casing and CRLF**: raw request rewrite sees the original request
  file's header casing (before hyper lowers names). Response headers are
  lowercased in the normalized response (`location:`, `x-powered-by:`), and
  the request hop hyper sends also lowercases parsed header names. Use
  case-insensitive patterns (`(?mi)`) for headers. Header lines in `headers`
  parts are CRLF-terminated, so prefer patterns that stop before the line
  ending (`(?m)^Header: [^\r\n]*`) or use the regex CRLF-aware flags instead of
  a bare `$`; a replacement that stays inside the line preserves the original
  CRLF.
- **Raw framing probes bypass rewriting**: `HttpStack::send_raw` (used by
  smuggling/desync checks) writes the exact supplied payload bytes and does
  not run request/response rewrite rules, keeping framing probes byte-exact.
- **Everything else stays shared**: per-host slots, global rate limiting,
  timeouts, redirects, cookie jar, login/re-auth, proxy routing, TLS controls,
  ALPN HTTP/2/h2c, traffic log, crawler, checks, OAST, and reports remain on
  the single `HttpStack`. The fuzzer also constructs probes through the same
  stack, so rules passed to `fuzz` apply to fuzzed requests/responses.

## 3. Verification

- `vane-core` `rewrite_preset_overlays` covers `[[rewrite.rules]]` TOML
  parsing, defaults (`request`/`all`/regex/enabled), disabled flags, serde
  aliases, and overlay merging.
- `vane-http` rewrite module unit tests (4):
  - `literal_and_regex_replace_helpers_are_byte_safe` covers literal byte
    replacement and regex capture expansion on CRLF header bytes.
  - `validation_rejects_empty_and_bad_patterns_but_skips_disabled` covers
    empty patterns, invalid regex errors with rule numbering, and disabled
    rule skipping.
  - `response_body_rewrite_updates_content_length_in_place` proves rewritten
    response body length updates `Content-Length` while preserving other
    headers.
  - `parts_are_scoped_to_headers_or_body` proves `headers` vs `body` scoping.
- `vane-http` integration tests (4):
  - `rewrite_config_validation_surfaces_at_stack_init` proves
    `StackInitError::RewriteConfig` for invalid regex and empty patterns.
  - `request_rewrite_applies_headers_body_and_target` proves header, body,
    and request-target rewrites reach the origin with fresh request framing,
    are recorded in the traffic log, and leave the caller request untouched.
  - `response_rewrite_applies_before_redirects_cookies_and_checks` proves a
    rewritten `Location` drives redirects, a rewritten `Set-Cookie` feeds the
    cookie jar, rewritten response headers/body/`Content-Length` reach the
    caller and traffic log, and both hops are logged.
  - `raw_probes_bypass_rewrite_rules` proves `send_raw` payload bytes stay
    exact while request rewrite rules are active.
- `crates/vane-cli/tests/rewrite_cli.rs` (4 tests) proves `send --rewrite`
  applies request + response rules from a TOML file, `send` rejects
  missing/malformed/empty/invalid-regex files before network work, `scan`
  rejects invalid rewrite regex before crawling or writing reports, and
  `fuzz --list-positions` accepts `--rewrite` while rejecting empty rule
  files.
- Full workspace test suite, `cargo fmt --all`, and clippy `-D warnings`.
- Demo: `examples/rewrite-demo/` + `rules.toml` + `target.py` — a request
  header injected by a rewrite rule unlocks a gated `/portal` page linking to a
  planted reflected-XSS `/vuln?q=hello`; response rules rewrite a response
  header and a body marker, with updated `Content-Length`.

**Exit demo (verified):** `python3 examples/rewrite-demo/target.py 18300`:
without `--rewrite`, `vane send` shows `x-demo-response: raw`, `gate: closed`,
and `RAW_BODY_MARKER`; with `--rewrite examples/rewrite-demo/rules.toml` it
shows `x-demo-response: rewritten`, `gate: open`, `REWRITTEN_BODY_MARKER`, and
a matching updated `content-length`; `vane scan http://127.0.0.1:18300/
--rewrite examples/rewrite-demo/rules.toml --out /tmp/rewrite-demo --fail-on
high` crawls 3 pages with 0 errors, finds the high reflected-XSS finding on
`/vuln?q=hello`, and exits 2. 272 tests green, fmt+clippy clean, release build
ok.

## 4. Limits / next steps

- Rewrites are raw byte/head/body rules with no URL/status/method predicates
  or per-rule scope; every enabled rule applies to every matching request or
  response through the stack. Use separate presets/rule files for different
  targets.
- Rules can intentionally rewrite raw framing/header bytes; body changes are
  re-framed for requests and `Content-Length` is updated for responses when
  present, but malformed custom header rewrites (for example injecting CRLF
  into a header value) are the rule author's responsibility.
- Response rules operate on Vane's normalized response representation (header
  names lowercased, HTTP/2 headers flattened to HTTP/1.1-style lines), not the
  original wire bytes; HTTP/2 framing is not byte-preservable through the
  shared stack.
- Raw framing probes (`send_raw`) intentionally bypass rewrite rules so
  smuggling/desync payload bytes remain exact.
- Rewrite rules are scan-global (`[rewrite]` in `ScanConfig`); there is no
  per-request scripted match/replace engine, header add/remove DSL, or
  rewriting of the configured proxy's own CONNECT handshake.
