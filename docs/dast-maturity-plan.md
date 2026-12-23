# DAST maturity engineering plan

This plan tracks the work needed to bring Vane's detection accuracy, coverage,
and engine maturity to the level expected of a production-grade DAST scanner.
It was produced from a code-level gap analysis of v0.1.0.

## Status

| Phase | Status |
|---|---|
| 1 — Accuracy | Done |
| 2 — Engine | Done, including resume in the middle of the active audit |
| 3 — Attack surface | Done |
| 4 — Authentication | Done, including multi-step logins, one-time codes, and form tokens that expire |
| 5 — Coverage | Done for the listed checks |
| 6 — Modern applications | Done for the listed features |
| 7 — Logic and protocol checks | Written; not yet tried on practice applications |
| Validation | Harness, matrices, and scorer in `bench/`; the additions of phases 6 and 7 still have to be measured |

Each phase lists the defects it closes (numbered as in the gap analysis) and
the acceptance criteria that must hold before the phase is considered done.

---

## Phase 1 — Accuracy (false positives first)

| # | Defect | Fix |
|---|---|---|
| 1 | Reflected XSS "executed" = marker anywhere between `<script` and `</script>` | Confirm with a real HTML5 parse: an injected `<script>` element whose text is the canary, or an injected event-handler attribute carrying it; JS-context reflections confirmed by a JS string/comment tokenizer |
| 2 | SQL error signatures are broad and not compared to the baseline | Specific per-DBMS regexes; signature must be absent from the baseline; an escaped-quote control (`''`) that makes the error disappear upgrades to Certain |
| 3 | Time-based SQLi uses one sample | Baseline from repeated fresh samples; delay-0 control; two delays that must scale; every sample must clear `delay + baseline jitter` |
| 4 | Open redirect matches a substring in `Location` | Resolve `Location` against the request URL and compare the host |
| 5 | Smuggling: one timeout + one control | Probe and control repeated; all probe samples must stall and all controls complete |
| 6 | Guessable OAST ids; bare-IP `advertised_host` ignored | 128-bit-entropy random ids from the OS RNG; IP advertised hosts carry the id in the path |
| 7 | Boolean SQLi needs byte-identical bodies | Response-diff engine: dynamic-token normalisation, token-set similarity, baseline stability measurement, two independent true/false pairs that must agree |

Acceptance: unit tests for every confirmation rule, including negative
(no-false-positive) fixtures with dynamic content, encoded reflections, and
slow-but-not-injectable endpoints.

## Phase 2 — Engine

| # | Defect | Fix |
|---|---|---|
| 19 | Active audit is strictly sequential | Bounded concurrent execution of (check × insertion point) work per page (`execution.audit_concurrency`); timing-sensitive phases (A4, A5) stay serial |
| 20 | Failure budget never trips; no retries/backoff | Transport failures recorded per insertion point; retries with exponential backoff for transport errors and `429`/`503` honouring `Retry-After` |
| 21 | Unbounded bodies/log; no decompression | `execution.max_response_bytes` cap; gzip/deflate/br decoding (bounded, bomb-safe); bounded traffic log ring |
| 22 | Cancel during active discards findings | Partial findings are returned and reported with a `cancelled` flag |
| 18 | Any 401/403 triggers re-login | Re-auth only on 401 / login redirect / configured logged-out indicator, verified by an optional session check URL, and rate-limited |

## Phase 3 — Attack surface

| # | Defect | Fix |
|---|---|---|
| 8 | XML, XML attr, multipart, parameter-name, path-folder, GraphQL points never derived | Implement all derivations with round-trip byte ranges |
| 9 | JSON only top-level scalars, substring key search | Span-tracking JSON walker: nested objects, arrays, booleans, null, escaped strings |
| 10 | Only three pre-existing headers; Host dropped | Added header points (`Host`, `X-Forwarded-Host`, `Origin`, `X-Forwarded-For`, …); HTTP/1 Host override passthrough |
| 11 | Payloads not context-encoded | Per-kind encoding of structural delimiters (query/body/cookie/header/XML/multipart) |
| 15–16 | No form submission, no scope rules, logout followed, exact-URL dedup, static assets audited | Form submission with type-aware values; include/exclude regex scope; default logout avoidance; near-duplicate URL signature cap; static-asset skip for active audit |

## Phase 4 — Authentication

| # | Defect | Fix |
|---|---|---|
| 17 | Only single static form POST login | Pre-login fetch + hidden-field/CSRF extraction; JSON login bodies; static auth headers (bearer/API key); token capture from JSON login responses |

## Phase 5 — Coverage

- Payload expansion: traversal depth/encodings/Windows, redirect variants, more
  DBMS time primitives.
- New active checks: OS command injection (time-based), CRLF/response header
  injection, Host header injection, NoSQL injection (operator injection), in-band
  XXE (file disclosure).
- New passive checks: stack traces / framework error pages, version banners,
  private IP disclosure, email disclosure, secrets in responses (cloud keys,
  private keys, tokens), source map exposure, directory listing, mixed content,
  missing SRI on cross-origin scripts, known-vulnerable JS libraries.

## Phase 6 — Modern applications

Done:

- Browser crawling and DOM XSS, proven by execution.
- Static JavaScript endpoint extraction.
- Multi-step logins, one-time codes, and form tokens that expire.
- Access control tested with a second account, for reading and changing.
- DOM XSS from messages, storage, the referrer, and the window name.
- Import of Postman collections, HAR files, WSDL, and GraphQL schemas.

Follow-up:

- Hosted OAST deployment recipe with HTTPS and SMTP listeners.

## Phase 7 — Logic and protocol checks

Written:

- File upload, guessable session identifiers, password reset, password change
  without the current password, web cache poisoning and deception, WebSocket
  hijacking and message injection, race conditions.
- Smuggling with disguised Transfer-Encoding headers, CL.0, and HTTP/2
  downgrades.

Follow-up:

- Pause-based smuggling, which needs about a minute of waiting per host.
- Tests on Windows and macOS, beyond building there.

## Validation (throughout)

A benchmark harness (`bench/`) brings up standard vulnerable applications and
records a scorecard (true positives, false positives, request count, duration)
per release so accuracy changes are measured, not assumed.
