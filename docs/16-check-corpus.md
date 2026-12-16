# Check Corpus Expansion 40 → 60 — As-Built (Phase 5e)

The v1.0 Definition of Done asks for **≥60 checks across passive and active
tiers**. Phase 5e adds 20 built-in checks (6 passive, 12 active, 2 OAST),
taking the corpus from 40 to **60 built-in checks**:

- passive: **24** checks (all `P1` / `Request` scope)
- active: **36** checks (A1–A5, Request/InsertionPoint/Host scope)
- issue definitions: **55** (`54` referenced by built-in checks + `1` generic
  `dsl.generated`; no remaining catalog-only placeholders)

The catalog test `built_in_corpus_has_at_least_sixty_checks` locks the count.

## 1. New passive checks (`passive_extra.rs`)

| Check id | Issue id | Detection |
|---|---|---|
| `headers.csp_malformed` | `2098438` | Existing placeholder definition now used. Rejects empty policies, invalid directive-token characters, control characters, and unterminated single-quoted sources (`'self` / `self'`). Trailing/repeated semicolons are tolerated. |
| `headers.content_type_incorrect` | `8389632` | Existing placeholder definition now used. Flags an HTML-looking body (`<!doctype html>`, `<html`, `<head`, `<body`, `<title`) served with a non-HTML/XML Content-Type, or valid JSON object/array served as `text/html` / form-urlencoded. |
| `headers.nosniff_missing` | `9000300` | Sniffable Content-Types (HTML, JS, CSS, JSON, XML) with a non-empty body lack `X-Content-Type-Options: nosniff`. |
| `headers.frame_protection` | `9000301` | HTML response with neither a valid `X-Frame-Options` (`DENY`/`SAMEORIGIN`) nor a CSP `frame-ancestors` directive excluding wildcards/schemes. |
| `cookies.samesite` | `9000302` | Session-like `Set-Cookie` values (same name hints as `session.token_in_url` / cookie checks) without an explicit non-empty `SameSite` attribute. |
| `cookies.prefix` | `9000303` | `__Secure-` cookies missing `Secure`; `__Host-` cookies missing `Secure`, carrying `Domain`, or without `Path=/`. |

`CookieAttr` parsing was extended with `path` and `samesite`; `parse_cookie` and
`looks_session_like` are shared (`pub(crate)`) with the original cookie checks.

## 2. New active checks (`active_extra.rs`)

| Check id | Issue id | Phase / scope | Detection |
|---|---|---|---|
| `sqli.boolean` | `1049088` | A2 / InsertionPoint | Sends two boolean pairs (`<orig>' AND '1'='1` vs `'1'='2`, `<orig> AND 1=1` vs `1=2`). Reports when true and false responses share the baseline status, their bodies differ, and exactly one matches the baseline body. Reflected-payload pages fail the baseline-match test. |
| `sqli.time` | `1049088` | A4 / InsertionPoint | Time-delay payloads (`SLEEP(1)`, PostgreSQL `pg_sleep(1)`, MSSQL `WAITFOR DELAY '0:0:1'`). Reports when response time reaches `max(800 ms, 3 × baseline)` with a 2xx–4xx status. |
| `jwt.weak_hmac` | `2099459` | A1 / Request | Existing placeholder definition now used. Finds JWT-shaped values in query params, cookies, and `Authorization: Bearer`; for `HS256` tokens verifies the signature against a small weak-secret dictionary using HMAC-SHA256 (`sha2`, hand-rolled HMAC). Reports `Certain` with the recovered secret. |
| `jwt.unverified` | `9000304` | A1 / Request | Alters the payload of an observed JWT (adds `vane_probe: "unverified"`), replaces the signature with a bogus value, sends it in place of the original token, and reports when the server answers 2xx (signature not checked). |
| `cors.origin_probe` | `2098689` | A1 / Request | Rewrites/adds `Origin: https://vane-cors-probe.invalid`; reports when `Access-Control-Allow-Origin` matches exactly and `Access-Control-Allow-Credentials: true`. |
| `cors.subdomain_origin` | `9000305` | A1 / Request | Builds `https://vane-cors-probe.<parent-domain>` from a domain host (skips IP hosts), probes it with credentials, and reports reflection. |
| `cors.null_origin` | `9000306` | A1 / Request | Sends `Origin: null`; reports when ACAO is `null` with credentials. |
| `config.http_put` | `9000307` | A2 / Request | Sends `OPTIONS` to the page target; reports High when a 2xx response's `Allow` header lists `PUT`. |
| `disclosure.backup` | `9000308` | A2 / Request | Probes `<path>.bak`, `<path>~`, `<path>.old`, `<path>.save` for non-root file paths; reports a 200 non-empty response whose body differs from the base page (anchors the finding at the backup URL). |
| `disclosure.source` | `9000309` | A2 / Host | Probes `/.git/HEAD`, `/.env`, `/.svn/entries`, `/WEB-INF/web.xml` once per host and matches content signatures (Git ref/hash, secret-like `.env` keys, SVN metadata, `<web-app`). |
| `graphql.introspection` | `9000310` | A2 / Request | For GraphQL-looking requests (path contains `graphql` or `query` mentions `__schema`), POSTs an introspection query and reports 2xx responses containing `__schema` and `types`. |
| `graphql.suggestions` | `9000311` | A2 / Request | POSTs an unknown-field query; reports when the response contains `Did you mean` / `suggestion` text. |

CORS probes preserve the base request's method, target, headers, and body while
replacing/adding the `Origin` header. GraphQL/OPTIONS probes reconstruct a raw
request to the same target line.

## 3. New OAST checks (`blind_checks.rs`)

| Check id | Issue id | Phase | Templates / proof |
|---|---|---|---|
| `ssti.oast` | `1052800` | A3 | Six template-engine command payloads (ERB `<%= system('curl …') %>`, Jinja2 cycler/`os.popen`, FreeMarker `Execute`, Velocity `$rt.exec`, Twig `filter('system')`, Mako `os.popen`) carrying an OAST URL; HTTP callback confirms execution. |
| `ssi.oast` | `9000312` | A3 | `<!--#exec cmd="curl …">`, single-quoted `curl`, and `wget -qO-` directives; HTTP callback confirms SSI interpretation. |

The blind corpus is now **13 checks** (`ssrf.oast`, `xxe.oast`, `cmdi.oast`,
`log4shell.jndi`, `ognl.gadget`, `spel.gadget`, `ssti.oast`, `ssi.oast`, and
five `codeinjection.*`). Both new checks skip `entire_body` and
`url_path_filename`, are Request-scope, and use the shared per-request
`correlate` wait.

## 4. Routing bug fixed (`vane-http`)

While testing `ssi.oast`, raw `#` in a query payload (`<!--#exec ...`) was
found to truncate the request target at the fragment delimiter inside hyper's
URI parser. `absolute_uri_from_target` no longer lists `#` as URI-safe, so it
is percent-encoded as `%23` along with the other invalid query characters.
Servers decode it back to the intended payload. Added regression test:
`absolute_uri_encodes_fragment_delimiter_in_target`.

## 5. Issue definitions

New clean-room definitions (ids `9000300`–`9000312`) were appended to the
existing data files:

- `issue-defs/headers.toml`: `9000300` nosniff missing, `9000301` clickjacking.
- `issue-defs/cookies.toml`: `9000302` SameSite missing, `9000303` cookie prefix.
- `issue-defs/active.toml`: `9000304` JWT unverified, `9000305` CORS subdomains,
  `9000306` CORS null origin, `9000307` HTTP PUT enabled, `9000308` backup
  disclosure, `9000309` source disclosure, `9000310` GraphQL introspection,
  `9000311` GraphQL suggestions.
- `issue-defs/oast.toml`: `9000312` SSI injection.

Three existing placeholder definitions (`2098438`, `8389632`, `2099459`) are
now referenced by checks.

## 6. Gating and configuration

No config/preset schema changes were needed. Passive additions run on P1
whenever passive checks are selected; active additions follow their declared
phases (A1/A2/A3/A4) so light/medium/intrusive presets gate them normally.
`disclosure.source` is Host-scope and runs once per authority; the rest are
Request/InsertionPoint scope. All probes use the scoped `HttpStack` via
`AuditHttp`; OAST checks are inert without a listener.

## 7. Verification

- `vane-checks` unit tests: 4 passive-extra (malformed CSP, content-type
  mismatch, nosniff/frame protection, cookies SameSite/prefix), 4 active-extra
  (metadata, HMAC/JWT candidates, payload/signature helpers, Origin rewrite +
  GraphQL detection), 1 template-gadget (SSTI/SSI ids, phases, templates), and
  the catalog count test (`24 + 36 ≥ 60`, 55 definitions).
- `vane-http` unit tests: `%23` URI encoding regression, raw response parser,
  raw probe multi-response/timeout.
- `crates/vane-audit/tests/e2e_corpus.rs` (6 tests): passive scan flags all six
  new hygiene checks while a clean page stays clean; live-fixture direct check
  runs for boolean/time SQLi (including reflected negative control), JWT
  weak/unverified, CORS origin/null/subdomain probes + HTTP PUT, disclosure
  backup/source + GraphQL introspection/suggestions, and SSTI/SSI OAST
  callbacks.
- Live demo: `examples/corpus-demo/` (light-tier scan shows passive hygiene,
  CORS, weak JWT, boolean SQLi, backup/source disclosure, GraphQL, and PUT
  findings).

## 8. Limits (roadmap)

- `sqli.time` uses a single 1-second delay sample and threshold; heavy jitter
  can cause false negatives (or rarely false positives) without multi-sample
  statistics.
- `sqli.boolean` requires exact baseline body equality; pages with dynamic
  tokens may skip a real boolean condition (false negative).
- JWT checks cover `HS256` weak secrets from a short built-in list and basic
  signature-not-verified; `jku`/`x5u`/embedded-JWK trust and algorithm-confusion
  signing tests are future work.
- GraphQL checks trigger only on `graphql` paths or explicit `__schema` query
  parameters; arbitrary endpoint discovery is not performed.
- Backup variants and source-file paths are a small fixed set; deeper content
  discovery remains on the P2 feature-map backlog.
- SSTI/SSI OAST templates cover common engines/directives, not every sandbox
  escape; callback proof keeps false positives at zero.
