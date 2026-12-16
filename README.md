# vane

Independent web vulnerability-assessment engine in Rust.
Architected from deep structural research of Burp Suite's audit technology —
clean-room: concepts only, no vendor code, no vendor text.

**Status:** Phase 5l complete — passive engine, active audit MVP, out-of-band
(OAST) blind detection, authenticated sessions, template/expression injection,
JNDI/OGNL/SpEL gadget-chain confirmation, HTTP smuggling/client-side desync
A5 checks, per-language code injection, stored/second-order XSS, nested
insertion points with location swapping, SQLite persistence with delta scans,
checkpointed scan resume, SARIF/CI mode with a Docker image, the declarative
YAML check DSL, ProjectDiscovery Nuclei HTTP template compatibility, HTTPS/TLS
transport via rustls with Mozilla roots plus configurable CAs, mTLS client
certs, TLS version bounds, and insecure lab mode, HTTP/2 via ALPN and opt-in
cleartext h2c, upstream HTTP proxy chaining (forward `http://` + `CONNECT`
tunnels, Basic auth, `no_proxy`), ordered request/response match-replace
rewrite rules (`[rewrite]`/`--rewrite`, regex + literal, raw-probe bypass),
OpenAPI 3.x / Swagger 2.0 API seeding (`[api]`/`--openapi`, JSON + YAML specs,
query/path/header/cookie params + JSON/form bodies), the MCP server control
plane, the named preset registry, the fuzzer subcommand, and the 40→60 check
corpus expansion work end-to-end (282 tests green, 60 built-in checks, 55
issue definitions, clippy clean, release build ok). See
[docs/04-roadmap.md](docs/04-roadmap.md) for the phase history,
[docs/05-active-audit.md](docs/05-active-audit.md) for the as-built active
engine, [docs/06-oast.md](docs/06-oast.md) for OAST,
[docs/07-sessions.md](docs/07-sessions.md) for authenticated scanning,
[docs/11-mcp.md](docs/11-mcp.md) for the MCP server,
[docs/12-presets.md](docs/12-presets.md) for named presets,
[docs/13-fuzz.md](docs/13-fuzz.md) for the fuzzer,
[docs/14-gadgets.md](docs/14-gadgets.md) for JNDI/OGNL/SpEL gadget checks,
[docs/15-smuggling.md](docs/15-smuggling.md) for HTTP smuggling/desync,
[docs/16-check-corpus.md](docs/16-check-corpus.md) for the 60-check corpus,
[docs/17-nuclei.md](docs/17-nuclei.md) for Nuclei template compatibility,
[docs/18-https.md](docs/18-https.md) for HTTPS/TLS transport and controls,
[docs/19-http2.md](docs/19-http2.md) for HTTP/2 transport,
[docs/20-proxy.md](docs/20-proxy.md) for HTTP proxy chaining,
[docs/21-rewrite.md](docs/21-rewrite.md) for match/replace rewrite rules, and
[docs/22-openapi.md](docs/22-openapi.md) for OpenAPI/Swagger API seeding.

## What it does today

- **Crawls** a site over HTTP or HTTPS (robots/sitemap/HTML links, depth- and
  page-capped). HTTPS uses rustls with the bundled Mozilla root store and
  normal certificate/hostname verification; redirects, sessions, active
  probes, and reports share the same scoped stack.
- **Speaks HTTP/2**: HTTPS offers ALPN `h2` with HTTP/1.1 fallback by default;
  cleartext h2c prior knowledge is opt-in (`[http] h2c = true` or `--h2c`).
  `--http1` forces HTTP/1.1 on `scan`, `send`, and `fuzz`. Raw smuggling/desync
  framing probes stay HTTP/1.1.
- **Chains through an upstream HTTP proxy**: `[proxy]` config or `--proxy` /
  `--no-proxy` on `scan`, `send`, and `fuzz`: plain `http://` uses absolute-form
  forward requests and `https://`, opt-in h2c, and raw framing probes use
  `CONNECT` tunnels with the normal TLS/HTTP stack inside; URL userinfo becomes
  `Proxy-Authorization: Basic ...`; `no_proxy` bypasses matching domains,
  subdomains, IPs, CIDRs, or `*`.
- **Rewrites traffic with match/replace rules**: `[rewrite]` config or
  `--rewrite <rules.toml>` on `scan`, `send`, and `fuzz`: ordered
  request/response rules rewrite the first line/headers, body, or whole raw
  message with Rust regexes (including `$1` capture expansion) or literal byte
  replacement. Response rewrites apply before redirects, cookies, checks, and
  traffic logging; body rewrites get fresh framing/`Content-Length`; raw
  smuggling/desync probes bypass rules so their bytes stay exact.
- **Imports API descriptions**: `[api] openapi` config or `scan --openapi
  <spec>` on OpenAPI 3.x / Swagger 2.0 JSON/YAML specs turns every operation
  into a crawl seed request with its method, path/query/header/cookie
  parameters, and JSON/form body; unlinked API endpoints then enter the shared
  passive/active audit, traffic log, evidence, and report pipeline.
- **Controls TLS**: `[tls]` config or `--insecure`, `--ca-file`,
  `--client-cert`/`--client-key`, and `--tls-min`/`--tls-max` on `scan`,
  `send`, and `fuzz`: custom PEM roots added beside Mozilla roots, mutual-TLS
  client certificates, TLS 1.2/1.3 bounds, and an explicit insecure mode for
  lab targets. Invalid TLS settings fail before any network request; raw
  framing probes over HTTPS share the same TLS settings.
- **Passively audits** every exchange: 24 checks over headers, cookies,
  content-type, CSP (including malformed syntax), nosniff/clickjacking,
  SameSite/cookie prefixes, HSTS, CORS, credentials-in-URL, cache headers…
- **Actively audits** insertion points (query/body/cookie/JSON params,
  headers, path filename): reflected XSS with context-aware breakout and
  execution proof, error-based SQL injection, path traversal, open redirect,
  JWT `alg=none`, server-side template injection and expression-language
  injection — each finding carries the probe request/response as evidence.
  Template-family findings require the expression's arithmetic product in the
  response, with the literal payload absent: reflection is never reported.
- **Detects stored XSS second-order**: registers marker-bearing payloads at
  injection points, then re-fetches every discovered page and reports a marker
  that renders in an executable position. Findings anchor at the injection
  URL with both the injection and detonation exchanges; escaped storage and
  same-page reflection are not reported. (S2 phase: medium tier and up.)
- **Reaches hidden insertion points**: at the medium tier and up, values that
  contain structure (a forwarded URL, a form-encoded string, a JSON object)
  are decoded and their children audited as `outer.inner`, and each parameter
  is also tried in the other request locations (`name@param_cookie` etc.),
  synthesising a form body or `Cookie` header when the request has none.
- **Persists runs and reports deltas**: `vane scan --store <db>` records each
  run in embedded SQLite (fingerprint-keyed findings, evidence exchanges in a
  SHA-256 content-addressed blob store, per-run checkpoints, archived crawl
  pages) and prints the delta against the target's previous run — new,
  persisting, and resolved.
- **Resumes interrupted scans**: `--resume` continues the target's unfinished
  run, rehydrating archived crawl pages instead of re-crawling and reloading
  the saved passive findings instead of re-running them, then finishes the
  active stage and completes the same run.
- **Proves blind bugs out-of-band**: a self-hosted OAST listener (UDP DNS +
  TCP HTTP catch-alls) plus thirteen blind probes — SSRF, blind XXE, blind OS
  command injection, Log4Shell-style JNDI lookups across `ldap`/`ldaps`/`rmi`/
  `dns` and obfuscated expressions, OGNL and SpEL Java object-graph gadget
  chains beyond arithmetic evaluation, SSTI template-execution and SSI
  directive payloads, and code-execution sinks for PHP, server-side
  JavaScript, Perl, Ruby, and Python. A callback is Certain proof; callbacks
  that arrive after a check's wait window are correlated at end of scan.
- **Scans authenticated areas**: a login macro (form POST/GET, extra fields,
  success indicator) runs before discovery; cookies live in the HTTP stack so
  crawler and every probe carry the session, and a 401 or redirect-to-login
  triggers one shared re-login and retry.
- **Tier presets** gate everything: `passive` sends no probes at all,
  `light` runs A1, `medium` adds A2 and OAST, `intrusive` enables the full
  ladder. The activation matrix is proven by test, not promise.
- **Reports** HTML (evidence inline, OAST interactions highlighted), JSON,
  and SARIF 2.1.0. `--fail-on <severity>` is a CI gate: reports are written
  first, then the process exits 2 if any finding meets the threshold
  (`FalsePositive` never trips it). `Dockerfile` builds a slim `vane` image.
- **Extensible checks**: `vane-dsl` compiles YAML checks into active checks
  (`vane scan --checks checks/`): payload placeholders including unique
  `{marker}` and `{oast}` callback URLs, response/header/status/regex/marker
  matchers, OAST callback confirmation, inline metadata overrides, and normal
  phase gating.
- **Runs Nuclei HTTP templates**: `vane scan --nuclei-templates <file-or-dir>`
  adds ProjectDiscovery Nuclei HTTP templates alongside Vane's native YAML DSL
  (which is unchanged). Supports `variables`, `payloads` + `attack`
  (`batteringram`/`pitchfork`/`clusterbomb`), `path`/`raw` requests, helpers
  and `{{...}}` interpolation, status/size/word/regex/dsl/binary matchers with
  `condition`/`part`/`negative`/`case-insensitive` and
  `matchers-condition`, regex extractors feeding sequential multi-block
  requests, `{{interactsh-url}}` OAST callbacks, `x-vane-phase`/
  `--nuclei-phase` gating, and `info` metadata mapped to firm findings with
  deterministic synthetic issue ids in the reserved `0x4E000000` namespace.
- **Exposes an MCP control plane**: `vane mcp [--preset …]` serves the engine
  over stdio with ten tools — input presets (`list_presets`), background scan
  tasks (`start_scan`, `run_dsl_checks`, `list_tasks`, `get_task`,
  `stop_task`), filtered finding queries (`query_findings`), DSL validation
  (`validate_dsl_checks`), and a shared OAST listener (`mint_oast_payload`,
  `list_oast_interactions`). Results are structured JSON; logs stay on stderr
  so stdout is protocol-clean.
- **Names presets as data**: `presets/registry.toml` + `vane-core::preset`
  embed six built-in presets — `passive`, `light` (default), `medium`,
  `intrusive`, `ci`, and `deep` — with UUIDs, descriptions, featured/default
  flags, display order, tags, and enabled phases. `vane presets [--json]`
  lists them; every `--preset` / `vane phases` / MCP `preset` argument accepts
  a built-in id or falls back to a custom TOML path, and MCP exposes
  `list_presets`.
- **Fuzzes positions with matchers**: `vane fuzz <request-file>` reuses
  insertion-point derivation (`--list-positions`, `--position NAME|KIND:NAME`,
  `--kind`) and the scoped HTTP stack for Burp-Intruder-style `sniper`,
  `battering-ram`, `pitchfork`, and `cluster-bomb` attacks over inline or
  file-backed payload sets, ordered payload processors (`url-encode`, `base64`,
  `hex`, `uppercase`, `lowercase`, `prefix`, `suffix`, `replace`), and
  Nuclei-inspired AND-combined matchers (status, exact body size, body
  contains/any/not, regex, header). Results print as an aligned table with
  match markers or as JSON (`--json`).
- **Detects HTTP smuggling and client-side desync (A5)**: Host-scope checks run
  once per scheme/host/port at the intrusive tier using a scoped raw-probe
  primitive (still rate-limited through the HTTP stack). `smuggling.clte` and
  `smuggling.tecl` compare ambiguous CL/TE timing against a successful control
  request; `desync.client` reports a single POST whose `Content-Length` body is
  answered as a second request on the same connection. Findings are `Firm`
  with raw request/response evidence.
- **Covers 60 built-in checks across tiers** (24 passive + 36 active): the
  expanded corpus adds boolean/time-based SQLi, JWT weak-HMAC and unverified
  signatures, active CORS origin/subdomain/null probes, HTTP PUT detection,
  backup/source-file disclosure, GraphQL introspection and field suggestions,
  SSTI/SSI OAST gadgets, plus passive CSP/Content-Type/nosniff/clickjacking/
  SameSite/cookie-prefix hygiene checks — backed by 55 issue definitions.

## Quickstart

```sh
cargo build --release
cargo test

# send a raw request file against a URL (Phase 0 plumbing)
./target/release/vane send request.txt --url http://127.0.0.1:8000/

# list built-in named presets and inspect one (ids or TOML paths both work)
./target/release/vane presets
./target/release/vane phases medium

# OAST demo: a fixture with planted blind bugs, scanned end-to-end
python3 examples/oast-demo/target.py 18081 &
./target/release/vane scan http://127.0.0.1:18081/ \
  --preset examples/oast-demo/preset.toml --out /tmp/oast-report

# session demo: authenticated crawl reaches a protected page
python3 examples/session-demo/target.py 18082 &
./target/release/vane scan http://127.0.0.1:18082/ \
  --preset examples/session-demo/auth.toml --out /tmp/auth-report

# injection demo: template evaluation on /render vs plain reflection on /reflect
python3 examples/injection-demo/target.py 18083 &
./target/release/vane scan http://127.0.0.1:18083/ \
  --preset examples/injection-demo/preset.toml --out /tmp/injection-report

# code-injection demo: five runtimes, each proven by an OAST callback
python3 examples/code-injection-demo/target.py 18085 &
./target/release/vane scan http://127.0.0.1:18085/ \
  --preset examples/code-injection-demo/preset.toml --out /tmp/code-injection-report

# stored-XSS demo: a raw store detonates on revisit; an escaped one stays clean
python3 examples/stored-xss-demo/target.py 18086 &
./target/release/vane scan http://127.0.0.1:18086/ \
  --preset examples/stored-xss-demo/preset.toml --out /tmp/stored-xss-report

# insertion-depth demo: a nested query and a cookie-only sink
python3 examples/insertion-depth-demo/target.py 18087 &
./target/release/vane scan http://127.0.0.1:18087/ \
  --preset examples/insertion-depth-demo/preset.toml --out /tmp/insertion-depth-report

# delta demo: scan vulnerable then fixed into the same --store database
python3 examples/delta-demo/target.py 18088 vulnerable &
./target/release/vane scan http://127.0.0.1:18088/ \
  --preset examples/delta-demo/preset.toml --store /tmp/vane-delta.db \
  --out /tmp/delta-run1

# resume demo: Ctrl-C a store-backed scan, then re-run with --resume
python3 examples/resume-demo/target.py 18089 &
./target/release/vane scan http://127.0.0.1:18089/ \
  --preset examples/resume-demo/preset.toml --store /tmp/vane-resume.db \
  --out /tmp/resume-run1
./target/release/vane scan http://127.0.0.1:18089/ \
  --preset examples/resume-demo/preset.toml --store /tmp/vane-resume.db \
  --resume --out /tmp/resume-run2

# CI demo: SARIF report + --fail-on high exits 2 when the XSS finding is present
python3 examples/ci-demo/target.py 18090 &
./target/release/vane scan http://127.0.0.1:18090/ \
  --preset examples/ci-demo/preset.toml --out /tmp/ci-report --fail-on high

# DSL demo: YAML checks for response, marker, and OAST callback detection
python3 examples/dsl-demo/target.py 18091 &
./target/release/vane scan http://127.0.0.1:18091/ \
  --preset examples/dsl-demo/preset.toml --checks examples/dsl-demo/checks \
  --out /tmp/dsl-report --fail-on high

# Nuclei demo: HTTP templates (variables/payloads, extractor chain, OAST)
python3 examples/nuclei-demo/target.py 18098 &
./target/release/vane scan http://127.0.0.1:18098/ \
  --preset examples/nuclei-demo/preset.toml \
  --nuclei-templates examples/nuclei-demo/templates \
  --out /tmp/nuclei-report --fail-on high

# MCP demo: drive `vane mcp` over stdio (tasks, findings, DSL, OAST)
python3 examples/mcp-demo/target.py 18092 &
python3 examples/mcp-demo/client.py http://127.0.0.1:18092/

# preset demo: registry listing + named passive vs ci presets
python3 examples/preset-demo/target.py 18093 &
./target/release/vane presets
./target/release/vane scan http://127.0.0.1:18093/ \
  --preset ci --out /tmp/preset-ci-report

# fuzz demo: list positions, fuzz `q` with a payload file and matchers
python3 examples/fuzz-demo/target.py 18094 &
./target/release/vane fuzz examples/fuzz-demo/request.txt \
  --url http://127.0.0.1:18094/ --list-positions
./target/release/vane fuzz examples/fuzz-demo/request.txt \
  --url http://127.0.0.1:18094/ --preset examples/fuzz-demo/preset.toml \
  --position q --payload-file examples/fuzz-demo/payloads.txt \
  --match-status 500 --match-body VANE_SQL_ERROR

# gadget demo: JNDI / OGNL / SpEL expression gadget callbacks (A3)
python3 examples/gadget-demo/target.py 18095 &
./target/release/vane scan http://127.0.0.1:18095/ \
  --preset examples/gadget-demo/preset.toml --out /tmp/gadget-report

# smuggling demo: CL.TE / TE.CL stalls + client-side desync (intrusive A5)
python3 examples/smuggling-demo/target.py 18096 &
./target/release/vane scan http://127.0.0.1:18096/ \
  --preset examples/smuggling-demo/preset.toml --out /tmp/smuggling-report

# corpus demo: new passive hygiene + active checks from the 40→60 expansion
python3 examples/corpus-demo/target.py 18097 &
./target/release/vane scan http://127.0.0.1:18097/ \
  --preset examples/corpus-demo/preset.toml --out /tmp/corpus-report

# rewrite demo: request header injection + response header/body rewrite
python3 examples/rewrite-demo/target.py 18300 &
./target/release/vane scan http://127.0.0.1:18300/ \
  --rewrite examples/rewrite-demo/rules.toml --out /tmp/rewrite-report --fail-on high

# OpenAPI demo: unlinked GET query + POST JSON operations seeded from YAML
python3 examples/openapi-demo/target.py 18310 &
./target/release/vane scan http://127.0.0.1:18310/ \
  --openapi examples/openapi-demo/openapi.yaml --out /tmp/openapi-report --fail-on high
```

Run a scan from the library (see `vane-audit` tests for a full worked
example against a live fixture):

```rust
let findings = vane_audit::run_passive_scan(seed_url, config).await?;
```

## Workspace layout

| Crate | Role |
|---|---|
| `vane-core` | Domain model: Request/Response byte algebra, insertion points, `Phase` gating, findings, failure budgets, active-check contracts |
| `vane-api` | OpenAPI 3.x / Swagger 2.0 import (JSON/YAML): `$ref` resolution, server/basePath joining, sample parameter/body generation, and concrete seed `Request` builder for scan crawling |
| `vane-http` | Throttled hyper stack over HTTP/HTTPS (rustls + Mozilla roots): per-host slots, rate spacing, redirect policy, traffic log, probe routing by spliced target line, session cookie jar + login/re-auth, scoped raw HTTP probe primitive for framing checks, upstream HTTP proxy routing (forward + `CONNECT`, Basic auth, `no_proxy`), request/response match-replace rewrite rules (`[rewrite]`) |
| `vane-crawl` | Frontier + link extraction; URL crawler and depth-0 explicit seed-request crawling (API imports) |
| `vane-oast` | Self-hosted DNS/HTTP catch-alls, payload minting, poller, correlator |
| `vane-checks` | Passive (24) + active/blind/A5 (36) = 60 built-in checks, reflection engine, 55-definition issue catalog |
| `vane-audit` | The runner: crawl → passive → active fan-out → late OAST correlation → consolidation |
| `vane-report` | HTML/JSON/SARIF 2.1.0 renderers |
| `vane-fuzz` | Fuzzer engine: positions from insertion points, four attack types, payload sets/processors, Nuclei-inspired matchers, table/JSON results |
| `vane-dsl` | Declarative YAML check schema + interpreter (response/header/status/regex/marker matchers, `{marker}`/`{oast}` placeholders, phase gating) and additive Nuclei HTTP template compatibility (`vane-dsl::nuclei`) |
| `vane-store` | SQLite persistence: runs, fingerprint-keyed findings, SHA-256 blob store, crawl-page archive, phase checkpoints, resume primitives, delta computation |
| `vane-mcp` | MCP stdio server adapter (`rmcp` 3.x): task lifecycle, finding queries, DSL validation/execution, shared OAST payloads/interactions |
| `vane-cli` | `vane send`, `vane presets`, `vane phases`, `vane scan [--preset] [--store] [--resume] [--fail-on] [--checks] [--nuclei-templates] [--nuclei-phase] [--rewrite] [--openapi]`, `vane fuzz`, `vane mcp [--preset]`; presets accept built-in ids or TOML paths |

Data (not code): `issue-defs/*.toml` (issue definitions, Burp-parity
numeric ids, our own text), `presets/registry.toml` (named preset metadata),
and `presets/tiers/*.toml` + `presets/end-to-end/*.toml` (passive/light/
medium/intrusive plus `ci`/`deep` config diffs).

## Documentation

| Doc | Contents |
|---|---|
| [docs/00-overview.md](docs/00-overview.md) | Vision, principles, scope, success criteria |
| [docs/01-feature-map.md](docs/01-feature-map.md) | Every subsystem & feature, prioritized (P0–P3) |
| [docs/02-architecture.md](docs/02-architecture.md) | Crates, data model, trait contracts, pipeline, testing strategy |
| [docs/03-detection-catalog.md](docs/03-detection-catalog.md) | Detection catalog + check-id mapping + build order |
| [docs/04-roadmap.md](docs/04-roadmap.md) | Phased build plan with exit demos and risk register |
| [docs/05-active-audit.md](docs/05-active-audit.md) | **As-built** active-audit engine (Phase 2): insertion-point algebra, contracts, reflection, checks, probe routing, extension guide |
| [docs/06-oast.md](docs/06-oast.md) | **As-built** OAST & blind detection (Phase 3): listener, payload algebra, blind checks, late correlation, config, extension guide |
| [docs/07-sessions.md](docs/07-sessions.md) | **As-built** authenticated sessions (Phase 4a): config, cookie jar, login/re-auth, runner integration, limitations |
| [docs/08-store.md](docs/08-store.md) | **As-built** persistence, delta scans & resume (Phases 4f–4g): schema, blob store, checkpoints, delta semantics, resume flow, CLI |
| [docs/09-ci.md](docs/09-ci.md) | **As-built** CI mode & SARIF (Phase 5a): artifacts, SARIF mapping, `--fail-on` gate, Docker image |
| [docs/10-dsl.md](docs/10-dsl.md) | **As-built** declarative check DSL (Phase 5b): YAML schema, placeholders, matchers, OAST, CLI `--checks` |
| [docs/11-mcp.md](docs/11-mcp.md) | **As-built** MCP server adapter (Phase 5c): stdio transport, tool surface, task lifecycle, finding queries, DSL, OAST control plane |
| [docs/12-presets.md](docs/12-presets.md) | **As-built** named preset registry (Phase 5d): metadata schema, built-ins, resolution, CLI/MCP integration, adding presets |
| [docs/13-fuzz.md](docs/13-fuzz.md) | **As-built** fuzzer engine & CLI (`vane-fuzz`, `vane fuzz`, Phase 4h): positions, attack types, payload sets/processors, matchers, table/JSON output |
| [docs/14-gadgets.md](docs/14-gadgets.md) | **As-built** JNDI/OGNL/SpEL gadget-chain checks (Phase 4i): expanded Log4Shell/JNDI expressions, OGNL and SpEL OAST templates, evidence, gating, demo |
| [docs/15-smuggling.md](docs/15-smuggling.md) | **As-built** HTTP smuggling & client-side desync (Phase 4j): raw probe primitive, Host-scope runner support, CL.TE/TE.CL timing + control, desync two-response detection, gating, demo |
| [docs/16-check-corpus.md](docs/16-check-corpus.md) | **As-built** 40→60 check corpus expansion (Phase 5e): 20 new passive/active/OAST checks, 55 issue definitions, `#` URI encoding fix, verification, demo |
| [docs/17-nuclei.md](docs/17-nuclei.md) | **As-built** Nuclei HTTP template compatibility (Phase 5f): supported subset, matchers/extractors/variables/OAST, synthetic issue ids, loaders/CLI, limits, verification, demo |
| [docs/18-https.md](docs/18-https.md) | **As-built** HTTPS/TLS transport & controls (Phases 5g–5h): rustls/hyper-rustls connector, Mozilla roots, custom CA, mTLS, insecure mode, TLS version bounds, raw HTTPS probes, limits |
| [docs/19-http2.md](docs/19-http2.md) | **As-built** HTTP/2 transport (Phase 5i): ALPN h2 with HTTP/1.1 fallback, opt-in cleartext h2c prior knowledge, `[http]`/CLI flags, raw-probe boundary, verification, demo, limits |
| [docs/20-proxy.md](docs/20-proxy.md) | **As-built** HTTP proxy chaining (Phase 5j): forward `http://` + `CONNECT` tunnels for HTTPS/h2c/raw probes, Basic auth, `no_proxy` matching, `[proxy]`/CLI flags, error surfacing, verification, demo, limits |
| [docs/21-rewrite.md](docs/21-rewrite.md) | **As-built** match/replace rewrite rules (Phase 5k): ordered request/response rules over headers/body/all, regex capture expansion + literal bytes, `[rewrite]`/`--rewrite` TOML files, response `Content-Length` normalization, raw-probe bypass, verification, demo, limits |
| [docs/22-openapi.md](docs/22-openapi.md) | **As-built** OpenAPI/Swagger API seeding (Phase 5l): `[api]`/`--openapi` JSON+YAML specs, server/basePath + local `$ref` resolution, path/query/header/cookie params + JSON/form bodies, seed-request crawl + JSON body probe encoding, verification, demo, limits |
| docs/references/ | Burp research exports (analysis notes, BCheck DSL ref, tier presets) |

Full research artifacts live outside the repo:
`../burp-va-research/` (engine bytecode, API dumps, KB, docs) and
`../burp-analysis/` (scan-engine + AI-engine extracts).
