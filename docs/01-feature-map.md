# Vane Feature Map

This document summarizes Vane's implemented functionality and the areas
explicitly left for future work. It reflects the v0.1.0 source tree.

## 1. Implemented capabilities

### Target acquisition and crawling

| Capability | Status | Notes |
|---|---|---|
| URL crawling | Implemented | Same-origin, depth/page/time-capped discovery over HTML links, `robots.txt`, and sitemaps |
| API seed requests | Implemented | OpenAPI 3.x and Swagger 2.0 JSON/YAML import creates depth-0 requests with methods, headers, parameters, and bodies |
| Request replay utility | Implemented | `vane send` sends a raw HTTP request file through the shared stack |
| Authenticated crawling | Implemented | Login macro, cookie jar, session truth reporting, and shared re-auth on 401/403 or login redirects |
| Pre-seeded cookies | Implemented | Configured via `[session.cookies]` |
| Same-origin scope enforcement | Implemented | Applied to crawled URLs and explicit seed requests |

### Audit engine

| Capability | Status | Notes |
|---|---|---|
| Tier and phase selection | Implemented | Passive phases (`P1`, `P2`, `S1`) and active phases (`A1`–`A5`, `S2`, `S3`) gated by preset/configuration |
| Built-in named presets | Implemented | `passive`, `light` (default), `medium`, `intrusive`, `ci`, `deep`; custom TOML paths accepted |
| Insertion-point derivation | Implemented | Byte-range insertion points for query, form body, cookies, JSON, headers, entire body, and path filename |
| Nested insertion points | Implemented | Recursive derivation with configurable depth |
| Location swapping | Implemented | Relocate parameters across request locations with generated form bodies/cookies where needed |
| Check scopes | Implemented | `Host`, `Request`, and `InsertionPoint` work-unit fan-out |
| Failure budgets | Implemented | Per-item consecutive failure thresholds and insertion-point abandonment |
| Second-order stored XSS revisit | Implemented | Marker registry consumed by a revisit pass after active probing |
| Coverage accounting | Implemented | Per-phase run/skip/finding counters and skip reasons |
| Cancellation and resumability | Implemented | Cancellation token in the runner; checkpointed resume with `--store`/`--resume` |
| JSON-body probe encoding | Implemented | Active probes re-quote/escape JSON string insertion ranges so mutated bodies remain valid JSON |

### Detection methods and check corpus

| Capability | Status | Notes |
|---|---|---|
| Passive checks | Implemented | 24 built-in checks: headers, CSP, cookies, HSTS, content-type, cache, credentials, CSRF, CORS, session/info checks |
| Active reflection checks | Implemented | Context-aware reflected XSS and template/expression injection checks |
| Error/boolean/time-based SQLi | Implemented | Error signatures, differential boolean pairs, and timing thresholds |
| Path traversal and open redirects | Implemented | Insertion-point checks with evidence |
| JWT checks | Implemented | `alg=none`, unverified signatures, weak HMAC secrets |
| CORS probes | Implemented | Arbitrary origin, subdomain origin, and `null` origin probes |
| GraphQL checks | Implemented | Introspection and field-suggestion detection |
| Disclosure and method checks | Implemented | Backup files, source artifacts, HTTP PUT advertisement |
| Out-of-band checks | Implemented | Self-hosted DNS/HTTP OAST + 13 blind probes for SSRF, XXE, command injection, JNDI, OGNL/SpEL, SSTI/SSI, and five language code-injection families |
| HTTP smuggling/desync | Implemented | Intrusive Host-scope CL.TE/TE.CL timing checks and client-side desync probe using raw framing |
| Corpus totals | Implemented | 60 built-in checks (24 passive + 36 active) backed by 55 issue definitions in `issue-defs/*.toml` |

### OAST subsystem

| Capability | Status | Notes |
|---|---|---|
| Listener | Implemented | Self-hosted UDP DNS catch-all and TCP HTTP catch-all in `vane-oast` |
| Payload minting | Implemented | Unique payload IDs bound to issue, URL, parameter, and detail metadata |
| Correlation | Implemented | Wait windows plus end-of-scan late interactions |
| Evidence attachment | Implemented | OAST interactions are attached to findings and reports |
| SMTP interactions | Not implemented | Not currently collected |

### HTTP stack and transport

| Capability | Status | Notes |
|---|---|---|
| HTTP/1.1 | Implemented | Shared hyper stack with redirects, rate limiting, per-host limits, timeouts, cookies, and traffic log |
| HTTP/2 over TLS | Implemented | ALPN `h2` with HTTP/1.1 fallback |
| Cleartext h2c | Implemented | Opt-in prior knowledge for `http://` |
| HTTPS/TLS controls | Implemented | rustls `ring` provider, Mozilla roots, custom CA bundles, mTLS client certs, TLS 1.2/1.3 bounds, explicit lab insecure mode |
| Upstream HTTP proxy | Implemented | Forward proxy for `http://`, `CONNECT` tunnels for HTTPS/h2c/raw probes, Basic userinfo auth, `no_proxy` matching |
| Request/response rewrite rules | Implemented | Ordered regex/literal rules over headers, body, or entire raw message; response `Content-Length` normalized when body length changes |
| Raw framing probes | Implemented | HTTP/1.1 raw probes (plain/HTTPS) with shared politeness slots; bypass rewrite rules |
| Session cookie jar | Implemented | Domain/path/secure/expiry handling and configured globals |
| Traffic log | Implemented | Per-stack exchange log used for evidence and debugging |

### Configuration and extensions

| Capability | Status | Notes |
|---|---|---|
| Layered TOML config | Implemented | `ScanConfig` sections with preset overlays and CLI overrides |
| Preset registry | Implemented | Embedded `presets/registry.toml` metadata plus tier/end-to-end TOML diffs |
| Declarative YAML DSL | Implemented | `--checks` loads single or multi-document YAML checks with placeholders, matchers, OAST, metadata overrides, and phase gating |
| Nuclei HTTP template subset | Implemented | `--nuclei-templates` supports common HTTP templates, variables/payloads, matchers, regex extractors, OAST interactsh placeholders, and phase gating |
| Fuzzer | Implemented | `vane-fuzz` / `vane fuzz`: position discovery/selection, four attack modes, payload processors, matchers, table/JSON output |
| MCP stdio server | Implemented | `vane mcp`: task lifecycle, findings queries, DSL validation/execution, shared OAST payloads/interactions, preset listing |

### Reporting and operations

| Capability | Status | Notes |
|---|---|---|
| HTML reports | Implemented | Self-contained evidence-focused report |
| JSON reports | Implemented | Structured target/findings/report model |
| SARIF 2.1.0 | Implemented | Rules/results with CWE tags, severity levels, partial fingerprints |
| CI severity gate | Implemented | `--fail-on <severity>` exits 2 after writing reports |
| SQLite store | Implemented | `--store <db>` records runs, findings, evidence blobs, crawl pages, and checkpoints |
| Delta scans | Implemented | New/persisting/resolved classification vs. prior finished run |
| Scan resume | Implemented | `--resume` with store restores crawl pages/passive snapshot and continues active stage |
| Dockerfile | Implemented | Multi-stage build with slim runtime image |
| GitHub Actions CI | Implemented | Formatting, clippy, workspace tests, and release build |

## 2. Future candidates

These are not implemented in v0.1.0 and should not be relied upon:

- Independent validation and scoring harnesses for vulnerable labs and
  cross-tool comparisons
- Per-check positive/negative fixture matrix and parser/target fuzzing
- Postman collection, HAR, WSDL/SOAP, and GraphQL schema import
- Schema-aware multi-example/boundary request generation beyond single samples
- Static/dynamic JavaScript endpoint and DOM analysis; headless browser support
- Content discovery with wordlists and response-similarity filtering
- Form auto-submission during crawling
- Scripting engine or WASM check sandbox
- Distributed scan queue mode
- Verification/retest workflows and issue status transitions in the CLI
- Metrics export (Prometheus) and a full coverage matrix report
- Multi-platform prebuilt release artifacts and reproducible build attestations
