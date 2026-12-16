# VA Engine — Complete Feature Map

Every subsystem and feature, derived from the Burp research (`references/RESEARCH-NOTES.md`),
with a build decision and priority for each. **P0** = MVP, **P1** = v0.5, **P2** = v1.0, **P3** = later.

Legend: [B] = how Burp does it (observed), [W] = what we build.

---

## 1. Target acquisition & crawling

| Feature | [B] Burp behavior | [W] Build | Pri |
|---|---|---|---|
| Crawl engine | crawl-graph package (46 classes); site map as graph; breadth/depth driven | `crawl` crate: async BFS/prioritized frontier over the site graph | P0 |
| Crawl limits | time presets (10/30/60 min), page/depth caps | Config: wall-clock, request-count, depth caps | P0 |
| Crawl strategy | "faster" vs "deeper" presets | Frontier scoring policy enum | P1 |
| Passive crawl | everything through proxy populates site map | Channel from proxy/traffic adapters feeding site map | P1 |
| Scope | include/exclude URL patterns, protocol awareness | Scope struct (regex/glob prefixes), enforced at every send | P0 |
| Site map | graph of URL↔request/response with annotations | `sitemap` store keyed by URL+method, content-addressed | P0 |
| Form submission | auto-fills forms during crawl (detected inputs) | HTML form extraction + heuristic submit (password fields skipped) | P1 |
| Content discovery | hidden path brute-force (built-in wordlists) | Wordlist-driven path fuzz with response-similarity filtering | P2 |
| API import | OpenAPI/Swagger definitions → endpoints | API seeding shipped (Phase 5l): `vane-api` imports OpenAPI 3.x and Swagger 2.0 JSON/YAML operations into concrete seed requests (server/basePath, local `$ref`, path/query/header/cookie params, JSON/form bodies) queued into the shared crawl/audit pipeline; `[api] openapi` + `scan --openapi`; Postman/HAR/WSDL/GraphQL schema import remains roadmap | P2 |
| Auth for crawling | session handling rules, macro replay | Session profile: login macro, token extraction, re-auth on 401 | P1 |
| JS rendering | CDP-driven embedded Chromium for JS-heavy apps | Optional headless-Chromium adapter (CDP via `chromiumoxide`) | P2 |
| JS analysis | static + dynamic JS analysis with per-item time budgets | Static URL/endpoint extraction from JS; dynamic later | P2 |
| Link parsing | HTML `<a>`, sitemap.xml, robots.txt, JS-extracted URLs | Parser set: HTML, robots, sitemap, regex-from-JS | P0 |

## 2. Audit engine (core)

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Audit task model | task → auditable items → (insertion points × phases × checks) | `AuditTask` → `AuditItem` → work units; the central queue | P0 |
| **Phase/tier system** | enums P1,P2,S1 (passive) / A1–A5,S2,S3 (active); each phase owns a `config → bool` gate reading scan-type flags | `Phase` enum, each variant with `fn enabled(&ScanConfig) -> bool`; never scatter tier `if`s | P0 |
| Tier presets | JSON presets flipping 4 booleans (passive/light/medium/intrusive) | Same semantic, TOML presets | P0 |
| Phase accounting | phases record "not applicable" with reason (coverage) | `PhaseOutcome::{Ran, NotApplicable(reason), Skipped(reason)}` in results | P1 |
| **Insertion-point algebra** | (name, base value, byte-range in request) + splice + evidence highlights; 17 types | `InsertionPoint{kind, name, base_value, range}` + `Insertable` trait; byte-range model | P0 |
| IP types (17) | PARAM_URL/BODY/COOKIE/XML/XML_ATTR/MULTIPART/JSON/AMF, HEADER, PARAM_NAME_URL/BODY, ENTIRE_BODY, URL_PATH_FILENAME/FOLDER, USER/EXTENSION_PROVIDED, UNKNOWN | Same taxonomy minus AMF/Silverlight legacy; add GRAPHQL | P0 |
| IP limits | `max_insertion_points_per_base_request` (999 max) | Config cap + per-kind caps | P0 |
| Nested IPs | recursive derivation (JSON containing URL containing param) | Recursive derivation with depth bound | P1 |
| Location swapping | body↔cookie↔url parameter relocation (6 toggles) | `swap_locations()` transform stage | P2 |
| Quick-scan subset | frequently-occurring IP types for low coverage | Coverage-profile selects IP kinds | P1 |
| IP providers (ext) | `AuditInsertionPointProvider` hook | `InsertionPointProvider` trait (DSL + native) | P2 |
| Check granularity | PER_HOST / PER_REQUEST / PER_INSERTION_POINT | Same `CheckScope` enum — controls work-unit fan-out | P0 |
| Check contract | `checkName()`, `doActiveCheck(base, ip, http) → AuditResult`, `consolidateIssues()` | `trait Check { phase(), scope(), run(&mut AuditCtx) -> Vec<Finding> }` | P0 |
| Live audit | audit passive traffic in real-time via proxy | Proxy adapter → passive checks on the fly | P2 |
| Failure budgets | per-item consecutive-failure counters → skip IP at N, fail item at M (config) | Per-item `FailureBudget` struct checked in the runner loop | P1 |
| Throttling/rate | config doubles/percentages → reactive windowed emission | `governor`-style rate limiting per host + global | P0 |
| Redirect policy | follow/don't/audit-only-first (config) | `RedirectPolicy` on the scoped HTTP client | P0 |
| Session during audit | maintain session, re-auth via rules | Session profile applied by scoped client | P1 |
| Cancellation | reactive subscription disposal; pause/resume task | `CancellationToken` + task state machine (pause checkpointing) | P0 |
| Audit progress | progress callbacks (`onProgress(int)`), metrics registry (typed static counters) | `Progress` channel + `metrics` facade counters | P0 |

## 3. Detection methods (how checks detect)

| Method | [B] | [W] | Pri |
|---|---|---|---|
| Reflection analysis | payload echo + context parsing (HTML/JS/attr) | Context-aware reflection engine (parse response, locate payload, classify sink) | P0 |
| Response diffing | baseline vs payload response compare (similarity) | Structured diff (status/headers/body tokens) with noise thresholds | P1 |
| Time-based | timing deltas vs baseline; "all except time-based" preset exists | Timing stats with N-sample baselines | P1 |
| Error-based | DB/framework error signature matching | Error-signature database per backend | P1 |
| **OAST** | Collaborator: mint payload → interaction polling → correlate → attach as issue evidence | `trait Oast`; interaction store; correlator (see §4) | P1 |
| Out-of-band HTTP | external service interaction (HTTP) findings | Same OAST infra (HTTP callback) | P1 |
| DOM analysis | client-side sink analysis (DOM XSS etc.) with JS budgets | Static JS sink/source matching; taint-lite | P2 |
| Second-order | stored payload detonation on later page | Stored-payload registry + re-visit | P3 |
| Cache testing | cache poisoning/deception probes | Cache-key inference + probe sets | P3 |

## 4. OAST subsystem (Collaborator equivalent)

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Payload minting | per-task scoped client (lease object; namespaces) | `mint(meta: OastMeta) -> Payload` with per-task/per-check metadata binding | P1 |
| Interaction capture | DNS, HTTP, SMTP interactions stored server-side | Self-hosted: DNS server (trust-dns) + HTTP catch-all; optional Interactsh-compatible client | P1 |
| Polling & correlation | engine polls per task cadence; interaction → task/check/IP attribution by namespace | Poller task → correlator maps payload ID → work unit → enriches finding | P1 |
| Evidence | interactions attached to `AuditIssue` | `Finding.oast: Vec<Interaction>` | P1 |
| SMTP | email interaction capture | Skip until P3 | P3 |

## 5. Issue lifecycle

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Issue model | name/detail/background/remediation + severity(HIGH..FALSE_POSITIVE) × confidence(CERTAIN/FIRM/TENTATIVE) + evidence pairs + interactions | `Finding` with the same axes (severity, confidence, evidence, oast, cwe, issue_def_id) | P0 |
| Issue definitions | 380-entry KB as data: typeIndex, typicalSeverity, remediation, refs, CWE | `issue-defs` data crate: stable numeric IDs, same metadata (catalog: `03-detection-catalog.md`) | P0 |
| Consolidation | pairwise KEEP_BOTH/NEW/EXISTING/EXISTING+DETAILS; default grouping by typeIndex | Consolidation trait + default rule (same def + same URL param signature) | P1 |
| Verification/retest | issue verify action (also AI tool `VERIFY_ISSUE`) | Re-run the check for a finding; status transitions | P2 |
| Severity overrides | user re-classification | Finding notes + status (open/accepted/false-positive) | P1 |
| Reporting | HTML export, issue tree | HTML report (evidence inline), JSON, SARIF | P0 |
| Dedup across runs | persisted findings, delta scans | Finding fingerprints; run diffing | P2 |

## 6. HTTP stack

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Request build/mutate | byte-level splice via insertion points | `Request` as bytes + parsed views; `splice(range, payload)` | P0 |
| HTTP/2 | supported | HTTP/2 shipped (Phase 5i): hyper HTTP/2 ALPN `h2` with HTTP/1.1 fallback over HTTPS, opt-in cleartext h2c prior knowledge for `http://`, `[http]` config + `--http1`/`--h2c` flags; raw framing probes stay HTTP/1.1 | P1 |
| TLS control | custom CA, client certs, TLS versions | HTTPS/TLS shipped (Phases 5g–5h): rustls `ring` + Mozilla webpki roots; `[tls]`/CLI custom CA bundle, mTLS client cert/key, TLS 1.2/1.3 min/max bounds, explicit `insecure` lab mode; raw framing probes run over HTTPS with the same settings (cipher controls remain roadmap) | P1 |
| Proxy chaining | upstream proxies | HTTP proxy chaining shipped (Phase 5j): per-destination forward proxy for `http://` (absolute-form) and `CONNECT` tunnels for `https://`/h2c/raw probes with normal TLS inside; Basic userinfo auth; `no_proxy` matcher (domains, subdomains, IPs, CIDRs, `*`); `[proxy]` config + `--proxy`/`--no-proxy` flags; SOCKS/HTTPS proxy endpoints remain roadmap | P1 |
| Match/replace | rule-based request/response rewriting | Match-replace rewrite rules shipped (Phase 5k): ordered request/response rules over headers/body/all raw message bytes; Rust regex with `$1` capture expansion or literal byte replacement; applied inside `HttpStack::send` (request before hyper builds, response before redirects/cookies/checks/logging; body rewrite keeps `Content-Length`); `[[rewrite.rules]]` config + `--rewrite <rules.toml>` on scan/send/fuzz; validation before network; raw framing probes bypass rewriting | P2 |
| Cookie jar | per-scan cookie handling | Jar keyed by task; session profile owns it | P1 |
| Request logging | all audit traffic retained per task | Per-task traffic log (rollback-friendly, content-addressed) | P0 |

## 7. Configuration system

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Layered config | built-in ⊕ user ⊕ runtime; presets are thin diffs with UUIDs | TOML with `#[serde(default)]` + layered merge | P0 |
| Selection axis | 4 scan-type booleans → phase gates | Same semantics (`selection.toml`) | P0 |
| Execution axis | speed/accuracy, skip-ineffective, follow-redirects, maintain-session | `execution.toml` | P0 |
| IP config | 8 type toggles, quick-scan subset, ignore lists, swap toggles, caps | Same groups | P0 |
| Error thresholds | skip-IP-at-N, fail-item-at-M, pause-task counts | FailureBudget config | P1 |
| Named presets | featured/default flags, display order, icons | Preset registry (name, uuid, description, featured/default flags, display order, tags; icons deferred) — `presets/registry.toml`, `vane-core::preset`, `vane presets` | P1 |
| Config validation | schema-validated on load | `figment`/serde validation with helpful errors | P0 |

## 8. Extension & check-authoring surface

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Native checks | Java in-process (Montoya `ScanCheck`) | Rust `Check` trait implementations | P0 |
| Declarative DSL | BCheck (v2-beta): given/send/conditions/report + collaborator + IP addressing | YAML check schema + interpreter (design mirrors BCheck: `given insertion point then …`); plus additive ProjectDiscovery Nuclei HTTP template compatibility (`vane-dsl::nuclei`, `vane scan --nuclei-templates`) | P2 |
| Scripting | Rhino JS bundled | `rhai` or `deno_core` for user scripts (match/replace, custom logic) | P3 |
| WASM checks | — (none) | WASM check sandbox (differentiator; safe third-party native-speed checks) | P3 |
| Community sharing | BCheck GitHub ecosystem | Check registry format with versioning | P3 |

## 9. Agent/AI tool surface

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Tool control plane | ~60 MCP tools (crawl/audit/fuzz/issues/config CRUD, spawn subtask) | MCP server adapter over the engine library (`vane-mcp`, `vane mcp`): start/stop/list tasks, query findings, mint OAST payloads, run DSL checks | P2 |
| Dataset search/summarize | SUMMARIZE_DATASET, SEARCH_HTTP_MESSAGES | Traffic/query API with summarization | P3 |
| Subtask agents | SPAWN_SUBTASK_AGENT | Task spawn API (natural fit for our task model) | P3 |

## 10. Supporting tools (single send-path utilities)

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Fuzzer (Intruder) | payload sets, attack types, grep-match, results table | `vane-fuzz` library + `vane fuzz` CLI: positions (reuse insertion points!), 4 attack types, payload sets/processors, Nuclei-inspired status/body/regex/header/size matchers, table/JSON results | P1 |
| Repeater | manual send/edit | `send` subcommand (reads request file/STDIN) | P1 |
| Decoder | encodings/decodings/hashing | `decode` subcommand | P1 |
| Comparer | visual diff of two messages | `diff` subcommand (structured diff reused from detection) | P2 |
| Organizer | findings/file triage | Defer | P3 |
| Sequencer | token randomness analysis | Defer (statistical suite) | P3 |

## 11. Persistence & state

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Project storage | project files (embedded DB) | SQLite (findings, sitemap, traffic refs) via `sqlx` | P1 |
| Resume | task pause/resume persisted | Task checkpoints (queue state + counters) | P1 |
| Traffic retention | retained per item | Content-addressed blob store (sha256) + SQLite index | P1 |

## 12. Observability

| Feature | [B] | [W] | Pri |
|---|---|---|---|
| Metrics | typed counters registry (queue depth, requests, retries, per-phase) | `metrics` facade + Prometheus export | P1 |
| Logging | slf4j + funnel (local/remote error reporting) | `tracing` with structured events | P0 |
| Coverage report | phase not-applicable accounting | Per-task coverage matrix (phases × items × outcomes) | P1 |
| Progress UX | live task progress | indicatif TUI progress + machine-readable JSON stream | P0 |

## 13. Distribution & ops

| Feature | [W] | Pri |
|---|---|---|
| Single static binary | cargo release; musl target | P0 |
| CI mode | deterministic exit codes, SARIF out, `--fail-on severity` | P1 |
| Docker | distroless image | P1 |
| Distributed mode | external task queue (Redis/NATS) — designed for, built later | P3 |

---

## Feature dependency skeleton (what blocks what)

```
HTTP stack ──► crawl ──► site map ──► audit tasks ──► runner ──► findings ──► report
                                   │                     ▲
config system ─────────────────────┤                     ├── OAST (P1)
                                   ▼                     ├── DSL checks (P2)
                        insertion-point derivation ──────┤
                                   ▲                     └── MCP surface (P2)
                        detection methods (reflection, diff, time…)
```
