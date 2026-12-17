# Vane Architecture

Vane is a Rust workspace organized around a pure domain crate, a single scoped
HTTP I/O stack, an audit runner, and adapters for CLI, reporting, storage,
extensions, and MCP. This document describes the architecture as implemented in
v0.1.0 and separates it from future plans.

## 1. Workspace layout

```text
vane/
├── crates/
│   ├── vane-core/      # pure domain: requests/responses, config, phases,
│   │                   #   insertion points, findings, issue catalog contracts
│   ├── vane-api/       # OpenAPI 3.x / Swagger 2.0 import -> seed Requests
│   ├── vane-http/      # scoped hyper HTTP stack, TLS/HTTP2, proxy, rewrite,
│   │                   #   sessions/cookies, traffic log, raw framing probes
│   ├── vane-crawl/     # URL frontier, HTML/robots/sitemap parsing, seed crawling
│   ├── vane-audit/     # scan runner: crawl -> passive -> active -> revisit ->
│   │                   #   late OAST -> consolidation, persistence integration
│   ├── vane-checks/    # built-in passive/active/blind/gadget/smuggling checks,
│   │                   #   reflection engine, embedded TOML issue catalog
│   ├── vane-oast/      # self-hosted DNS/HTTP catch-alls, payloads, correlator
│   ├── vane-report/    # HTML, JSON, and SARIF 2.1.0 renderers
│   ├── vane-store/     # SQLite store, evidence blob store, crawl archive,
│   │                   #   checkpoints, delta computation
│   ├── vane-dsl/       # native YAML check DSL + Nuclei HTTP template subset
│   ├── vane-fuzz/      # fuzzer engine and matchers
│   ├── vane-mcp/       # MCP stdio server adapter (rmcp 3.x)
│   └── vane-cli/       # `vane` binary: scan/send/fuzz/mcp/presets/phases
├── issue-defs/         # embedded TOML issue definitions (55 definitions)
├── presets/            # registry.toml, tier presets, end-to-end presets
├── examples/           # runnable local targets and demos
├── docs/               # user and developer documentation
└── .github/workflows/  # CI workflow
```

### Dependency direction

```text
vane-cli ──► vane-audit ──► vane-checks ──► vane-core
   │             │
   │             ├──► vane-api
   │             ├──► vane-crawl ──► vane-http ──► vane-core
   │             ├──► vane-oast
   │             └──► vane-store
   ├──► vane-report / vane-dsl / vane-fuzz
   └──► vane-mcp ──► vane-audit / vane-dsl / vane-oast
```

`vane-core` contains no network or persistence I/O. All scanner traffic flows
through `vane-http` and the `AuditHttp` contract so checks cannot bypass
throttling, redirect policy, session handling, or the traffic log.

## 2. Core data model

### HTTP messages

`vane-core::http` stores requests and responses as immutable `Bytes` with lazily
parsed views (`OnceLock`). Requests carry their destination `Url` separately
from the raw request bytes; parsing exposes method, target, headers, and body
range. This byte-range model lets insertion points and rewrite rules operate
without reserializing the whole message.

### Phases and presets

`Phase` contains passive phases (`P1`, `P2`, `S1`) and active phases (`A1`–`A5`,
`S2`, `S3`). Each phase has an `enabled(&ScanConfig)` gate derived from the
selection flags. Presets are TOML diffs merged over defaults; built-in preset
metadata is embedded from `presets/registry.toml`.

### Insertion points

```rust
pub struct InsertionPoint {
    pub kind: InsertionKind,
    pub name: String,
    pub base_value: Vec<u8>,
    pub range: Range<usize>,
    pub prefix: Vec<u8>,
    pub create_form_body: bool,
}
```

`derive_insertion_points` is a pure function over the request and
`InsertionPointConfig`. Supported kinds include query, form body, JSON, cookie,
header, entire-body, and path-filename points. Nested extraction and location
swapping are implemented as transform stages; all points preserve a byte range
whose splice round-trips to the original request.

### Findings and issue definitions

Findings include an internal numeric issue definition ID, issue name, severity
(`High`, `Medium`, `Low`, `Info`, `FalsePositive`), confidence (`Certain`,
`Firm`, `Tentative`), URL, optional parameter, detail/remediation text, evidence
exchanges, OAST interactions, CWE tags, and a fingerprint used for
consolidation and cross-run deltas.

Issue metadata is stored in `issue-defs/*.toml` and embedded into the binary.
Each definition provides a stable ID, slug, name, typical severity, CWE list,
phase, summary, and reference links.

## 3. Runtime pipeline (`vane-audit`)

1. **Configuration and stack setup** — `HttpStack::new(&ScanConfig)` validates
   TLS, HTTP, proxy, and rewrite configuration before network work. If
   `[api] openapi` is set, `vane-api` parses and validates the spec before store
   or network activity.
2. **Store setup** — store-backed scans open or resume the run and allocate an
   ID; non-store scans keep state in memory.
3. **Session login** — when `[session] enabled`, the runner performs the login
   macro through the stack and records session outcome.
4. **Discovery** — `vane-crawl` fetches the start URL, queued seed requests
   (for example OpenAPI operations), robots-declared sitemaps, and discovered
   same-origin links. Pagination/limits apply, and pages are archived when a
   store is attached. API seed requests preserve method, headers, and body.
5. **Passive stage** — request-scope passive checks evaluate each observed
   exchange; findings are collected and persisted to the store snapshot.
6. **Active stage** — active checks are selected by enabled phases. Host-scope
   checks run once per scheme/host/port authority; Request-scope checks run once
   per page; InsertionPoint-scope checks fan out over derived insertion points
   with per-item `FailureBudget` accounting. Every probe uses `AuditHttp`.
7. **Second-order revisit** — if the S2 phase is enabled, registered stored
   probes are checked by re-fetching discovered pages and inspecting executable
   response contexts.
8. **Late OAST correlation** — callbacks arriving after check wait windows are
   converted into findings when they carry valid metadata.
9. **Consolidation and reporting** — findings are consolidated by fingerprint;
   the runner returns sitemap, findings, crawl errors, coverage, and session
   info. The CLI writes HTML, JSON, and SARIF reports.

### Audit contracts

Active checks implement `ActiveCheck` and receive `ActiveCheckContext` with the
base exchange, insertion point(s), issue catalog, `AuditHttp`, optional `Oast`,
and optional stored-probe registry. `AuditHttp` exposes `send` and `send_raw`
for framing probes; checks do not own HTTP clients or sockets.

## 4. HTTP stack (`vane-http`)

- **Client:** `hyper` + `hyper-util` legacy client over `hyper-rustls` and
  `rustls` (`ring` provider), with `webpki-roots` Mozilla roots.
- **Protocols:** HTTP/1.1 by default; HTTPS offers ALPN `h2` + `http/1.1`;
  opt-in `h2c = true` adds a cleartext HTTP/2 prior-knowledge client.
- **TLS configuration:** custom PEM CA bundles, client certificate/key (mTLS),
  TLS 1.2/1.3 bounds, explicit `insecure` lab verifier.
- **Proxy routing:** per-request routing via `hyper-util` `Matcher` semantics;
  plain HTTP uses forward absolute-form requests; HTTPS, h2c, and raw probes use
  HTTP/1.1 `CONNECT` tunnels; Basic auth derives from URL userinfo; `no_proxy`
  matches domains, subdomains, IPs, CIDRs, and `*`.
- **Rewrite rules:** ordered request/response rules compiled at stack init;
  request rules run before hyper builds the outbound request; response rules run
  before redirects, cookies, traffic logging, and checks; raw probes bypass
  rules.
- **Sessions:** cookie jar with domain/path/secure/expiry support; login and
  one-shot re-auth coordinated through an epoch guard.
- **Politeness:** global minimum send interval and per-host concurrency slots
  acquired around sends; redirect walking and timeout handling happen in the
  stack.
- **Raw framing probes:** `send_raw` sends exact payload bytes over a fresh TCP
  (or TLS) stream and parses HTTP/1.x response statuses; used by smuggling and
  desync checks.

## 5. Checks, OAST, and extensions

- **Built-in corpus:** `vane-checks` implements passive, active, blind OAST,
  gadget-chain, and smuggling/desync checks (see
  [`03-detection-catalog.md`](03-detection-catalog.md)).
- **OAST:** `vane-oast` runs a UDP DNS catch-all and TCP HTTP catch-all, mints
  payload IDs bound to finding metadata, stores interactions, and offers
  wait/late-interaction correlation used by blind checks.
- **DSL:** `vane-dsl` loads YAML checks into `ActiveCheck` implementations; the
  `nuclei` module provides a subset-compatible Nuclei HTTP template compiler.
- **Fuzzer:** `vane-fuzz` reuses insertion-point derivation and the HTTP stack
  to execute sniper, battering-ram, pitchfork, and cluster-bomb attacks with
  payload processors and matchers.
- **MCP:** `vane-mcp` exposes preset lookup, background scan tasks, finding
  queries, DSL validation/run, and shared OAST payload/interaction tools over
  newline-delimited JSON-RPC on stdio.

## 6. Configuration surface

`ScanConfig` is TOML with section-level `#[serde(default)]` defaults and overlay
merging. Implemented sections:

| Section | Purpose |
|---|---|
| `selection` | Passive/light/medium/intrusive tier flags and optional selected issues |
| `execution` | Parallelism, rate limit, per-host concurrency, request timeout, redirects, crawl limits |
| `insertion_points` | Kinds, caps, nested derivation, location swapping, skip list |
| `failure_budget` | Consecutive-failure thresholds |
| `oast` | Listener enablement, zone, advertised host, wait window, bind addresses |
| `session` | Login macro, fields, cookies, success checks, re-auth |
| `tls` | Insecure mode, CA file, client cert/key, min/max versions |
| `http` | `http2`, `h2c` |
| `proxy` | Proxy URL and `no_proxy` entries |
| `rewrite` | Ordered request/response rewrite rules |
| `api` | OpenAPI/Swagger spec path |

Presets in `presets/tiers/` and `presets/end-to-end/` supply thin TOML diffs;
custom TOML paths are accepted wherever a preset argument is supported.

## 7. Persistence and reporting

- `vane-store` uses SQLite (via `rusqlite`, bundled SQLite) with tables for
  runs, findings, finding evidence, crawl pages, content-addressed blobs, and
  checkpoints. Schema migration from v1 to v2 is supported.
- `vane-report` renders self-contained HTML, structured JSON, and SARIF 2.1.0
  logs. SARIF maps severity to levels, carries CWE tags as tags/properties, and
  emits partial fingerprints per finding.

## 8. Testing and verification approach

The repository contains unit tests, inline fixture tests, and end-to-end tests
that run local HTTP/TLS/TCP fixtures, including proxy, HTTP/2, session, OAST,
store/resume, fuzz, MCP, DSL, Nuclei, smuggling, rewrite, and OpenAPI paths.
CI runs `cargo fmt --all -- --check`, clippy with warnings denied,
`cargo test --workspace`, and `cargo build --release`.

Internal fixture tests verify expected behavior against locally authored
targets; they are not independent evidence of real-world detection accuracy or
production readiness. Independent vulnerable-lab testing and benchmarking are
planned in [`04-roadmap.md`](04-roadmap.md).

## 9. Current non-goals and planned areas

- No GUI, distributed queue, headless DOM execution, or exploit generation.
- No arbitrary untrusted in-process extensions; declarative checks and a future
  sandbox are preferred.
- API import currently supports one OpenAPI/Swagger spec per scan with local
  `$ref`s and JSON/form bodies; other schema formats and request collections are
  future work.
- Planned work is tracked in [`04-roadmap.md`](04-roadmap.md) and
  [`01-feature-map.md`](01-feature-map.md).
