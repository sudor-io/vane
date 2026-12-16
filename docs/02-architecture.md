# VA Engine — Rust Architecture

Workspace layout, data model, trait contracts, and the audit pipeline design.
Maps every subsystem from the feature map to concrete Rust structure.

> **Read alongside [`05-active-audit.md`](05-active-audit.md)** — that file
> documents the engine *as built* (Phase 2). This file keeps the full design;
> sections marked with an "As-built status" note state what exists today vs.
> what is still planned.

## 1. Workspace layout

```
va-engine/
├── crates/
│   ├── vane-core/          # pure domain: types, phases, insertion points, config, findings
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── http/     #   Request/Response (bytes + parsed views), splice
│   │   │   ├── config/   #   layered ScanConfig, presets, validation
│   │   │   ├── phase/    #   Phase enum + gating
│   │   │   ├── insertion/#   kinds, derivation (PURE fn), nesting, swapping
│   │   │   ├── issue/    #   Finding, severity/confidence, consolidation, issue-defs
│   │   │   └── task/     #   AuditTask, AuditItem, work units, queue types
│   ├── vane-api/           # OpenAPI 3.x/Swagger 2.0 import: spec -> seed Requests
│   ├── vane-http/          # async HTTP stack: scoped clients, throttles, redirects,
│   │   └── src/          #   session profiles, traffic log, proxy chaining, rewrite rules
│   ├── vane-crawl/         # frontier, parsers (HTML/robots/sitemap/JS URLs), site map store
│   ├── vane-audit/         # the runner: pipeline, failure budgets, progress, cancellation
│   ├── vane-checks/        # check implementations (per category modules)
│   ├── vane-oast/          # payload minting, DNS/HTTP catch-alls, poller, correlator
│   ├── vane-report/        # HTML/JSON/SARIF renderers
│   ├── vane-fuzz/          # fuzzer engine: positions, attacks, processors, matchers
│   ├── vane-dsl/           # declarative YAML check DSL + Nuclei HTTP template compatibility (P2)
│   ├── vane-store/         # SQLite persistence, blob store, checkpoints (P1)
│   ├── vane-mcp/           # MCP stdio server adapter over the engine (P2)
│   └── vane-cli/           # clap CLI: scan/mcp/send/phases subcommands
├── issue-defs/           # DATA: catalog TOML (55 defs shipped; 190 catalogued)
├── presets/              # DATA: registry.toml named-preset metadata + tier/end-to-end diffs (TOML)
├── docs/                 # this documentation
└── tests/                # integration: mock-target test suite (see §8)
```

Dependency direction (strictly one-way, mirrors Burp's "dependencies flow inward"):

```
vane-cli ─► vane-audit ─► vane-checks ─► vane-core ◄─ vane-oast
   │           │                        ▲
   │           └─► vane-crawl ─► vane-http ─┘
   ├─► vane-report / vane-store / vane-dsl
   ├─► vane-mcp ─► vane-audit / vane-dsl / vane-oast
   └─► vane-fuzz ─► vane-core / vane-http
```

**As-built status (Phases 5g–5l):** `vane-http` speaks HTTP/1.1 and HTTP/2
over `http://` and `https://` via `hyper-rustls` + rustls (`ring` provider,
bundled Mozilla `webpki-roots`): HTTPS negotiates `h2`/`http/1.1` via ALPN, and
cleartext h2c prior knowledge is opt-in via `[http]`/`--h2c` (see
[`19-http2.md`](19-http2.md)). `[tls]` controls custom PEM CA bundles, mTLS
client certs, TLS 1.2/1.3 bounds, and an explicit insecure lab mode; raw
framing probes remain HTTP/1.1 and run over HTTPS with the same TLS config —
see [`18-https.md`](18-https.md). `[proxy]` routes destinations through one
upstream HTTP proxy (absolute-form forward requests for `http://`, `CONNECT`
tunnels for `https://`/h2c/raw probes, Basic auth from URL userinfo,
`no_proxy` host matching) while keeping every request on the same scoped
`HttpStack` — see [`20-proxy.md`](20-proxy.md). `[rewrite]` applies ordered
request/response match-replace rules inside the shared stack (request rules
before hyper builds the outbound message, response rules before redirects,
cookies, checks, and traffic logging; body rewrites keep framing consistent)
while raw framing probes bypass rewriting — see
[`21-rewrite.md`](21-rewrite.md). `vane-api` imports OpenAPI 3.x/Swagger 2.0
JSON/YAML operations as concrete seed requests (server/basePath, local `$ref`
resolution, path/query/header/cookie params, JSON/form bodies) that
`vane-crawl` fetches at depth 0 through the same stack so API endpoints enter
passive/active checks, evidence, store archives, and reports — see
[`22-openapi.md`](22-openapi.md).

**As-built status (Phase 5f):** `vane-dsl::nuclei` adds a ProjectDiscovery
Nuclei HTTP template compatibility layer beside the native YAML DSL; templates
compile to Host-scope `ActiveCheck`s with deterministic synthetic issue ids —
see [`17-nuclei.md`](17-nuclei.md).

**As-built status (Phase 5c):** `vane-mcp` is a thin rmcp 3.x server adapter
over the engine library (stdio only; see [`11-mcp.md`](11-mcp.md)). It owns task
lifecycle state and a session-shared OAST listener; scans run on dedicated
current-thread runtimes because the runner future carries an optional
`&Store` and is not `Send`.

**As-built status (Phase 4h):** `vane-fuzz` is the reusable single-send-path
fuzzer engine (positions from insertion-point derivation, four Intruder-style
attacks, payload processors, Nuclei-inspired matchers) behind `vane fuzz` — see
[`13-fuzz.md`](13-fuzz.md).

## 2. Core data model (`vane-core`)

```rust
// ---- HTTP (immutable, bytes-backed, cheap clones) ----
// (as-built: std::sync::OnceLock, not OnceCell — parsed views must be
//  Send+Sync for the boxed active-check futures)
pub struct Request  { raw: Bytes, parsed: OnceLock<ParsedRequest> }   // headers, path, query, body
pub struct Response { raw: Bytes, parsed: OnceLock<ParsedResponse>, meta: ResponseMeta /* timings, peer */ }
pub struct HttpExchange { pub request: Request, pub response: Option<Response>, pub annotations: Annotations }

// ---- Phases (the tier ladder) ----
pub enum Phase {
    // passive
    P1, P2, S1,
    // active, escalating intrusiveness
    A1, A2, A3, A4, A5, S2, S3,
}
impl Phase {
    pub fn enabled(&self, cfg: &ScanConfig) -> bool { /* reads selection flags */ }
    pub fn is_passive(&self) -> bool { matches!(self, Phase::P1 | Phase::P2 | Phase::S1) }
    pub fn order(&self) -> u8 { /* pipeline ordering */ }
}

// ---- Insertion points ----
pub enum InsertionKind { ParamUrl, ParamBody, ParamCookie, ParamJson, ParamXml, ParamXmlAttribute,
    ParamMultipart, ParamNameUrl, ParamNameBody, Header, EntireBody, UrlPathFilename,
    UrlPathFolder, UserProvided, ExtensionProvided, GraphQl }
pub struct InsertionPoint {
    pub kind: InsertionKind,
    pub name: String,
    pub base_value: Vec<u8>,
    pub range: Range<usize>,          // byte offsets into the base request
}
pub trait Insertable {
    fn splice(&self, base: &Request, payload: &[u8]) -> Request;
    fn highlights(&self, payload: &[u8]) -> Vec<Range<usize>>;   // evidence ranges
}
pub fn derive_insertion_points(req: &Request, cfg: &IpConfig) -> Vec<InsertionPoint>; // PURE

// ---- Findings ----
pub struct Finding {
    pub issue_def_id: u32,            // stable numeric id (Burp: typeIndex analog)
    pub name: String,
    pub severity: Severity,           // High | Medium | Low | Info | FalsePositive
    pub confidence: Confidence,       // Certain | Firm | Tentative
    pub detail: String, pub remediation: String,
    pub url: Url,
    pub evidence: Vec<HttpExchange>,
    pub oast: Vec<OastInteraction>,
    pub cwe: Option<String>,
    pub fingerprint: FindingFingerprint, // dedup key
}

// ---- Tasks ----
pub struct AuditTask { pub id: TaskId, pub scope: Scope, pub config: ScanConfig, /* … */ }
pub struct AuditItem  { pub base: HttpExchange, pub insertion_points: Vec<InsertionPoint> }
pub enum WorkUnit { Host(TaskId, HostId), Request(TaskId, ItemId),
                    InsertionPoint(TaskId, ItemId, IpId) }   // ← CheckScope fan-out
```

## 3. Trait contracts

> **As-built status (Phase 2, commit 7e9119f):** the passive/active check and
> scoped-HTTP contracts are *implemented*, with two deviations from the sketch
> below — no `#[async_trait]` (plain `Pin<Box<dyn Future>>`), and `AuditHttp`
> takes no policy argument: the `StackAuditHttp` impl binds throttle/redirect/
> traffic policy at construction, so checks *cannot* bypass it. Exact
> signatures: [`05-active-audit.md`](05-active-audit.md) §2 and
> `crates/vane-core/src/active.rs`. **Phase 3 (as-built):** the `Oast` trait
> ships in `vane-core/src/oast.rs` with a self-hosted listener in `vane-oast`;
> `ActiveCheckContext` carries `insertion_points` and `oast: Option<&dyn Oast>`
> ([`06-oast.md`](06-oast.md)). Consolidation still uses
> `default_consolidation` on finding fingerprints.

```rust
// A check: pure decision logic + I/O through the context
#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;
    fn phase(&self) -> Phase;
    fn scope(&self) -> CheckScope;                       // Host | Request | InsertionPoint
    fn issue_def(&self) -> &'static IssueDef;
    async fn run(&self, ctx: &mut AuditCtx) -> Vec<Finding>;
}

// Scoped HTTP: checks CANNOT bypass politeness/session/redirect policy
#[async_trait]
pub trait HttpStack: Send + Sync {
    async fn send(&self, req: Request, policy: &SendPolicy) -> Result<Response>;
}

// OAST (as-built — see 06-oast.md)
pub trait Oast: Send + Sync {
    fn mint(&self, spec: OastSpec) -> OastPayload;      // binds issue/url/parameter
    fn timeout(&self) -> Duration;
    fn wait_any<'a>(&'a self, ids: &'a [String], timeout: Duration) -> OastWaitFuture<'a>;
    fn late_interactions(&self) -> Vec<(OastSpec, Vec<OastInteraction>)>;
}

// Consolidation
pub trait Consolidator { fn merge(&self, new: &Finding, existing: &Finding) -> ConsolidationAction; }
pub enum ConsolidationAction { KeepBoth, KeepNew, KeepExisting, MergeDetails(String) }
```

## 4. The audit pipeline (`vane-audit`)

> **As-built status:** `run_scan_with_oast` (and `run_passive_scan`, which
> delegates to it) implements crawl → passive → active fan-out → late OAST
> correlation → consolidation today (sequential per phase, `CheckScope`-based
> fan-out, RefCell failure budgets). The streaming / `for_each_concurrent` /
> cancellation-token shape below is the Phase 4+ target. **Phase 4j:**
> Host-scope active checks execute once per scheme/host/port authority on the
> first observed page (A5 smuggling/desync probes use this path and the
> stack's raw-probe primitive); OAST is per-request and its callbacks are
> flushed after the active stage (see `crates/vane-audit/src/lib.rs`).
> **Phase 4a:**
> when `[session] enabled`, the runner logs in through the stack before
> crawling; the stack owns the cookie jar and a one-shot re-auth on
> 401/403/redirect-to-login ([`07-sessions.md`](07-sessions.md)).

```rust
pub async fn run_audit(task: AuditTask, deps: Deps) -> ScanReport {
    let phases: Vec<Phase> = Phase::ALL.iter().filter(|p| p.enabled(&task.config)).collect();
    let cancel = CancellationToken::new();               // pause/resume/stop
    crawl_stream(&task, &deps)                           // Stream<AuditItem>
        .map(|item| attach_insertion_points(item, &task.config))
        .for_each_concurrent(task.config.execution.parallelism, |item| async move {
            for phase in &phases {
                for check in deps.checks.for_phase(*phase) {
                    let budget = deps.budgets.for(&item);        // consecutive-failure counters
                    if budget.exhausted() { record_skip(&item, phase, check); continue; }
                    let mut ctx = AuditCtx::new(&item, check.scope(), &deps);
                    match check.run(&mut ctx).await {
                        Ok(findings) => { deps.store.add(findings).await; budget.reset(); }
                        Err(e) => { budget.count_failure(e); record_error(&item, phase, check, e); }
                    }
                    if cancel.is_cancelled() { record_pause_point(&item, phase); return; }
                }
            }
        })
        .await;
    deps.oast.flush_correlations().await;                // late OAST findings
    consolidate_all(&deps.store).await                   // dedup pass
}
```

Key properties inherited from the research:
- **Pause/resume** = token + recorded (item, phase, check) cursor → checkpoint to store.
- **Failure budgets**: per-item counters; `skip_insertion_point_at` / `fail_item_at` from config.
- **Coverage accounting**: every skip/error/not-applicable is a first-class record, not a lost log line.
- **Politeness**: per-host `Semaphore` + global rate limiter live inside the `HttpStack`, invisible to checks.

## 5. Check implementation skeleton (`vane-checks`)

```rust
// example: reflected XSS probe (simplified)
pub struct ReflectedXss;
#[async_trait]
impl Check for ReflectedXss {
    fn id(&self) -> &'static str { "xss.reflected" }
    fn phase(&self) -> Phase { Phase::A2 }
    fn scope(&self) -> CheckScope { CheckScope::InsertionPoint }
    fn issue_def(&self) -> &'static IssueDef { &defs::XSS_REFLECTED }
    async fn run(&self, ctx: &mut AuditCtx) -> Vec<Finding> {
        let mut findings = vec![];
        for probe in PROBES {                            // e.g. unique-marker canaries
            let req = ctx.insertion_point().splice(&ctx.base_request(), probe.bytes());
            let resp = ctx.http().send(req, &ctx.policy()).await.ok()?;
            if let Some(sink) = find_reflection(&resp, probe.marker()) {  // context-aware
                if sink.allows_execution(probe.context_breaks()) {
                    findings.push(ctx.finding(confidence_from_sink(&sink)).with_evidence(/*…*/));
                }
            }
        }
        findings
    }
}
```

Check categories (modules): `injection/` (SQL, LDAP, XPath, command, template),
`xss/`, `traversal/`, `ssrf_oast/`, `headers/` (CSP, cookies, HSTS, CORS),
`jwt/`, `deserialization/`, `graphql/`, `ws/`, `config/` (debug endpoints, PUT),
`dom/` (P2), `cache/` (P3).

## 6. Configuration shape

```
presets/
├── registry.toml                        # named metadata: id/name/uuid/description/flags/order/tags/file
├── tiers/passive.toml, light.toml, medium.toml, intrusive.toml   # selection axis (+ deep insertion knobs)
└── end-to-end/ci.toml, deep.toml        # product presets (execution + crawl caps + OAST)
```

**Phase 5d as-built:** `presets/registry.toml` and the config diffs are
embedded in `vane-core::preset` behind a validated `PresetRegistry` and shared
`resolve_preset` (built-in id or TOML path), used by `vane presets`,
`vane phases`, `vane scan --preset`, and MCP `list_presets` / `preset`
arguments — see [`12-presets.md`](12-presets.md). Separate coverage/crawl
overlay files remain roadmap.
```toml
# tiers/light.toml — thin diff, Burp-style
[selection]
passive = true
light_active = true
medium_active = false
intrusive_active = false

[execution]
speed = "normal"            # fast | normal | thorough
accuracy = "balanced"       # minimise_false_positives | balanced | minimise_false_negatives
follow_redirects = true
skip_ineffective = true

[insertion_points]
max_per_request = 120
kinds = ["param_url", "param_body", "param_cookie", "param_json"]

[failure_budget]
skip_insertion_point_after = 2
fail_item_after = 2
```

## 7. Crate choices (current thinking)

| Concern | Crate | Why |
|---|---|---|
| async runtime | tokio (+ util) | cancellation tokens, semaphores |
| HTTP client | hyper + hyper-util (thin wrapper) | full control over h1/h2, forward/CONNECT proxy routing (`Matcher` for `no_proxy`), TLS timing |
| TLS | rustls + webpki roots | Mozilla roots by default; custom CA bundle, mTLS client certs, TLS 1.2/1.3 bounds, explicit insecure mode |
| parsing | `html5ever`, `serde_json`, `quick-xml`, `url` | spec-grade |
| config | serde + figment (layered TOML/env) | preset diffing |
| persistence | sqlx (SQLite) + sha2 blob store | resume + delta scans |
| CLI | clap + indicatif + tracing-subscriber | UX |
| rate limiting | governor | per-host + global |
| DNS (OAST) | hickory-dns (trust-dns successor) | self-hosted canary |
| DSL (P2) | serde_yaml + hand-rolled interp over typed AST | BCheck-inspired |
| MCP surface (P2) | rmcp 3.x (official Rust SDK; as-built in `vane-mcp`) | agent control plane |

## 8. Testing strategy (critical for a scanner)

1. **Mock-target test suite**: local axum servers per vulnerability fixture —
   deterministic, CI-runnable (scanner's unit of truth is behavior against a vuln).
2. **Golden traffic logs**: recorded exchanges → replay into check logic (pure tests).
3. **Property tests** (proptest): insertion-point derivation round-trips
   (splice(original) == original), config merge associativity, fingerprint stability.
4. **Coverage assertions**: each preset must produce an expected phase×check activation matrix.
5. **Fuzz the parsers** (cargo-fuzz on HTML/JSON/XML request parsing) — we parse hostile input.

## 9. Non-goals / explicit decisions

- No in-process untrusted-code extensions at v1 (DSL + WASM later).
- No GUI before v1.0; CLI + JSON stream is the interface.
- No distributed mode until the single-node model is proven (but the task/store
  boundaries are designed so a Redis/NATS queue can replace the in-process one).
- Severity confidence axes and evidence-rich findings are mandatory from day one —
  retrofitting evidence into findings is the classic scanner mistake.
