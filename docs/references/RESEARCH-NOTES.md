# Burp Scanner & Audit Technology — Deep Research Notes for a Rust VA Engine

**Purpose:** architectural understanding of how Burp Suite's vulnerability-auditing engine works, to inform an independent Rust implementation. **No Burp code is copied or usable here** — everything below is either (a) publicly documented behavior, (b) config/data formats, or (c) structural observations from bytecode disassembly (class roles, relationships, data flow). Reimplement *concepts*, write your own code.

**Source analyzed:** `burpsuite.jar` build 54773 (2025-10), 45,739 classes, core obfuscated (ProGuard-style `burp.Z*`, XOR-encoded strings). All artifacts in this folder.

---

## 0. Executive summary — the 10 things that matter

1. **Audit = a config-driven pipeline over "audit items"**, not a script. Everything (which checks, how deep, how fast, what to skip) is data in a layered JSON config.
2. **The "light → deep" ladder is two orthogonal axes**: check-selection tiers (passive → light → medium → intrusive phases A1..A5) × per-request coverage (insertion-point types, counts, nesting, location-swapping).
3. **Insertion points are first-class algebra**: (name, base value, byte-range into the base request) + splice function + evidence highlights. 17 types; nestable; swappable across locations.
4. **Checks are declaratively gated by phase predicates**: each phase enum constant carries a `config → bool` predicate that reads the scan-type flags. Adding a check = declaring its phase; the tier system does the rest.
5. **The engine is reactive (Project Reactor)** — the audit loop is a stream graph, not a thread pool with a queue. Backpressure, cancellation, and rate control are structural, not bolted on.
6. **Issues carry evidence and provenance**: severity × confidence × request/response pairs × Collaborator interactions, deduplicated via `consolidateIssues`.
7. **OAST (Collaborator) is a first-class detection channel**: payload generation, interaction polling, and interaction-to-issue correlation are engine primitives, not a plugin.
8. **The check catalog is data, not code**: 380 issue definitions (name, description, remediation, typical severity, references, vulnerability classifications) live as JSON/HTML resources keyed by `typeIndex`.
9. **Two extension surfaces**: in-process Java API (Montoya) + a declarative DSL (BCheck) parsed by the engine. The DSL is where the ecosystem moved.
10. **Burp AI drives the same engine through ~60 MCP tools** — scanning is exposed as an agent-operable tool surface (crawl, audit, fuzz, issues CRUD, subtask spawning).

---

## 1. End-to-end audit pipeline (reconstructed)

```
            ┌────────────────────────────────────────────────────────┐
            │ Scan configuration (layered JSON: built-in ⊕ user)      │
            │  scan-type flags · insertion points · speed/accuracy ·  │
            │  error thresholds · JS analysis budgets                 │
            └───────────────────────────┬────────────────────────────┘
                                        ▼
 Crawl ──► candidate requests ──► AUDIT TASK (Zru5) creation
                                        │
                        ┌───────────────┴────────────────┐
                        ▼                                ▼
          Insertion-point derivation            Phase gating (Zruu/Ztcj)
          (17 types, nested, swapped)           (config predicate per phase)
                        │                                │
                        └───────────┬────────────────────┘
                                    ▼
                     Audit queue item: task + auditable
                     insertion-point count (Z_fd / Zlsv)
                                    │
                                    ▼
                     Audit task runner (Zje2) — reactive loop
                     for item × for phase-gated check:
                        build request (insertion point splice)
                        send via HTTP stack (session-aware,
                        redirect policy from config)
                        analyze response (check logic)
                        collaborator payloads: register + poll
                     failure counters per item (Zcve)
                     (skip insertion point / fail item at N
                      consecutive failures — config-driven)
                                    │
                                    ▼
                     AuditIssue (severity, confidence,
                     evidence pairs, collaborator interactions)
                                    │
                                    ▼
                     Consolidation (dedup) ──► site map /
                     issue tree ──► reporting
```

Key classes (roles inferred from bytecode):
| Class | Role |
|---|---|
| `burp.Zru5` | **Audit task** interface (self-typed builder, factory `ZI(...)`, references the service locator) |
| `burp.Zlsv` | **Auditable item** view (base request bytes, offsets, comparable for ordering) |
| `burp.Z_fd` | **Queue item**: audit task + auditable-insertion-point count (record) |
| `burp.Zje2` | **Task runner**: `submit(tasks)`, `run(task)`, `run(queueItem)`; reactive subscriptions; progress callback `onProgress(int)` |
| `burp.Zcve` | **Task/phase state manager**: per-item counters (failure tracking), synchronized sets of running/pending phases, task collection, consumer callbacks |
| `burp.Z_zr` | **Metrics registry**: static typed counters (queue depth, task counts, request counts, retries) — the engine's telemetry spine |
| `burp.Zlat` | **Service locator** (singleton `Zg()`), wires the audit subsystems |
| `burp.Zlvq` | **Scoped service handle** (`Closeable`, keyed lookup `Zb(key)`) — per-task resource scope |

## 2. The tier system — "light → deep" precisely

**Two enums, discovered intact (enum constants survive obfuscation):**

- `burp.Zruu` — phases `P1, P2, S1` (passive phases + special)
- `burp.Ztcj` — phases `A1, A2, A3, A4, A5, S2, S3` (active phases, escalating intrusiveness + specials)

Each constant carries:
```java
byte code;                                   // wire/serialization id
BiFunction<Config, Boolean, Boolean> gate;   // ← the tier predicate
```
`gate(config, flag)` reads the scan-type flags from the merged config and decides
whether the phase runs for this scan. The config keys it consumes (plaintext only
in the JSON resources, XOR'd in bytecode):

```json
"issues_reported": {
  "scan_type_passive": true,
  "scan_type_light_active": true,
  "scan_type_medium_active": false,
  "scan_type_intrusive_active": false
}
```

**Mapping (high confidence):**
| Config tier | Phases enabled |
|---|---|
| passive only | P1, P2 |
| light active | + A1 (and part of A2) |
| medium active | + A2, A3 |
| intrusive ("deep") | + A4, A5 |

`S1/S2/S3` are special phases (likely: per-host checks, JS analysis, extension/BCheck
dispatch). Phase entry also exposes `notifyNotApplicable(task, metrics)` — the engine
records *why* a phase didn't run (coverage accounting), it doesn't just skip it.

**Rust takeaway:** model check tiers as an enum where each variant owns a
`fn enabled(&self, cfg: &ScanConfig) -> bool`. Never scatter tier `if`s through
check code — the phase object answers applicability, and the runner records
not-applicable results for coverage reporting.

## 3. Insertion-point algebra (the coverage heart)

Concrete implementation `burp.Z_4_ implements AuditInsertionPoint`:

```java
Z_4_(String name, String baseValue, HttpRequest base, int startOffset, int endOffset,
     ScopedServices, ServiceLocator, RequestBuilder, ...)
HttpRequest buildHttpRequestWithPayload(ByteArray payload);   // splice at [start,end)
List<Range> issueHighlights(ByteArray payload);               // evidence offsets
```

So an insertion point is exactly: **(name, base value, byte range in the base
request) → splice function → evidence ranges**. Everything else is derivation:

- **17 types** (`AuditInsertionPointType`): `PARAM_URL, PARAM_BODY, PARAM_COOKIE,
  PARAM_XML, PARAM_XML_ATTR, PARAM_MULTIPART_ATTR, PARAM_JSON, PARAM_AMF, HEADER,
  PARAM_NAME_URL, PARAM_NAME_BODY, ENTIRE_BODY, URL_PATH_FILENAME, URL_PATH_FOLDER,
  USER_PROVIDED, EXTENSION_PROVIDED, UNKNOWN`
- Per-request bound: `max_insertion_points_per_base_request` (999 at max coverage)
- **Nested insertion points** (a JSON value containing a URL containing a param…)
- **All array elements** as separate insertion points (toggle)
- **Location swapping** (`modifying_parameter_locations`): body→cookie, cookie→URL,
  url→body, etc. — the *same* parameter value re-injected in 6 other locations. This
  is Burp's classic persisted-XSS / WAF-bypass coverage trick, expressed as config.
- **Quick-scan subset** (`frequently_occurring_insertion_points`) — which IP types
  to bother with at low coverage.
- Extension hook: `AuditInsertionPointProvider` adds `USER_PROVIDED`/`EXTENSION_PROVIDED` points.

**Rust takeaway:**
```rust
struct InsertionPoint {
    kind: InsertionPointKind,     // enum, 17 variants
    name: String,
    base_value: Vec<u8>,
    range: Range<usize>,          // byte offsets into base request
}
trait Insertable { fn splice(&self, base: &Request, payload: &[u8]) -> Request;
                   fn highlights(&self, payload: &[u8]) -> Vec<Range<usize>>; }
fn derive(req: &Request, cfg: &IpConfig) -> Vec<InsertionPoint>; // + nesting + swapping
```
Keep derivation pure (request + config → insertion points); it's unit-testable and
cacheable. Byte-offset representation (not "parameter objects") is what makes
entire-body/header/URL-path injection uniform.

## 4. Check contracts

**Extension surface (Montoya, readable, full dump in `api-surface/montoya/`):**

```java
interface ActiveScanCheck {
    String checkName();
    AuditResult doActiveCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http);
    default ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) { KEEP_BOTH; }
}
interface PassiveScanCheck {
    AuditResult doPassiveCheck(HttpRequestResponse base, Http http);
}
enum ScanCheckType { PER_HOST, PER_REQUEST, PER_INSERTION_POINT }  // granularity
```

`Http` passed into checks is a *scoped* HTTP client (respecting the audit's session,
redirect and throttle policy — checks cannot bypass politeness). `AuditResult`
bundles issues + optional follow-up requests.

**Internal surface:** engine checks implement the phase interfaces (`Zruu`/`Ztcj`
contract: `byte code()`, `String name()`, `bool something()`, `bool applies(cfg, flag)`,
`void run(task, metrics)`), and 37 classes reference the active-phase enum — the
built-in check corpus (SQLi, XSS, path traversal, SSRF, …), each internally
subscribing to the phases it needs.

**Consolidation:** pairwise `KEEP_BOTH | KEEP_NEW | KEEP_EXISTING | KEEP_EXISTING_NEW_DETAILS`.
Runs at issue-ingestion; the KB `typeIndex` gives the default grouping.

## 5. Issue model & evidence

`AuditIssue` (impl `burp.Zqob`): name, detail, background, remediation,
`HttpService`, base/url paths, severity (`HIGH MEDIUM LOW INFORMATION FALSE_POSITIVE`),
confidence (`CERTAIN FIRM TENTATIVE`), request/response evidence list, **Collaborator
interaction list**. `AuditIssueDefinition` links to the KB entry (typical severity etc.).

The **knowledge base is data** — 380 definitions like:
```json
{ "typeIndex": 1049344, "name": "File path traversal",
  "description": "...", "remediation": "...", "typicalSeverity": "high",
  "references": [...], "vulnerabilityClassifications": ["CWE-22", ...] }
```
**Rust takeaway:** separate the *detection* (code) from the *issue definition*
(data): severity defaults, CWE mappings, remediation text, references. Your engine
becomes auditable and localizable for free. `typeIndex` (an int) is how evidence
stays stable across renames.

## 6. Collaborator / OAST design

Two `CollaboratorClient` decorators (`burp.Z_8k`, `burp.Za4l`):
`generatePayload(options…)`, `getAllInteractions()`, `getInteractions(filter)`,
`server()`, `getSecretKey()`. One wraps the other with a per-task scope (`Za4l`
holds a lease object `Zt8h` + inner client; invalid state after release) — i.e.
**task-scoped payload namespaces**: every audit task mints payloads under its own
key space, so interaction → task attribution is a lookup, not a scan.

Detection flow used by checks (log4shell BCheck shows it canonically):
1. `generate_collaborator_address()` → embed in payload
2. send crafted request(s)
3. later: `if dns interactions then … report issue`
Polling is engine-side (phases poll per task on a cadence); BChecks express it as
a condition, not a loop.

**Rust takeaway:** build OAST in from day one. Your engine needs: payload minting
with per-task/payload metadata, an interaction store (DNS/HTTP/SMTP/SMTP), a
poller that maps interaction → (task, check, insertion point, payload), and an
issue-enrichment step that attaches the interaction as evidence. Even a
minimal self-hosted DNS canary beats bolting this on later.

## 7. Concurrency & reactive architecture

Evidence: `Zje2` is built on `Zjen` (reactive base) with `subscribingTo` lambdas
over `Zzjv`/`Zl8v` (Flux/Mono wrappers); the JAR bundles the full Project Reactor
(408 classes) + `reactive-streams`; config exposes durations (`Optional<Duration>`
timeouts in `Zceb`) and doubles (`Zz28` facet = rate fractions/percentages).

Implications you can see in behavior:
- **Backpressure**: audit item generation (crawl) and consumption (checks) are
  decoupled; slow targets throttle producers structurally.
- **Cancellation**: pause/resume scan task is subscription disposal — clean,
  instant, no thread interruption.
- **Rate control as data**: the config's doubles/percentages feed windowed
  emission (network `request_limit` etc.).
- **Structured failure accounting**: per-item consecutive-failure counters
  (`Zcve`) with config thresholds:
  `consecutive_audit_check_failures_to_skip_insertion_point: 2`,
  `consecutive_insertion_point_failures_to_fail_audit_item: 2`.

**Rust takeaway:** tokio + `tokio-stream`/`futures` gives you the same graph
natively. Model the audit as: crawl stream → `for_each_concurrent(limit, |item| …)`
with a `CancellationToken` for pause/stop, per-host `Semaphore`s for politeness,
and `metrics` counters incremented at phase boundaries. Prefer channels +
supervisor tasks over naked `spawn` so cancellation is centralized.

## 8. Configuration system

Merged layered JSON (built-in presets ⊕ user config ⊕ live UI edits), exposed
internally as **trait composition** — `Zps1 extends Zrlp, Zrsy, Zu98, Zrhk, Zxt,
Zceb, Zz28` (limits, issue-selection, insertion-points, speed/accuracy, timeouts,
rates). Presets are pure diffs — e.g. "light active" *only* sets the four
scan-type booleans.

Full schema observed (see `resources/built-in-configs/`):
`issues_reported`, `audit_optimization` (speed/accuracy/redirect/session/skip-ineffective),
`insertion_point_types`, `frequently_occurring_insertion_points`,
`ignored_insertion_points` (skip lists), `misc_insertion_point_options`,
`modifying_parameter_locations`, `javascript_analysis` (static/dynamic budgets),
`error_handling`, crawler `error_handling`, plus crawl limits/strategies.

**Rust takeaway:** make every knob data; ship configs as layered TOML/JSON with
diff semantics (`#[serde(default)]` + merge). Separate *selection* (what runs)
from *execution* (how it runs) — Burp's two-axis tier system is the mature version
of that split. Copy the preset idea: named, uuid'd, featured presets that are
thin diffs over defaults.

## 9. BCheck — the declarative check language

Full reference extracted: `resources/documentation/scanner/bchecks/`
(definition reference + 9 worked examples: collaborator, host, insertion-point,
log4shell, passive, path, server-side-prototype-pollution…).

Shape (v2-beta):
```yaml
metadata: {language, name, description, author, tags}
define:      var = {generate_collaborator_address()}
run for each: arr = null, "http://example.com", …
given (response|request|host|path | any|query|header|body|cookie insertion point) then
  send request: {method, appending queries, replacing headers}
  if dns interactions then …
  report issue: {severity, confidence, detail, remediation}
end if
```

Why it matters for you: BCheck is evidence that a scanner check can be a **small
interpreted DSL** over ~6 primitives (given/send/condition/report + collaborator +
insertion-point addressing). PortSwigger moved their whole community ecosystem to
it. A Rust engine with a `ron`/`yaml`-based check schema + a tiny interpreter (or
compiled checks behind the same trait) gets third-party authorability without
JNI-style extension hell. Study `given insertion point then` — it's the DSL
binding into the insertion-point algebra from §3.

## 10. Burp AI integration (how the agent drives the engine)

From the previous phase's analysis (see `../../burp-analysis/ai-engine/`):
~60 MCP tools (`CRAWL`, `CRAWL_AND_AUDIT`, `AUDIT_REQUESTS`, `LIST/Pause/Resume
scan tasks`, `CREATE/EDIT/VERIFY issues`, `FUZZ_REQUEST`, Collaborator tools,
`CREATE_CUSTOM_SCAN_CHECK`, `SPAWN_SUBTASK_AGENT`, `QUERY_MONTOYA_API`) served to
PortSwigger's cloud agent over account-scoped SSE MCP. The engine is fully
tool-operable — scanning as an API, not just a UI.

**Rust takeaway:** design your engine's core as a library with a clean command
surface (start/stop/list tasks, query issues, mint collaborator payloads) from
the start; any frontend (CLI, gRPC, MCP server for AI agents) becomes a thin
adapter. This is the architecture direction of the whole industry.

## 11. What Burp does well — and where your Rust engine can win

**Well (copy the ideas):**
- Two-axis tier system; phases as first-class gated objects
- Insertion-point algebra incl. nesting + location swapping (rare elsewhere)
- Evidence-rich issues; consolidation protocol; data-driven KB
- OAST as engine primitive; task-scoped payload namespaces
- Reactive pipeline: pause/resume/cancel, backpressure, per-item failure budgets
- Layered diff configs + named presets
- Declarative check DSL with insertion-point addressing

**Weak / opportunity for yours:**
- Monolith: crawl/audit/UI/process state in one JVM; a Rust core with adapter
  frontends is naturally leaner
- Obfuscated closed extension API vs. a documented, versioned wire schema
- JVM memory pressure on large sites (45k classes, GC); Rust gives deterministic
  footprint for CI/CD scanning
- Sequential-ish check iteration per insertion point in places; Rust can
  structure per-phase parallel fan-out with per-host fairness
- No first-class distributed mode; your engine can make task queues external
  (Redis/NATS) from day one
- BCheck is great but interpreted and Java-bound; a small Rust check-DSL
  (or WASM checks) gets sandboxing + speed

## 12. Suggested Rust architecture (starting point)

```rust
// core data
struct Request/Response;          // immutable, bytes-backed, cheap clone
struct InsertionPoint { kind, name, base_value, range }
enum Phase { P1, P2, A1..A5, S1..S3 }  // each: fn enabled(&ScanConfig)->bool
trait Check { fn phase(&self)->Phase; fn run(&self, ctx:&mut AuditCtx)->Result<Vec<Finding>> }
struct Finding { issue_def_id: u32 /*typeIndex-like*/, severity, confidence,
                 evidence: Vec<(Request,Response)>, oast: Vec<Interaction> }
trait Oast { fn mint(&self, meta)->Payload; fn poll(&self)->Vec<Interaction>; }
trait HttpStack { fn send(&self, req, policy:&SendPolicy)->Response; } // session/redirects/throttle

// pipeline (tokio)
crawl_stream → derive insertion points (pure fn) →
  for_each_concurrent(audit_parallelism, |item|
     for phase in enabled_phases(cfg) {
        for check in checks_for(phase) {  /* per-item failure budget */
            let reqs = check.build_requests(item);       // splice
            let resps = http.send_scoped(reqs).await;    // politeness
            findings.extend(check.analyze(&resps, &oast));
         }
     })
  → consolidate → store
```
Crates to look at: `tokio` (+`util`), `tokio-stream`, `hyper`/`reqwest` (or raw
`hyper` for control), `serde`+`toml` for configs, `trust-dns` for an OAST canary,
`uuid`, `metrics`.

## 13. Artifact index (this folder)

| Path | Contents |
|---|---|
| `audit-technology/bytecode/` | 16 core engine classes, full `javap -c -constants` (phases Zruu/Ztcj, runner Zje2, state Zcve, metrics Z_zr, queue Z_fd/Zlsv, task Zru5, config facets Zps1+parents) |
| `scanner-engine/bytecode/` | 11 classes (insertion impl Z_4_, factories Zyom/Zyga, request builder Zwlt, collaborator Z_8k/Za4l, services Zlat/Zlvq) |
| `api-surface/montoya/` | **all 281 Montoya API classes**, full bytecode (scanner, http message model, collaborator, intruder, proxy, ui…) |
| `api-surface/legacy/` | 42 legacy `burp.I*` classes |
| `resources/built-in-configs/` | 29 preset JSONs incl. the tier ladder |
| `resources/knowledge-base/` | 380 issue definitions (JSON+HTML) |
| `resources/payload-strings/` | 48 Intruder payload sets (wordlists etc.) |
| `resources/documentation/` | 663 embedded doc pages: **BCheck reference + worked examples**, custom-scan-checks, per-vulnerability testing methodology (`testing-workflow/vulnerabilities/`: access-controls, authn, session-mgmt, input-validation, ssrf, clickjacking, websockets…) |

*(Earlier extractions remain in `../burp-analysis/scan-engine/` (393 class crawl incl.
infiltrator/crawlgraph/funnel) and `../burp-analysis/ai-engine/` (AI stack) — complementary coverage.)*

## 14. Caveats

- Obfuscated roles (Z-classes) are **inferences** from interfaces, enum constants,
  signatures, and reference structure — strong but not proven; verify against
  behavior when in doubt.
- Phase→tier mapping (§2) is high-confidence but the exact phase-to-config-key
  wiring is XOR-encoded; the JSON resources + observable presets pin the semantics.
- javap bytecode ≠ source; you're reading structure, not implementation detail.
  Which is precisely the right level for clean-room reimplementation.
