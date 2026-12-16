# Active Audit Engine — As-Built (Phase 2)

This documents the engine **as it exists in code today** (`commit 7e9119f`),
not as planned. The planning docs (`02-architecture.md`) sketch the full
design; where they diverge from reality, this file wins. Everything here was
verified by tests: 63 green, fmt+clippy clean.

Data flow, one line:

```
crawl → pages → derive_insertion_points(req) → for each check×IP:
    ActiveCheck::run(ctx) → probes via AuditHttp (spliced target line) →
    responses → reflection / signature analysis → Vec<Finding> →
    consolidate (fingerprints) → report
```

## 1. Insertion-point algebra (`vane-core/src/insertion.rs`, `derive.rs`)

An insertion point is four fields plus two swap aids:

```rust
pub struct InsertionPoint {
    pub kind: InsertionKind,       // param_url, param_body, param_cookie, …
    pub name: String,              // "q", "session", "Authorization", "next.q", "tenant@param_cookie"
    pub base_value: Vec<u8>,       // original bytes (evidence + restore)
    pub range: Range<usize>,       // byte offsets into the RAW base request
    pub prefix: Vec<u8>,           // swap-only: `<sep><name>=` emitted before the payload
    pub create_form_body: bool,    // swap-only: introduce a form body + Content-Type
}
```

Everything a check does to mutate a request reduces to one primitive:

```rust
impl InsertionPoint {
    pub fn build_request(&self, base: &Request, payload: &[u8]) -> Request
    // splice replaces exactly `range`; appended points insert `prefix + payload`
    // at an empty range (and may add a form body / Cookie header first)
}
```

**Why byte ranges, not parsed re-serialization:** splicing guarantees the
probe request differs from the base request *only* inside the payload range.
No header reordering, no content-length drift, no accidental re-encoding.
The invariant is tested as the **round-trip property**:

```rust
r.splice(ip.range, &ip.base_value).raw() == r.raw()   // for every derived IP
```

If a derivation ever breaks that property, its test fails — this caught real
bugs during development (off-by-ones in form-body and cookie ranges).

`InsertionKind` mirrors Burp's full 16-kind vocabulary (param_url …
extension_provided). Phase 2 **derives** 7 kinds; the rest are parsed but not
yet auto-derived (XML, multipart, GraphQL → roadmap):

| Derived kind | Source | Notes |
|---|---|---|
| `param_url` | query string | percent-decoded name/value; range covers the raw encoded bytes |
| `param_body` | `application/x-www-form-urlencoded` body | same treatment as query |
| `param_cookie` | `Cookie:` header | one IP per cookie pair |
| `param_json` | JSON body | one IP per top-level string value (path in `name`) |
| `header` | selected headers | config-driven allowlist |
| `entire_body` | any body | one IP for whole-body fuzzing |
| `url_path_filename` | path's last segment | traversal probes |

`derive_insertion_points(&Request, &InsertionPointConfig) -> Vec<InsertionPoint>`
is a **pure function** of (request, config): no I/O, no clock, no randomness —
proptestable and deterministic. Caps (`max_insertion_points_per_request`,
kind allowlist) come from the same config the presets set.

Two opt-in transform stages run before the cap and skip-list (off in the light
default; enabled by `presets/tiers/medium.toml` and `intrusive.toml`):

- **Nested derivation** (`use_nested`, `nested_depth`, default 2): a derived
  value that itself holds structure is decoded and its children become points.
  Supported shapes are JSON objects (`blob.user`), forwarded URLs / query
  strings (`next.q`), and form-encoded values (`data.role`). Decoded offsets
  are mapped back to raw bytes through `decode_with_map`, so the splice still
  lands inside the original encoding and the round-trip property holds.
- **Location swapping** (`use_location_swapping`): every query/body/cookie
  parameter is offered at the other two locations as `<name>@<kind>`
  (e.g. `tenant@param_cookie`). Appended points insert `<sep><name>=<payload>`
  at the end of the target location; when the request has no body or no
  `Cookie` line, the point introduces a form body (`Content-Type` added) or a
  `Cookie` header so the server actually parses the swapped value.

## 2. Contracts (`vane-core/src/active.rs`)

Three types, no macro magic:

```rust
pub trait AuditHttp: Send + Sync {
    fn send<'a>(&'a self, request: Request)
        -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>>;
}

pub struct ActiveCheckContext<'a> {
    pub exchange: &'a HttpExchange,               // the base (request,response)
    pub insertion_point: Option<&'a InsertionPoint>,  // None for Request-scope checks
    pub catalog: &'a dyn Catalog,                 // issue definitions
    pub http: &'a dyn AuditHttp,                  // the ONLY way a check sends
}

pub trait ActiveCheck: Send + Sync {
    fn id(&self) -> &'static str;
    fn phase(&self) -> Phase;                       // A1..A5 gating via preset
    fn scope(&self) -> CheckScope;                  // Host | Request | InsertionPoint
    fn issue_def_id(&self) -> u32;
    fn run<'a>(&'a self, ctx: &'a ActiveCheckContext<'a>)
        -> Pin<Box<dyn Future<Output = Vec<Finding>> + Send + 'a>>;
}
```

As-built decisions that differ from the planning sketch:

- **`Pin<Box<dyn Future>>` instead of `#[async_trait]`** — no proc-macro
  dependency, the desugaring is explicit and identical, and object safety is
  visible in the signature.
- **`AuditHttp` has no `SendPolicy` parameter** — the *implementation*
  (`StackAuditHttp`) binds the policy at construction. A check cannot opt out
  of throttling, redirect policy, or the traffic log because it never sees
  those knobs. This is the load-bearing security property of the design:
  **a buggy check can be noisy, but never rude.**
- **`ActiveCheckContext::finding()`** prefills a `Finding` anchored at the
  audited parameter with catalog name/severity/CWE — checks only supply
  `issue_def_id`, detail text, and confidence.

## 3. Reflection engine (`vane-checks/src/reflection.rs`)

Pure byte-level analysis: given a response body and the probe marker, find
**every** echo and classify the context of each:

```rust
pub enum ReflectContext {
    HtmlText, InsideTag, AttrDouble, AttrSingle, AttrUnquoted,
    Comment, ScriptString, ScriptCode, Style,
}
pub fn find_reflections(body: &[u8], needle: &[u8]) -> Vec<(usize, ReflectContext)>;
pub fn breakout_probe(context: ReflectContext, marker: &str) -> Vec<Vec<u8>>;
pub fn executed(body: &[u8], marker: &[u8]) -> bool;
```

Classification algorithm (conservative — unknown ⇒ `HtmlText`):

1. Walk backward from the echo (≤4 KiB window) to the nearest `<` or `>`.
2. After `>` ⇒ text context (`HtmlText`, `Comment`, `ScriptString`,
   `ScriptCode`, `Style` — decided by scanning the enclosing markup).
3. After `<` ⇒ inside a tag: extract the tag name, then determine attribute
   context by scanning forward — `="` ⇒ `AttrDouble`, `='` ⇒ `AttrSingle`,
   `=` bare ⇒ `AttrUnquoted`, otherwise `InsideTag`.
4. Inside `<script>`: string-literal detection (`'`/`"` parity) splits
   `ScriptString` from `ScriptCode`.

`breakout_probe` maps context → candidate breakouts
(`HtmlText` → `<script>`; `AttrDouble` → `" autofocus onfocus=…`; …). The XSS
check escalates confidence only when a breakout **actually executes** in the
response (`executed`: marker lands inside a live `<script>` block), not
merely when it's reflected.

## 4. The shipped checks (`vane-checks/src/{active_checks,injection}.rs`)

| Check | `id()` | typeIndex | Phase | Scope | Detection logic (short) |
|---|---|---|---|---|---|
| reflected XSS | `xss.reflected` | 2097920 | A2 | InsertionPoint | canary `vaneXss{n}` → classify every echo → per-context breakout probe → `executed()` ⇒ Firm/Certain; bare reflection ⇒ Tentative |
| SQL injection (error) | `sqli.error` | 1049088 | A2 | InsertionPoint | classic apostrophe payloads; response matched against SQL_ERRORS signature table (MySQL/Postgres/MSSQL/Oracle/SQLite phrasings) |
| path traversal | `traversal.file` | 1049344 | A2 | InsertionPoint | `../../../etc/passwd` payloads; response contains `root:x:0:0` ⇒ Firm |
| open redirect | `redirect.open` | 5243136 | A1 | InsertionPoint | absolute-URL payload with `vane-redirect-canary.test` host; response `Location:` points at canary host |
| JWT alg=none | `jwt.none` | 2099457 | A1 | Request | parse `Authorization: Bearer` JWT; strip signature, forge header `{"alg":"none"}` (base64url, no HMAC); server accepts ⇒ Certain |
| server-side template injection | `ssti.expression` | 1052800 | A2 | InsertionPoint | per-parameter arithmetic product; probes `{{a*b}}`, `<%= a*b %>`, Velocity `#set`; response has product and not payload ⇒ Certain |
| expression-language injection | `el.expression` | 1052448 | A2 | InsertionPoint | same proof; probes `${a*b}`, `*{a*b}`, `#{a*b}`, Thymeleaf `[[${a*b}]]` |

Notes:
- The two injection checks prove **evaluation**, not reflection: operands are
  derived from the parameter name and byte range, so the product (~10 digits)
  is parameter-specific. A response containing it while no longer containing
  the literal payload means an engine computed the expression. If the product
  already appears in the unmodified page the probe is skipped as
  unattributable.
- Every probe carries a **unique per-probe canary** (`marker(check, nonce)`),
  so evidence is attributable to one probe even when a page reflects many.
- `jwt-none-alg` is Request-scope (`insertion_point: None`) — it attacks the
  auth header of the *base* exchange rather than a derived parameter.
  Request-scope checks now also receive `insertion_points` (the full derived
  set) so blind probes can fan out and wait once; see `06-oast.md`.
- Host-scope active checks run once per scheme/host/port authority on the first
  observed page (Phase 4j); A5 `smuggling.*`/`desync.client` use this path.

## 5. Probe routing — the one real bug of Phase 2

`Request.url` is the *original* request URL; splicing bytes does not update
it. First implementation routed probes by `request.url` ⇒ **every probe hit
the original URL** and tests passed against the wrong behavior (paths/params
never changed). Fix in `vane-http/src/lib.rs`:

- `absolute_uri_from_target()` parses the request's **target line** (which
  *is* affected by splices) and builds the URI, percent-encoding bytes
  outside `URI_SAFE` (`%()*-._~!$&+,;=:@/?#[]'`).
- `StackAuditHttp` uses it for every probe send.
- Probes run under `RedirectPolicy::AuditOnlyFirst` — a probe never follows
  a redirect (following would silently change the target under test; open
  redirects are asserted from the `Location` header instead).

Lesson recorded for future phases: **the request's routing identity must be
derived from its bytes, not a cached field.**

## 6. Runner fan-out & failure budgets (`vane-audit/src/lib.rs`, `vane-core/src/task.rs`)

For each crawled page (beyond the passive stage):

1. `derive_insertion_points(request, &config.insertion_points)`.
2. `StackAuditHttp` wraps the task's `HttpStack` (throttle slots, timeouts,
   traffic log apply automatically).
3. Fan-out per `CheckScope`:
   - `InsertionPoint` checks run once **per** IP (`ctx.insertion_point = Some`).
   - `Request` checks run once per request (`None`).
   - `Host` checks run once per task (roadmap).
4. A `FailureBudget` (thread-local/RefCell) tracks consecutive check failures
   and abandoned insertion points; when an IP exceeds its budget the runner
   records the abandonment and skips it — the scan degrades loudly, never
   hangs. `record_*` methods are pure state transitions, unit-tested.

Selection is preset-gated before any probe is sent:
`check.phase().enabled(&config)` — the same `Phase` ladder that
`vane phases` prints. The **activation-matrix test** proves the ladder
end-to-end: passive-only preset ⇒ zero active probes/findings; intrusive ⇒
all five checks run.

## 7. End-to-end verification (`vane-audit/tests/e2e_active.rs`)

A live fixture server (hyper, in-process) plants one vulnerability per path:

| Path | Plant | Asserted finding (typeIndex) |
|---|---|---|
| `/xss` | echoes `name` into HTML text | 2097920, ≥2 evidence, param `name` |
| `/sqli` | SQL error on `'` | 1049088 |
| `/file` | serves `/etc/passwd` content on traversal | 1049344 |
| `/go` | redirects to any absolute `url` param | 5243136 |
| `/jwt` | accepts alg=none tokens | sanity: forged=200, standard=401 |

The fixture percent-decodes like a real server (a gap found by the E2E itself).
`preset_activation_matrix_controls_checks` runs the same fixture under three
presets and asserts the finding *sets* differ exactly as the tier ladder
predicts.

Phase 4b adds `e2e_injection.rs`: `/tpl` evaluates `{{a*b}}`, `${a*b}`,
`*{a*b}`, `#{a*b}` and `[[${a*b}]]`; `/reflect` only echoes. The scan must
report SSTI (1052800) and EL (1052448) on `/tpl` with probe evidence, and
nothing on `/reflect` — the reflection negative control.

## 8. Adding a new active check (the extension path)

1. Define the issue in `issue-defs/*.toml` (`[[def]]`, stable id — we keep
   Burp's numeric typeIndexes for migration familiarity, text is our own).
2. Implement `ActiveCheck` in `vane-checks/src/active_checks.rs`
   (`id`, `phase`, `scope`, `issue_def_id`, `run`).
3. Add the struct to `all_active_checks()`.
4. Plant a fixture path in `e2e_active.rs` and assert the finding.

No runner changes, no config schema changes, no preset edits (gating is
automatic via `phase()`). That is the whole point of the contract design.

## 9. Deliberately not yet built (roadmap pointers)

- Boolean/time-based SQLi, baseline sampling → Phase 4 depth.
- Stored/second-order XSS → shipped in Phase 4d (`xss.stored`, S2; a
  registry plus a runner revisit pass, see [`04-roadmap.md`](04-roadmap.md)).
- OGNL/SpEL gadget chain confirmation and expanded JNDI lookup variants →
  shipped in Phase 4i (`ognl.gadget`, `spel.gadget`, expanded
  `log4shell.jndi`; see [`14-gadgets.md`](14-gadgets.md)).
- Language code-injection wrappers (PHP/JS/Perl/Ruby/Python) → shipped in
  Phase 4c, see [`06-oast.md`](06-oast.md).
- Blind/OAST checks (SSRF, XXE, cmdi, JNDI) → shipped in Phase 3, see
  [`06-oast.md`](06-oast.md).
- Boolean/time-based SQLi over OAST (delayed callbacks) → Phase 4 depth.
- HTTP smuggling/desync (A5) → shipped in Phase 4j (`smuggling.clte`,
  `smuggling.tecl`, `desync.client`; see [`15-smuggling.md`](15-smuggling.md)).
- XML/multipart/GraphQL derivation → when the checks that need them land.
