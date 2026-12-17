# VA Engine — Roadmap

Phased build plan. Each phase ends in a working, demoable artifact. Estimates
assume solo dev, part-time; treat as relative sizing, not dates.

## Phase 0 — Foundation (the skeleton runs) — ✅ DONE (commit 42c5277)

**Goal:** workspace compiles; a hardcoded request flows through the stack end-to-end.

- [x] Cargo workspace, crate skeleton per `02-architecture.md`
- [x] `vane-core`: `Request`/`Response` bytes+parsed views, `Scope`, config structs,
      `Phase` enum with gating, `Finding` model, severity/confidence types
- [x] `vane-http`: hyper client wrapper — send, redirect policy, timeouts, per-host
      semaphore, global rate limit, traffic log (in-memory first)
- [x] `vane-cli`: `vane send` (raw request → response with timings) and
      `vane phases` (tier-ladder introspection per preset) — 20 tests, fmt+clippy clean
- [x] CI pipeline file — `.github/workflows/ci.yml` runs `cargo fmt --all --
      --check`, clippy with `-D warnings`, `cargo test --workspace`, and release
      build on GitHub pushes/PRs (added once the repo moved to `sudor-io/vane`)

**Exit demo (verified):** `vane send /tmp/local-req.txt --url http://127.0.0.1:8472/`
→ `200 OK`, `— status 200 | server 3.3ms | total 3.4ms`; `vane phases presets/tiers/*.toml`
→ correct passive/A1–A2/A1–A5 activation ladder.

## Phase 1 — Passive engine (first real findings) — ✅ DONE

**Goal:** crawl-lite + passive checks produce an HTML report.

- [ ] `va-crawl`: robots/sitemap/HTML link extraction; depth/time-capped frontier; site map store
- [ ] `va-checks`: Group D passive corpus (~20: CSP family, cookies, HSTS, TLS,
      content-type, password hygiene, session-in-URL)
- [ ] `issue-defs`: catalog data crate + loader; first ~40 definitions (our own text)
- [ ] `va-report`: HTML (evidence inline) + JSON
- [ ] Runner: P-phase pipeline, progress, cancellation token
- [ ] Mock-target test suite v1 (axum fixtures for every check)

**Exit demo:** scan a test site → HTML report with evidence-backed passive findings.

## Phase 2 — Active audit MVP (the tier ladder works) — ✅ DONE (commit 7e9119f)

**Goal:** light/medium/intrusive presets change behavior end-to-end.

- [x] Insertion-point derivation: query/form-body/cookie/JSON/header/entire-body/
      path-filename with byte-exact ranges + round-trip splice property tests
      (`vane-core/src/derive.rs`); caps via `InsertionPointConfig`
- [x] Work-unit model; `CheckScope::{Host,Request,InsertionPoint}` fan-out;
      `FailureBudget` (check failures, IP abandonment, skip observation)
- [x] Reflection engine: context-aware classification (HTML text, attribute,
      quoted/unquoted attr, script, comment) + per-context breakout probes
      + executed-in-script detection (`vane-checks/src/reflection.rs`)
- [x] First active checks: reflected XSS (A2), SQLi error (A2), path traversal (A2),
      open redirect (A1), JWT alg=none (A1) — `vane-checks/src/active_checks.rs`
- [x] Tier presets (TOML) + activation-matrix test
      (`preset_activation_matrix_controls_checks`: passive-only ⇒ no active findings;
      intrusive ⇒ all A-phases)
- [ ] Time-based detection helper (baseline sampling) — deferred to Phase 4 depth
- [x] Probe routing fix: splices route via the target line (`absolute_uri_from_target`
      with URI percent-encoding), not the original URL; probes never follow redirects
      (`RedirectPolicy::AuditOnlyFirst`)

**Exit demo (verified):** local fixture server with planted vulnerabilities —
XSS (`2097920`), SQLi (`1049088`), traversal (`1049344`), open redirect
(`5243136`) all found with probe evidence (≥2 evidence items, parameter
`name`); passive-only preset produces zero active findings; intrusive
activates all five checks. 63 tests green, fmt+clippy clean.

## Phase 3 — OAST + blind detection — ✅ DONE

**Goal:** out-of-band findings correlate and carry evidence.

- [x] `vane-oast`: payload minting with metadata binding; self-hosted UDP DNS
      catch-all + TCP HTTP catch-all (hand-rolled wire parsing, no DNS crate in
      the trust path); poller; correlator
- [x] Blind checks: `ssrf.oast` (A2), `xxe.oast` (A2), `cmdi.oast` (A3),
      `log4shell.jndi` (A3) — `vane-checks/src/blind_checks.rs`
- [x] `Finding.oast` evidence rendering in HTML + JSON reports
- [x] Late correlation: callbacks arriving after a check's wait window become
      findings at end of scan (`late_interactions`)
- [x] `OastConfig` in `ScanConfig`; `medium`/`intrusive` presets enable it;
      `run_scan_with_oast` lets a caller share a listener
- [ ] Opt: Interactsh-client adapter (deferred — self-hosted listener works for
      CI already; the adapter is a portability nicety, not a blocker)

**Exit demo (verified):** fixture target with planted SSRF, blind command
injection, and a Log4Shell-style JNDI lookup performs **real** HTTP GETs and a
**real** UDP DNS query against a self-hosted listener; the scan reports
`3146256`, `1048832`, `3146240` with interaction evidence; blind XXE proven
separately against a fixture XML parser. 77 tests green (14 new: listener,
e2e, config, parser), fmt+clippy clean, release build ok. Reproduce with
`examples/oast-demo/`.

## Phase 4 — Depth & breadth (toward v0.9)

### Phase 4a — Authenticated sessions — ✅ DONE

- [x] Cookie jar in the HTTP stack: host-only/`Domain`, `Path`, `Secure`,
      `Max-Age=0` deletion, config-seeded globals, merge with caller headers
- [x] Login macro: POST form (default) or GET, custom field names, extra
      fields (CSRF/tenant), expected status / body indicator
- [x] Re-authentication: 401/403 or redirect-to-login triggers one shared
      re-login and a retry (epoch-guarded across concurrent senders)
- [x] Session truth surfaces in progress, `ScanOutput.session`, and the CLI;
      failed logins warn instead of silently scanning anonymously
- [x] `[session]` config in `ScanConfig` with overlay; `examples/session-demo/`

**Exit demo (verified):** fixture target whose homepage links `/account`
only when authenticated. The session-enabled scan logs in once, crawls
`/account?q=hello`, and reports reflected XSS (`2097920`) there; the same scan
without a session never discovers the page. Tests also expire the session
server-side and prove one re-login + retry. 90 tests green, fmt+clippy clean,
release build ok.

### Phase 4b — Template & expression injection — ✅ DONE

- [x] `ssti.expression` (1052800): `{{a*b}}`, `<%= a*b %>`, `#{a*b}`,
      Velocity `#set` — Jinja2/Twig/Nunjucks/ERB/EJS/Velocity surface
- [x] `el.expression` (1052448): `${a*b}`, `*{a*b}`, `#{a*b}`,
      `[[${a*b}]]` — JSP EL/Spring EL/Freemarker/Thymeleaf/JSF surface
- [x] Evaluation proof, not reflection: parameter-derived arithmetic product
      must appear while the literal payload does not; unattributable probes
      (product already on the page) are skipped
- [x] Catalog entries added; both checks A2, so `light` and up enable them
      with no runner/preset changes

**Exit demo (verified):** `e2e_injection.rs` fixture evaluates expressions in
`/tpl` and only echoes in `/reflect`. The scan reports SSTI and EL on `/tpl`
with probe evidence, and no injection finding on `/reflect`. 95 tests green,
fmt+clippy clean, release build ok.

### Phase 4c — Language code injection — ✅ DONE

- [x] Five OAST-confirmed runtime checks, table-driven in
      `vane-checks/src/blind_checks.rs`: PHP (`1051648`), server-side
      JavaScript (`1051904`), Perl (`1052160`), Ruby (`1052416`), Python
      (`1052432`) — all A3
- [x] One minted callback per parameter, sent through every syntax template;
      any callback proves the request was executed as code
- [x] Path segments skipped (code fragments cannot be path bytes); JSON/body
      encodings follow the insertion-point syntax
- [x] Cross-language precision proven by fixture: each endpoint executes only
      its own payload shape, so one finding lands per runtime

**Exit demo (verified):** `e2e_code_injection.rs` scans five planted endpoints
against a real OAST listener and asserts each finding on its own endpoint with
an HTTP callback; a light-tier scan produces none. Live demo:
`examples/code-injection-demo/` reports all five with callbacks. 99 tests
green, fmt+clippy clean, release build ok.

### Phase 4d — Stored XSS / second-order registry — ✅ DONE

- [x] `StoredRegistry` in `vane-core`: a check registers a marker-bearing
      probe plus its injection exchange; the runner consumes the registry
      after the active stage
- [x] `xss.stored` (2097936) on the S2 phase (medium+): injects three payload
      shapes — `<script>`, quoted breakout, `onerror=` — each with a unique
      marker, into URL/body/JSON/XML/multipart parameters only; headers,
      cookies, and paths are not storage
- [x] Runner **revisit pass**: re-fetch every crawled page once and scan for
      any registered marker rendered in an executable position; a hit is
      anchored at the *injection* URL with injection + detonation evidence
- [x] Reflected-vs-stored discipline: a marker echoed by its own injection
      response on the same URL is reflective, not stored, and is not reported;
      HTML-escaped text (`&lt;script&gt;`) and markers in benign attributes do
      not count as execution (`reflection::detonates` verifies the event
      handler sits inside a real open tag)
- [x] `issue-defs` entry; `examples/stored-xss-demo/` and
      `e2e_stored_xss.rs` (raw store detonates, escaped store and reflect-only
      endpoint stay clean, light tier runs no S2 check)

**Exit demo (verified):** `examples/stored-xss-demo/` persists a parameter on
`/save`, escapes it on `/safe`, and only reflects it on `/echo`. The scan
reports one **Cross-site scripting (stored)** (`2097936`) on `/save`,
parameter `comment`, with two evidence exchanges; `/safe` and `/echo` yield no
stored finding, and the default light preset disables S2. 103 tests green,
fmt+clippy clean, release build ok.

### Phase 4e — Nested insertion points + location swapping — ✅ DONE

- [x] `InsertionPoint` gains `prefix` and `create_form_body` (constructors
      `splice()` / `appended()`); `build_request` emits `prefix + payload` and
      can introduce a form body or a `Cookie` header when the request lacks one
- [x] **Nested derivation** (`use_nested`, `nested_depth`, default 2): decode
      each derived value with an offset map, recurse into JSON objects
      (`blob.user`), forwarded URLs/queries (`next.q`), and form-encoded
      strings (`data.role`); mapped ranges keep the splice/round-trip invariant
- [x] **Location swapping** (`use_location_swapping`): offer each
      query/body/cookie parameter at the other two locations as
      `<name>@<kind>`; an existing `Cookie` line is appended to, otherwise a
      `Cookie` header is synthesised at the end of the head
- [x] Config overlay carries `nested_depth`; `presets/tiers/medium.toml` and
      `intrusive.toml` enable both transforms (light default stays flat);
      `skip_parameters` matches nested suffixes (`outer.skip`) and swap names
      (`name@kind`)
- [x] Unit tests for each shape and both swap targets; `e2e_insertion_depth.rs`
      and `examples/insertion-depth-demo/` prove a nested query and a
      cookie-only sink are found with the transforms on and invisible without

**Exit demo (verified):** `examples/insertion-depth-demo/` serves
`/proxy?next=%2Fsearch%3Fq%3Dhello` (renders the forwarded `q`) and
`/profile?tenant=guest` (reads only the `tenant` cookie). With the demo preset
the scan reports two **Cross-site scripting (reflected)** (`2097920`) findings —
`next.q` on `/proxy` and `tenant@param_cookie` on `/profile`; a default light
scan reports neither. 113 tests green, fmt+clippy clean, release build ok.

### Phase 4f — Persistence & delta scans (`vane-store`) — ✅ DONE

- [x] New `vane-store` crate: embedded SQLite (`rusqlite`, bundled), schema for
      `runs`, `findings` (fingerprint-keyed), `finding_evidence`, `blobs`, and
      per-run `checkpoints`; `Store::open` / `open_in_memory`
- [x] `record_scan(target, pages, findings)` inserts the run, persists
      consolidated findings and evidence exchanges (request/response raw bytes
      in a SHA-256 content-addressed blob store), finishes the run, and returns
      a delta against the target's previous finished run
- [x] Delta classification: `new`, `persisting`, `resolved` by finding
      fingerprint; per-target isolation; unfinished runs ignored
- [x] Checkpoint primitives (`set_checkpoint`, `checkpoint`, `checkpoints`)
      that survive reopen; runner-side resume wiring remains on the list below
- [x] CLI `vane scan --store <db>` records the run and prints the delta
      summary with new/resolved findings; reports remain unchanged without it
- [x] Unit tests in `vane-store`, `e2e_store.rs` (two scans with one sink
      fixed and one introduced), and `examples/delta-demo/`

**Exit demo (verified):** `examples/delta-demo/` starts `vulnerable` then
`fixed`; into the same `--store` database, run 1 records `/stable` and
`/flaky` as new, run 2 prints `delta vs run #1: 1 new, 6 persisting, 1
resolved` — XSS new on `/fresh`, persisting on `/stable`, resolved on
`/flaky`. 121 tests green, fmt+clippy clean, release build ok.

### Phase 4g — Scan resume from checkpoints — ✅ DONE

- [x] `vane-store` schema v2: `crawl_pages` archive (URL/depth plus raw
      request/response blobs), `oast_json` on findings, in-place migration of
      v1 files; `save_crawl_pages` / `crawl_pages`, `load_findings`
      (reconstructs `Finding`s with evidence + OAST), `complete_run`,
      `unfinished_run`, and `phase_done` / `mark_phase_done` helpers
- [x] `SiteMap::from_pages` rebuilds a sitemap from archived pages
- [x] `vane-audit::run_resumable_scan(target, config, store, resume, …)`:
      starts or continues the target's newest unfinished run; skips the crawl
      when `phase:crawl` is set (rehydrated pages), skips passive when
      `phase:passive` is set (reloads saved findings); active always runs;
      final findings upsert, the run finishes, and the delta is computed vs
      the previous finished run
- [x] Cancellation in store-backed scans leaves the run unfinished and returns
      an error naming the run id; non-store cancellation keeps partial output
- [x] CLI `--resume` (with `--store`) plus a Ctrl-C handler that cancels the
      token; resumed runs print `[resumed]` and progress lines for each skipped
      phase
- [x] Unit tests for archive/reconstruction/phase lifecycle,
      `e2e_resume.rs` (cancel after crawl and after passive), and
      `examples/resume-demo/`

**Exit demo (verified):** interrupting `examples/resume-demo/` after `active
audit` leaves run #1 unfinished; rerunning with `--resume` prints `rehydrated 3
page(s) … crawl skipped` and `loaded 4 finding(s) … passive skipped`, reports
both reflected-XSS findings, and finishes as `run #1 … [resumed]`, first
recorded run. 126 tests green, fmt+clippy clean, release build ok.

### Phase 4h — Fuzzer (`vane-fuzz`, `vane fuzz`) — ✅ DONE

- [x] New `vane-fuzz` crate: reusable engine API `discover_positions(&Request,
      &ScanConfig)` (delegates to `derive_insertion_points`),
      `PositionFilter` (`NAME`/`KIND:NAME` selectors, kind filters, all),
      `describe_positions`, payload processors, `MatchRules`/compiled matcher,
      and `fuzz(Request, ScanConfig, FuzzOptions, CancellationToken) ->
      FuzzOutput`; every request flows through the scoped `HttpStack` with the
      preset's rate/per-host limits, redirect policy, timeout, session
      login/re-auth, and traffic log
- [x] Four attack types with pure validated planning before any request:
      `sniper` (one position × every payload), `battering-ram` (same payload
      into all positions), `pitchfork` (per-position sets in lockstep, stops at
      shortest), `cluster-bomb` (Cartesian product); a single payload set is
      reused for every position in multi-position attacks, appended sets
      flattening for sniper/ram; `max_cases` cap; overlapping multi-position
      ranges rejected
- [x] Request composition with one multi-edit splice per request: unselected
      parameters preserved, JSON `param_json` payloads re-quoted/escaped,
      swapped points keep prefixes, `create_form_body` points inject
      `Content-Type: application/x-www-form-urlencoded`; per-row transport
      errors; results ordered in plan order; concurrency bounded by
      `execution.parallelism` via `JoinSet` + semaphore; Ctrl-C/cancel stops
      scheduling new cases and returns completed results
- [x] Payload processors (ordered): `url-encode`, `base64`, `hex`, `uppercase`,
      `lowercase`, `prefix=TEXT`, `suffix=TEXT`, `replace=FROM=>TO`
- [x] Nuclei-inspired matchers (AND across configured categories): exact
      `status` codes, exact `body_size`, `body_contains` (ALL),
      `body_contains_any`, `body_not_contains`, `body_regex` (ANY; compiled
      before send), `header_contains` (per header ≥1 substring); empty rules
      match all completed responses
- [x] CLI `vane fuzz <request-file> [--url] [--preset <id|path>]`:
      `--list-positions [--json]`, `--position`/`--kind`/`--all-positions`,
      `--attack`, `-p/--payload` + `--payload-file` sets, `--processor`,
      match flags, `--max-cases`, `--follow-redirects` (default no-follow),
      aligned results table with match markers/summary or `--json` full
      `FuzzOutput`, Ctrl-C cancellation
- [x] 11 `vane-fuzz` unit tests, `crates/vane-fuzz/tests/e2e_fuzz.rs` (sniper
      matchers/param preservation, battering-ram/pitchfork/cluster-bomb real
      composition, header/regex/size/body matchers),
      `crates/vane-cli/tests/fuzz_cli.rs` (list positions, payload file,
      processors, table/JSON, redirects, validation errors), and
      `examples/fuzz-demo/`

**Exit demo (verified):** `examples/fuzz-demo/` lists `param_url:q`,
`header:User-Agent`, and `url_path_filename:(filename)`, then fuzzes three
payloads with a status-500 + `VANE_SQL_ERROR` body matcher: `'` returns 500 and
is marked `*`, `hello` and `admin` return 200 unmatched, and the summary prints
`fuzz: 1/3 matched (attack=sniper, positions=1)`. 178 tests green, fmt+clippy
clean, release build ok.

### Phase 4i — JNDI / OGNL / SpEL gadget chains — ✅ DONE

- [x] Expanded `log4shell.jndi` (A3, issue `3146240`) beyond the two ldap
      expressions to seven templates covering `ldap`, `ldaps`, `rmi`, and `dns`
      protocols plus `${lower:j}`, `${lower:l}${lower:d}ap`, and
      `${env:VANE:-j}ndi` lookup obfuscations; still probes log-like headers
      plus parameter points and confirms via DNS callback
- [x] New A3 OAST checks `ognl.gadget` (4 `%{}`/`${}` OGNL templates using
      `@java.net.InetAddress@getByName`, `@java.lang.Runtime@getRuntime` and a
      chained runtime expression) and `spel.gadget` (5 `${}`/`#{}`/Thymeleaf
      inline SpEL templates using `T(java.net.InetAddress).getByName`,
      `T(java.lang.Runtime).getRuntime`, and `new java.net.URL(...)`) — both
      Request-scope, `uses_oast`, issue def `1052448`, skipping
      `entire_body`/`url_path_filename`, proving Java object-graph access via
      DNS/HTTP callbacks rather than arithmetic evaluation
- [x] 2 new `vane-checks` unit tests (gadget table/templates, JNDI scheme and
      obfuscation coverage), `crates/vane-audit/tests/e2e_gadgets.rs` (shared
      OastServer fixture with per-family endpoints performing real DNS/HTTP
      callbacks, one merged finding per endpoint, inert `/safe` control, and a
      light-tier gating test), and `examples/gadget-demo/`

**Exit demo (verified):** `examples/gadget-demo/` scans `/ognl`, `/spel`, and
`/log` sinks at the medium tier with fixed OAST loopback ports and reports
three out-of-band confirmations — Expression language injection (`1052448`)
on `/ognl` and `/spel` parameter `expr` from OGNL and SpEL gadget callbacks,
and External service interaction (DNS) (`3146240`) on `/log` parameter `msg`;
a light-tier scan sends no A3 gadget probes. 182 tests green, fmt+clippy
clean, release build ok.

### Phase 4j — HTTP smuggling / client-side desync (A5) — ✅ DONE

- [x] Scoped raw-probe primitive: `AuditHttp::send_raw(url, payload, timeout)`
      with default rejection for test doubles, implemented by
      `HttpStack::send_raw` over a fresh TCP connection with the same global
      rate limit/per-host slot, connect/write/read timeouts, 64 KiB cap, and
      incremental HTTP/1.x response parsing (Content-Length, chunked,
      no-body/1xx, multiple responses, idle grace); returns statuses, raw
      bytes, first-byte/total elapsed, and timeout flag for evidence
- [x] Runner Host-scope execution: `CheckScope::Host` checks now run once per
      scheme/host/port authority on the first observed page (empty
      insertion-point slice), with coverage accounting; multi-page hosts do not
      multiply probes
- [x] Three A5 Host-scope checks: `smuggling.clte` (`9000200`) sends a
      `Content-Length: 4` + `Transfer-Encoding: chunked` timing probe and
      reports a stall only when a control POST to the same URL succeeds within
      the timeout; `smuggling.tecl` (`9000201`) mirrors it with
      `Content-Length: 6` and early-ending chunked body; `desync.client`
      (`9000202`) sends one POST whose `Content-Length` body is a complete GET
      and reports when two final responses arrive on the socket. Timeout is
      baseline-scaled (`clamp(4x baseline, 1s, 5s)`, 2s fallback); findings are
      `Firm` with base/probe/control raw evidence
- [x] New `issue-defs/smuggling.toml` with clean-room definitions
      `9000200`–`9000202` (HTTP request smuggling CL.TE/TE.CL, Client-side
      desync; high, CWE-444, A5), added to the embedded `TomlCatalog`; no
      config or preset schema changes (A5 gates via `intrusive_active`)
- [x] 2 `vane-http` unit tests (raw status parser framing cases, live
      multi-response + timeout), 4 `vane-checks` smuggling unit tests
      (metadata, request builders, timeout scaling, URL helpers),
      `crates/vane-audit/tests/e2e_smuggling.rs` (vulnerable fixture reports all
      three once per two-page host; light tier sends no probes; healthy host
      gets three probes and zero findings), and `examples/smuggling-demo/`

**Exit demo (verified):** `examples/smuggling-demo/` runs a raw TCP target
that stalls the CL.TE and TE.CL probes and emits two responses for the
client-side desync probe; an intrusive scan reports three high findings —
HTTP request smuggling (CL.TE) (`9000200`), HTTP request smuggling (TE.CL)
(`9000201`), and Client-side desync (`9000202`) — each `Firm` with raw
evidence and successful timing controls; light/medium scans report none.
190 tests green, fmt+clippy clean, release build ok.

## Phase 5 — v1.0 (product surface)

### Phase 5a — SARIF, CI mode, Docker — ✅ DONE

- [x] SARIF 2.1.0 renderer (`vane_report::sarif`): rules per issue-definition
      id (tags/CWE, help text, default level), results with levels
      `error/warning/note/none`, URL location, parameter/severity/confidence
      properties, and `vaneFinding/v1` partial fingerprints
- [x] `vane scan --out <base>` writes `<base>.sarif` alongside HTML and JSON
- [x] `--fail-on <severity>` CI gate (`high|medium|low|info`, rank-based in
      `Severity::at_or_above`): reports are written first, then exit code 2
      with a policy message; FalsePositive never trips; invalid values exit 1
      before scanning
- [x] `Dockerfile` (two-stage `rust:bookworm` → `debian:bookworm-slim`,
      bundled SQLite, `ENTRYPOINT ["vane"]`) and `.dockerignore`
- [x] Unit tests for SARIF + severity gate, CLI integration test
      `crates/vane-cli/tests/ci_mode.rs` (spawns the binary, checks exit 2/0,
      artifacts, SARIF result, invalid severity), and `examples/ci-demo/`

**Exit demo (verified):** `examples/ci-demo/` scanned with `--fail-on high`
writes `.html`, `.json`, and `.sarif` (reflected-XSS result `ruleId 2097920`,
`level error`), prints `policy: failing — 1 finding(s) at or above 'high'`, and
exits 2; the same scan without `--fail-on` exits 0. 132 tests green, fmt+clippy
clean, release build ok.

### Phase 5b — Declarative YAML check DSL (`vane-dsl`) — ✅ DONE

- [x] New `vane-dsl` crate: YAML schema (single/multi-document) compiled to
      `ActiveCheck`; strict validation (`dsl.` id prefix, active phase only,
      insertion point scope, known insertion kinds, regex compile, matcher
      presence, OAST placeholder consistency)
- [x] Probe placeholders: `{marker}` (unique canary), `{original}`,
      `{oast}`/`{oast_url}`, `{oast_domain}`, `{oast_authority}`; JSON
      insertion-point encoding matches built-in checks
- [x] Response matchers (AND across types): `status`, `body_contains`,
      `body_contains_any`, `body_not_contains`, `body_regex`,
      `body_contains_marker`, `header_contains`; per-parameter kind/skip
      filters; detail templates with `{id}/{param}/{payload}/{marker}/{status}`
- [x] OAST support: `match.oast: true` mints payloads per parameter, waits once
      with `wait_any`, reports `Certain` findings with interactions attached;
      `uses_oast` inferred from placeholders
- [x] Inline metadata overrides (`name`, `severity`, `confidence`,
      `remediation`, `cwe`) on top of catalog `issue_def_id`; added generic
      `dsl.generated` issue definition (`9000001`)
- [x] Runner APIs `run_scan_with_checks` / `run_resumable_scan_with_checks`
      append extras to the active corpus under normal phase gating;
      `ActiveCheck::id` returns `&str` to support runtime-loaded checks
- [x] CLI `--checks <file-or-dir>` (repeatable), catalog validation,
      `loaded N declarative check(s)` progress line
- [x] 8 `vane-dsl` unit tests, `e2e_dsl.rs` (response match, marker match with
      metadata overrides, A3 phase gating, OAST callback), CLI `--checks` test,
      and `examples/dsl-demo/`

**Exit demo (verified):** `examples/dsl-demo/` loads three YAML checks and
reports high **SQL injection** (`1049088`) on `/sqli?q=` from a response
signature, medium **Reflected marker (declarative)** (`9000001`) on
`/echo?token=` with inline name/CWE/remediation overrides, and high **External
service interaction (HTTP)** (`3146256`) on `/proxy?endpoint=` with a live OAST
callback (`--fail-on high` exits 2). 142 tests green, fmt+clippy clean, release
build ok.

### Phase 5c — MCP server adapter (`vane-mcp`) — ✅ DONE

- [x] New `vane-mcp` crate on the official `rmcp` 3.x SDK (stdio transport,
      tools capability, schemars input/output schemas, `Json<T>` structured
      results) and CLI `vane mcp [--preset]`; tracing and startup output go to
      stderr so stdout carries only JSON-RPC
- [x] Task control plane: `start_scan`, `run_dsl_checks`, `list_tasks`,
      `get_task`, `stop_task`; in-memory task registry with per-task
      `CancellationToken`; each scan runs on a dedicated thread with a
      current-thread runtime (the audit future is `!Send` because of the
      optional `&Store`); statuses running/cancelling/completed/cancelled/failed
      plus the last 200 progress lines
- [x] Finding queries (`query_findings`): explicit task id or most recent
      completed task; severity/confidence/issue-def/URL-substring/parameter
      filters; structured rows with detail, remediation, CWE, evidence count,
      and attached OAST interactions
- [x] DSL control: `validate_dsl_checks` and `run_dsl_checks` reuse `vane-dsl`
      loading, duplicate-id rejection, catalog validation, metadata summaries,
      and `run_scan_with_checks` phase gating; `oast_enabled` per-scan override
- [x] OAST control plane: `mint_oast_payload` (1..=32 payloads, optional label)
      lazily starts a session-shared `OastServer` from the default preset's
      `[oast]` settings; `list_oast_interactions` returns recorded callbacks;
      per-scan OAST callbacks stay attached to scan findings
- [x] 3 `vane-mcp` unit tests, `crates/vane-mcp/tests/e2e_mcp.rs` (real rmcp
      client over duplex: tool discovery/schemas, scan lifecycle + filters,
      cancellation, DSL+OAST scan, mint/callback round-trip), CLI stdio smoke
      test `crates/vane-cli/tests/mcp_stdio.rs`, and `examples/mcp-demo/`

**Exit demo (verified):** `examples/mcp-demo/` starts the Python fixture and
runs the stdlib MCP client, which connects to `vane mcp`, lists the tools,
validates three inline DSL checks, starts a scan task, polls it to completion
(5 pages, 10 findings), queries the reflected-XSS (`2097920`), SQL-injection (`1049088`),
declarative marker (`9000001`), and OAST (`3146256`) findings, mints an OAST
payload, triggers its callback, and reads the interaction back over MCP.
151 tests green, fmt+clippy clean, release build ok.

### Phase 5d — Named preset registry — ✅ DONE

- [x] Data registry `presets/registry.toml` with metadata per preset (id,
      name, UUID, description, featured/default flags, display order, tags,
      config `file`) plus compile-time embedding of the registry and config
      diffs in `vane-core::preset`; validation rejects duplicate ids/UUIDs,
      malformed metadata, missing files, invalid TOML, and zero/multiple
      defaults
- [x] Six built-in presets: existing `passive`, `light` (default), `medium`,
      `intrusive` tiers plus end-to-end `ci` (bounded fast light scan for
      pipelines) and `deep` (full ladder, thorough execution, larger crawl
      caps, nested depth 3, OAST)
- [x] Shared resolver `resolve_preset` (`None` → registry default, case-
      insensitive built-in id, or custom TOML path fallback) used by
      `vane scan --preset`, `vane phases`, `vane mcp --preset`, and MCP tool
      arguments; `ResolvedPreset` records source/label; `Preset::overlay_on`
      for library layering; `Phase::label()` shared by CLI/MCP/registry
- [x] CLI `vane presets [--json]` (table: id, name, flags, order, tags, UUID,
      description; JSON adds phases) and `vane phases <id|path>` printing the
      resolved preset label and phase labels
- [x] MCP `list_presets` tool (metadata + enabled phases) and named preset
      resolution in `start_scan` / `run_dsl_checks`; `VaneMcp::new()` uses the
      registry default and `from_preset(spec)` replaces `from_preset_path`
- [x] 6 `vane-core` preset unit tests, `crates/vane-cli/tests/presets_cli.rs`
      (table/JSON, named phases/custom path/errors, `passive` vs `ci` scan
      behavior, fail-fast invalid presets for `scan`/`mcp`), MCP e2e/stdio
      assertions for `list_presets` + unknown preset, and `examples/preset-demo/`

**Exit demo (verified):** `examples/preset-demo/` lists the six built-in
presets with metadata and phases, shows `vane phases ci` (A1/A2, OAST off)
and `deep` (through A5), and scans the reflected-XSS fixture: `--preset
passive` reports no active XSS while `--preset ci` reports high **Cross-site
scripting (reflected)** (`2097920`) on `/vuln?q=hello` parameter `q`, and a
custom TOML path resolves the same way. 161 tests green, fmt+clippy clean,
release build ok.

### Phase 5e — Check corpus expansion (40 → 60) — ✅ DONE

- [x] 6 new passive P1 checks (`crates/vane-checks/src/passive_extra.rs`):
      `headers.csp_malformed` (`2098438`), `headers.content_type_incorrect`
      (`8389632`), `headers.nosniff_missing` (`9000300`),
      `headers.frame_protection` (`9000301`), `cookies.samesite` (`9000302`),
      `cookies.prefix` (`9000303`); cookie parser extended with Path/SameSite
      and shared with the original cookie checks
- [x] 12 new active checks (`crates/vane-checks/src/active_extra.rs`):
      `sqli.boolean` (A2) and `sqli.time` (A4) against issue `1049088`;
      `jwt.weak_hmac` (A1, `2099459`, HMAC-SHA256 dictionary check) and
      `jwt.unverified` (A1, `9000304`); active CORS probes `cors.origin_probe`
      (`2098689`), `cors.subdomain_origin` (`9000305`), `cors.null_origin`
      (`9000306`); `config.http_put` (`9000307`, OPTIONS Allow);
      `disclosure.backup` (`9000308`) and Host-scope `disclosure.source`
      (`9000309`); `graphql.introspection` (`9000310`) and
      `graphql.suggestions` (`9000311`)
- [x] 2 new A3 OAST checks (`blind_checks.rs`): `ssti.oast` (issue `1052800`,
      6 template-engine execution templates) and `ssi.oast` (issue `9000312`,
      `exec`/`wget` directives) raising the blind corpus to 13 checks
- [x] `absolute_uri_from_target` now percent-encodes `#` as `%23` so query
      payloads containing fragments (e.g. SSI `<!--#exec`) route intact; added
      regression test
- [x] 13 new clean-room issue definitions (`9000300`–`9000312`) appended to
      existing data files; three existing placeholders (`2098438`, `8389632`,
      `2099459`) are now used; catalog is 55 definitions (54 referenced + 1
      `dsl.generated`)
- [x] Tests: 4 passive-extra, 4 active-extra, 1 template-gadget, 1 `vane-http`
      URI-encoding regression, 1 catalog count test (24 passive + 36 active =
      60), and `crates/vane-audit/tests/e2e_corpus.rs` (6 live-fixture tests
      covering every new check) plus `examples/corpus-demo/`

**Exit demo (verified):** `examples/corpus-demo/` scanned at the light tier
reports malformed CSP (`2098438`), missing nosniff (`9000300`), frameable
response (`9000301`), cookie missing SameSite (`9000302`), `__Secure-` cookie
without Secure (`9000303`), content-type mismatch (`8389632`), CORS arbitrary
origin (`2098689`), weak JWT HMAC (`2099459`), boolean SQLi (`1049088`),
backup disclosure (`9000308`), source disclosure (`9000309`), GraphQL
introspection/suggestions (`9000310`/`9000311`), and HTTP PUT enabled
(`9000307`). 207 tests green, fmt+clippy clean, release build ok.

### Phase 5f — Nuclei HTTP template compatibility — ✅ DONE

- [x] Additive `vane-dsl::nuclei` module next to the native YAML DSL (native
      `--checks` schema, loaders, and behavior unchanged); `NucleiCheck`
      compiles HTTP templates into Host-scope `ActiveCheck`s running through
      the scoped `AuditHttp`/OAST paths with normal phase gating
- [x] Supported template subset: `id`, `info` (`name`, `severity`,
      `description`, `remediation`, `classification.cwe-id`), top-level
      `variables` + `{{...}}` interpolation/helpers, `http`/`requests` blocks
      with `method`/`path`/`raw`/`headers`/`body`, `payloads` + `attack`
      (`batteringram`/`pitchfork`/`clusterbomb`, 10k combination cap), regex
      `extractors` feeding sequential multi-block requests, and `matchers`
      (`status`, `size`, `word`, `regex`, `dsl`, `binary`) with
      `condition`, `part`, `negative`, `case-insensitive`, and
      `matchers-condition`
- [x] Safe matcher DSL subset (`&&`/`||`/`!`, comparisons, helpers such as
      `contains`/`icontains`/`regex`/`len`/`to_lower`) over response fields
      (`status_code`, `content_length`, `duration`, `body`, `header`,
      `all_headers`, `raw`, `all`) and OAST interaction fields
- [x] `{{interactsh-url}}` OAST integration: mint per probe in OAST blocks,
      wait once for callbacks, evaluate `interactsh_protocol`/`_request`/
      `_response` matcher parts and DSL fields, attach interactions to findings;
      CLI auto-enables `[oast]` when a loaded template needs it; `interactsh`
      callbacks inside the wait window carry full template metadata
- [x] Deterministic synthetic issue ids in reserved namespace
      `0x4E000000 | (fnv1a32(template_id) & 0x00FFFFFF)` so templates keep
      distinct identities in JSON/SARIF/fingerprints without catalog schema
      changes; duplicate ids/hash collisions rejected; `info` supplies name,
      severity (Critical → High), description, remediation, CWE; findings are
      `Firm` with probe exchange evidence
- [x] Strict YAML/file/path loaders (`load_nuclei_templates*`) and lenient
      directory loader with skip reasons; unsupported protocols/features
      (`dns`, `network`, `ssl`, `code`, `flow`, ...), matcher types, and
      extractor types fail clearly
- [x] CLI `vane scan --nuclei-templates <file-or-dir>` (repeatable) and
      `--nuclei-phase <A1..S3>` override; logs loaded count and per-file skips;
      coexists with `--checks`
- [x] Tests: `vane-dsl` unit tests (parsing/validation/attacks/loaders/
      matchers/request building, expression interpolation/helpers/DSL),
      `crates/vane-audit/tests/e2e_nuclei.rs` (4 live-fixture tests: payloads +
      matchers, raw/helpers/extractor chain, interactsh OAST + phase gating,
      native DSL + Nuclei coexistence), `crates/vane-cli/tests/nuclei_cli.rs`
      (3 CLI tests: skip reporting + phase override + JSON/SARIF synthetic ids,
      native/Nuclei coexistence, strict invalid-template/phase errors), and
      `examples/nuclei-demo/`
- [x] Docs: [`17-nuclei.md`](17-nuclei.md) as-built guide/cross-link from
      [`10-dsl.md`](10-dsl.md)

**Exit demo (verified):** `examples/nuclei-demo/` loads three Nuclei HTTP
templates and scans the fixture: high **SQL error signature (Nuclei demo)**
(`CWE-89`, variables + `batteringram` payloads + AND matchers), medium
**Extracted CSRF token accepted (Nuclei demo)** (multi-block regex extractor
chain), and high **Proxy fetched interactsh URL (Nuclei demo)** (`CWE-918`,
with the HTTP OAST interaction attached); `--fail-on high` exits 2.
226 tests green, fmt+clippy clean, release build ok.

### Phase 5g — HTTPS / TLS transport — ✅ DONE

- [x] `vane-http` now builds its hyper client over
      `hyper_rustls::HttpsConnector<HttpConnector>` (HTTP/1.1, rustls `ring`
      provider, TLS 1.2/1.3, bundled Mozilla `webpki-roots`, normal
      certificate/hostname verification, 10s TCP connect timeout); `supports`
      accepts `http` and `https`
- [x] All existing transport features apply to HTTPS with no config schema
      changes: redirects, rate limiting, per-host concurrency, traffic log,
      session cookie jar (`Secure` cookies now send), crawler, passive/active
      checks, OAST, CLI/MCP scans, and `vane send`
- [x] `send_raw` explicitly rejects `https://` instead of writing plaintext to
      port 443; raw smuggling/desync probes remain plain HTTP/1.1
- [x] `vane-http` tests: scheme support test plus a local rcgen CA + TLS 1.3
      server test verifying that the configured root completes an HTTPS GET
      (`200 secure-ok`), default Mozilla roots reject the self-signed CA as a
      transport error, and `send_raw` rejects `https://`; added rcgen and
      tokio-rustls dev-dependencies
- [x] Docs: [`18-https.md`](18-https.md); updated sessions/smuggling notes and
      README status
- [x] Live passive baseline: `vane scan https://www.nasa.gov/` with a
      conservative passive-only preset (15-page depth-2 cap, 1 req/s, single
      host slot) crawled 15 HTTPS pages with 0 crawl errors and wrote
      HTML/JSON/SARIF reports (33 info/low hygiene findings, no active probes).
      Tesla returned an Akamai 403 from the test environment and was not
      bypassed.

**Exit demo (verified):** `https://www.nasa.gov/` passive scan fetched 15
pages over TLS with 0 errors; local TLS test proves trusted-root success and
untrusted-CA rejection. 228 tests green, fmt+clippy clean, release build ok.

### Phase 5h — TLS controls (custom CA, mTLS, versions, insecure) — ✅ DONE

- [x] `TlsConfig` in `ScanConfig` / `[tls]` TOML (overlay-aware) with
      `insecure`, `ca_file`, `client_cert`, `client_key`, `min_version`, and
      `max_version`; defaults stay verification-on with Mozilla roots so
      existing presets need no changes
- [x] `vane-http` builds the rustls `ClientConfig` from `TlsConfig`:
      custom PEM CA bundles are added to the bundled Mozilla roots; optional
      PEM client certificate chain + private key (PKCS#8/PKCS#1/SEC1) enable
      mTLS; `min_version`/`max_version` pin TLS 1.2/1.3 bounds; `insecure`
      installs an accept-any-server verifier (still checks handshake
      signatures) behind a warning; `HttpStack::new` now returns
      `Result<Self, StackInitError>` with clear config/PEM errors before any
      network work
- [x] `send_raw` now wraps `https://` probes in `tokio-rustls` with the same
      `ClientConfig`, so smuggling/desync raw probes work over HTTPS with the
      same politeness slots, timeouts, and 64 KiB cap as plain HTTP probes
- [x] CLI `--insecure`, `--ca-file`, `--client-cert`, `--client-key`,
      `--tls-min`, `--tls-max` flattened onto `scan`, `send`, and `fuzz`;
      MCP/preset scans inherit `[tls]` through `ScanConfig`
- [x] Tests: `vane-http` mTLS/custom-CA success + rejection paths, insecure
      mode + raw HTTPS probe, TLS 1.3-only version-bound enforcement, config
      validation errors; `vane-core` `[tls]` overlay test; CLI `tls_cli.rs`
      (4 tests) for flag plumbing and pre-network validation; docs
      [`18-https.md`](18-https.md) extended

**Exit demo (verified):** local rcgen CA + mTLS fixture: `ca_file` +
`client_cert` + `client_key` completes the handshake and returns `200
secure-ok`; CA-only is rejected by the mTLS server; TLS 1.3-only server
rejects a `max_version = "1.2"` client and accepts `min_version = "1.3"`;
insecure mode accepts a private CA and raw HTTPS probe returns parsed `200`.
236 tests green, fmt+clippy clean, release build ok.

### Phase 5i — HTTP/2 transport (ALPN + h2c) — ✅ DONE

- [x] `HttpConfig` in `ScanConfig` / `[http]` TOML (overlay-aware) with
      `http2` (default `true`) and `h2c` (default `false`); defaults negotiate
      HTTP/2 over TLS via ALPN with HTTP/1.1 fallback while leaving cleartext
      HTTP/1.1 unchanged unless h2c is enabled, so existing presets need no
      changes
- [x] `vane-http` enables `hyper`/`hyper-util`/`hyper-rustls` HTTP/2 features;
      the TLS connector offers ALPN `h2` + `http/1.1` when `http2 = true`, and
      builds a second hyper client with `http2_only(true)` for opt-in
      cleartext h2c prior knowledge (no HTTP/1.1 Upgrade dance)
- [x] `HttpStack::new` rejects `h2c = true` with `http2 = false` before any
      network work via `StackInitError::HttpConfig`; the same validation runs
      in the CLI
- [x] CLI `--http1` (force HTTP/1.1, clears both flags) and `--h2c` (enable
      cleartext prior knowledge) flattened onto `scan`, `send`, and `fuzz`, with
      clap conflict enforcement; MCP/preset scans inherit `[http]` through
      `ScanConfig`
- [x] Raw framing probes (`send_raw`) remain HTTP/1.1 plain/HTTPS and bypass
      the HTTP/2 clients; documented as a smuggling/desync boundary
- [x] Tests: `vane-http` ALPN h2 negotiation + HTTP/1.1 fallback, h2c prior
      knowledge cleartext-only server, h2c-disabled rejection, invalid config
      combination; `vane-core` `http_preset_overlays`; CLI `http2_cli.rs`
      (3 tests) for conflict/validation/list-positions plumbing
- [x] Docs: [`19-http2.md`](19-http2.md); updated
      [`18-https.md`](18-https.md), [`15-smuggling.md`](15-smuggling.md),
      [`13-fuzz.md`](13-fuzz.md), [`02-architecture.md`](02-architecture.md),
      [`01-feature-map.md`](01-feature-map.md), and README
- [x] Demo: `examples/http2-demo/` + `crates/vane-http/examples/http2_server.rs`
      (HTTPS ALPN server plus h2c-only listener)

**Exit demo (verified):** local demo target: default `vane send` over HTTPS
reports `x-served-protocol: HTTP/2.0` while `--http1` reports `HTTP/1.1`;
`vane scan http://127.0.0.1:18197/ --h2c --fail-on high` crawls the
h2c-only fixture (2 pages, 0 crawl errors), finds the high reflected-XSS
finding on `/vuln?q=hello`, and exits 2. 244 tests green, fmt+clippy clean,
release build ok.

### Phase 5j — Proxy chaining (forward + CONNECT, no_proxy, auth) — ✅ DONE

- [x] `ProxyConfig` in `ScanConfig` / `[proxy]` TOML (overlay-aware) with
      `url` (`http://[user:pass@]host[:port]`, `None` disables) and `no_proxy`
      (domains/subdomains, leading-dot domains, IPs, CIDRs, `*`); defaults
      preserve direct behavior so existing presets need no changes
- [x] `vane-http` proxy runtime validates URLs in `HttpStack::new`
      (`StackInitError::ProxyConfig`) before network work: only `http://`
      endpoints, host required, non-zero port, no path/query/fragment, errors
      never echo userinfo; Basic auth derived via `hyper-util`'s `Matcher`
      (Percent-decoded userinfo → `Proxy-Authorization: Basic ...`)
- [x] Per-destination routing: `http://` forward proxy emits absolute-form
      request targets and injects configured `Proxy-Authorization` on the
      proxy hop; `https://` opens an HTTP/1.1 `CONNECT` tunnel then runs the
      normal TLS/ALPN stack inside (custom CA, mTLS, TLS bounds, insecure mode,
      h2/http1.1); h2c opens a `CONNECT` tunnel then sends HTTP/2 prior
      knowledge; raw framing probes tunnel both `http://` and `https://` via
      `CONNECT` and preserve exact payload bytes; proxy auth is never injected
      into tunneled destination requests
- [x] `no_proxy` uses `hyper-util` `Matcher` semantics and is evaluated per
      request, so bypassed hosts, redirects, and session re-auth stay correct;
      redirects, rate limiting, per-host concurrency, timeouts, cookie jar,
      traffic logging, crawler, checks, OAST, and reports all remain on the
      single shared `HttpStack`
- [x] Error surfacing: forward `407` and `CONNECT 407` become
      `SendError::Transport("proxy error: ... (407)")`, other `CONNECT`
      failures include `proxy error: CONNECT failed with HTTP <code>`, and
      hyper errors render the full source chain (`error_chain`) so connector
      causes survive
- [x] CLI `--proxy <URL>` and repeatable/comma-separated `--no-proxy <HOSTS>`
      flattened onto `scan`, `send`, and `fuzz` (including
      `fuzz --list-positions`); MCP/preset scans inherit `[proxy]`
- [x] Tests: `vane-http` unit tests for validation/no_proxy matching, forward
      absolute-form + Basic auth, redirects/session login through proxy,
      HTTPS CONNECT with custom CA + mTLS, ALPN h2 inside tunnel with no proxy
      auth leakage, h2c over CONNECT, 407/refused-proxy error surfacing,
      no_proxy bypass, and raw HTTP/HTTPS tunneling; `vane-core`
      `proxy_preset_overlays`; CLI `proxy_cli.rs` (5 tests)
- [x] Docs: [`20-proxy.md`](20-proxy.md); updated
      [`18-https.md`](18-https.md), [`19-http2.md`](19-http2.md),
      [`02-architecture.md`](02-architecture.md),
      [`01-feature-map.md`](01-feature-map.md), and README
- [x] Demo: `examples/proxy-demo/` +
      `crates/vane-http/examples/proxy_server.rs` (Basic-auth forward/CONNECT
      proxy plus HTTP and HTTPS reflected-XSS origins)

**Exit demo (verified):** local `examples/proxy-demo/` fixture (`proxy_server.rs`): `vane send`
through the Basic-auth (`demo:demo`) proxy returns `200 OK` and the proxy log
shows `GET http://127.0.0.1:18200/ proxy-auth=ok`; wrong credentials fail with
`proxy error: proxy authentication required (407)`; `--no-proxy 127.0.0.1`
bypasses a dead proxy and still returns `200 OK`; `vane scan
https://127.0.0.1:18201/ --ca-file <ca.pem> --proxy http://demo:demo@127.0.0.1:18202
--fail-on high` logs `CONNECT 127.0.0.1:18201 proxy-auth=ok`, crawls 2 pages
with 0 errors, finds the high reflected-XSS finding on `/vuln?q=hello`, and
exits 2. 259 tests green, fmt+clippy clean, release build ok.

### Phase 5k — Match/replace rewrite rules — ✅ DONE

- [x] `RewriteConfig`/`RewriteRule` in `ScanConfig` / `[rewrite]` TOML
      (overlay-aware) with ordered `rules`: `direction` (`request` default or
      `response`), `part` (`headers`/`body`/`all`), `pattern`, `replacement`,
      `regex` (default true; literal byte mode when false), `enabled` (default
      true; disabled rules ignored); defaults leave rewriting off so existing
      presets need no changes
- [x] `vane-http` `RewriteRuntime` compiles enabled rules at stack init and
      rejects empty patterns or invalid regexes before network work via
      `StackInitError::RewriteConfig` (errors name the 1-based rule number);
      regexes run on raw bytes (`regex::bytes`) with `$1` capture expansion
- [x] Request rules run in `HttpStack::send_once` before hyper builds the
      outbound request: rewritten target/headers/body are sent and recorded in
      the traffic log, caller requests stay untouched, body rewrites get fresh
      request framing, and rules apply uniformly to direct/proxy/TLS/HTTP2
      traffic; cookie/proxy-auth injection still follows the rule pass
- [x] Response rules run on the normalized response before redirect
      resolution, cookie-jar storage, traffic logging, checks, evidence, and
      reports: rewritten `Location` drives redirects, rewritten `Set-Cookie`
      feeds the session jar, and body-length changes update existing
      `Content-Length` headers in place
- [x] CLI `--rewrite <PATH>` (repeatable TOML rule files with top-level
      `[[rules]]`) flattened onto `scan`, `send`, and `fuzz` (including
      `fuzz --list-positions`); preset rules run first, then `--rewrite` files
      in order; missing/unparseable/rule-less files fail before network work;
      MCP/preset scans inherit `[rewrite]`
- [x] Raw framing probes (`send_raw`) bypass rewrite rules so smuggling/desync
      payload bytes stay exact (documented boundary)
- [x] Tests: `vane-http` rewrite-unit + integration tests (regex/literal bytes,
      validation, part scoping, `Content-Length` normalization, request
      header/body/target rewrite + log, response redirect/cookie/header/body
      rewrite, raw-probe bypass); `vane-core` `rewrite_preset_overlays`; CLI
      `rewrite_cli.rs` (4 tests) for send/scan/fuzz plumbing and pre-network
      errors
- [x] Docs: [`21-rewrite.md`](21-rewrite.md); updated
      [`20-proxy.md`](20-proxy.md), [`13-fuzz.md`](13-fuzz.md),
      [`15-smuggling.md`](15-smuggling.md),
      [`02-architecture.md`](02-architecture.md),
      [`01-feature-map.md`](01-feature-map.md), and README
- [x] Demo: `examples/rewrite-demo/` (`target.py` header-gated fixture +
      `rules.toml` request header injection + response header/body rewrite)

**Exit demo (verified):** `examples/rewrite-demo/` target on port 18300:
without `--rewrite`, `vane send` shows `x-demo-response: raw`, `gate: closed`,
and `RAW_BODY_MARKER`; with `--rewrite examples/rewrite-demo/rules.toml` it
shows `x-demo-response: rewritten`, `gate: open`, `REWRITTEN_BODY_MARKER`, and
a matching updated `content-length`; `vane scan http://127.0.0.1:18300/
--rewrite examples/rewrite-demo/rules.toml --out /tmp/rewrite-demo --fail-on
high` crawls 3 pages with 0 errors, finds the high reflected-XSS finding on
`/vuln?q=hello`, and exits 2. 272 tests green, fmt+clippy clean, release build
ok.

### Phase 5l — OpenAPI / Swagger API seeding — ✅ DONE

- [x] New `vane-api` crate: parses OpenAPI 3.x and Swagger 2.0 documents
      (JSON or YAML) into concrete seed `Request`s (`import_openapi_file` /
      `import_openapi_str`); supports server/basePath resolution (server
      variables, relative/absolute server URLs contributing path only,
      operation/path-level server overrides, Swagger `basePath`), local
      JSON-pointer `$ref`s for parameters/requestBodies/schemas/path items
      with cycle/depth guards, `allOf` property merging, `oneOf`/`anyOf` first
      branch, all HTTP operation methods, path/query/header/cookie parameters
      with operation-level overrides, path-template URL encoding, sample
      selection from examples/defaults/enums/type+format, JSON and
      form-urlencoded bodies (OpenAPI 3 `requestBody` + Swagger 2 `body`/
      `formData`), deterministic raw request bytes (method, target, Host,
      Connection close, headers, Content-Type/Length, body), clear errors for
      missing version/paths, empty operations, external/unresolved refs, bad
      header values, and malformed templates
- [x] `ApiConfig` in `ScanConfig` / `[api]` TOML overlay with `openapi:
      Option<String>` (default None); CLI `scan --openapi <PATH>`; spec parsed
      before any network or store work with path+cause errors; progress line
      `api: imported N operation(s) from <path>`
- [x] `vane-crawl` gains `crawl_with_seeds`: queues explicit seed requests at
      depth 0 after the start URL, preserves each request's method/headers/body
      as `CrawledPage.exchange.request`, shares same-origin scope, page/time
      limits, politeness, redirects, proxy/TLS/HTTP2/rewrite/cookies, robots
      seeding, link discovery, and callbacks; request dedup uses `METHOD URL`
      so GET/POST same URL both fetch; rejected seeds archive as unsent
- [x] `vane-audit` imports `[api] openapi` before crawl or store setup and
      feeds seeds through `crawl_target` to the shared passive/active stages,
      evidence, store archives, resume/delta flow, and reports
- [x] JSON body scanning fix: `active_checks::probe_request` now re-quotes/
      escapes `ParamJson` payloads through `helpers::encode_splice`, so
      SQLi/XSS/traversal/open-redirect probes stay valid JSON and reach
      server-side string handling (POST JSON seed bodies are now genuinely
      attackable by built-in active checks)
- [x] Tests: `vane-api` 3 unit + doc test (OpenAPI 3 YAML all parameter/body
      parts, Swagger 2 JSON `$ref`/`allOf`/formData, bad-doc/external-ref/
      unresolved-ref errors); `vane-core` `api_preset_overlays`;
      `vane-audit/tests/e2e_api.rs` (2) baseline vs seeded scan finding SQLi
      on GET query + POST JSON body with evidence and invalid-spec fail;
      `vane-cli/tests/api_cli.rs` (3) `--openapi` flag exit 2 + report JSON,
      preset `[api]` inheritance, missing/malformed/empty spec pre-network
      failure
- [x] Docs: [`22-openapi.md`](22-openapi.md); updated
      [`02-architecture.md`](02-architecture.md),
      [`01-feature-map.md`](01-feature-map.md), and README
- [x] Demo: `examples/openapi-demo/` (`target.py`, `openapi.yaml`, README)
      with unlinked GET query and POST JSON API operations

**Exit demo (verified):** `examples/openapi-demo/` target on port 18310:
baseline `vane scan http://127.0.0.1:18310/ --out /tmp/openapi-demo-baseline
--fail-on high` crawls 1 page, reports 4 passive findings, exits 0 (no high);
with `--openapi examples/openapi-demo/openapi.yaml` the scan logs `api:
imported 2 operation(s)`, crawls 3 pages with 0 errors, reports 8 findings
including high SQL injection on both `/api/v1/notes` (JSON body `title`) and
`/api/v1/users?search=ada` (query `search`), and exits 2 under `--fail-on
high`. 282 tests green, fmt+clippy clean, release build ok.

### Phase 5 — remaining

- [ ] Docs site; first external users

## Phase 6+ — differentiation

- WASM check sandbox; distributed queue mode; headless DOM analysis;
  agent-driven orchestration (subtask spawning); sequencer-class token analysis.

## Risk register (top 5)

| Risk | Mitigation |
|---|---|
| False positives erode trust | confidence axes + evidence-first findings from day 1; golden tests pin behavior |
| Insertion-point derivation complexity | pure function + exhaustive proptests before any check depends on it |
| OAST infra burden at dev time | self-hosted listener shipped in Phase 3; Interactsh adapter remains optional for CI portability |
| Check-corpus scale (190 defs) | catalog-as-data; checks grouped by machinery; community DSL later |
| Scope creep toward Burp parity | feature map priorities are law; every PR cites a feature-map row |

## Definition of done (v1.0)

Single binary + Docker; crawl→audit→OAST→report on 3 canonical test targets
(DVWA, juice-shop, mock suite) with documented detection matrix; resumable scans;
SARIF + HTML outputs; DSL authoring guide; MCP surface; ≥60 checks across P/A tiers.
