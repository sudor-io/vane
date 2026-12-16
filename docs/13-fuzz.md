# Fuzzer (`vane-fuzz`, `vane fuzz`) — As-Built (Phase 4h)

`vane-fuzz` is the reusable single-send-path fuzzer engine (Burp Intruder
analog) and `vane fuzz` is its CLI adapter. It reuses the engine's
insertion-point algebra for positions and the scoped `vane-http` stack for
every request, so positions, payload sets, payload processors, four attack
types, and Nuclei-inspired matchers all go through one library API.

## 1. Library API

```rust
let positions = vane_fuzz::discover_positions(&request, &config); // uses config.insertion_points
let selected = vane_fuzz::PositionFilter { selectors: vec!["param_url:q".into()], ..Default::default() }
    .apply(&positions)?;
let output = vane_fuzz::fuzz(
    request,
    config,
    FuzzOptions {
        positions: selected,
        attack: AttackType::Sniper,
        payload_sets: vec![vec!["hello".into(), "'".into()]],
        processors: vec![PayloadProcessor::UrlEncode],
        matchers: MatchRules { status: vec![500], body_contains: vec!["SQL".into()], ..Default::default() },
        max_cases: Some(10_000),
    },
    cancel_token,
).await?;
```

Public surface (`crates/vane-fuzz/src/lib.rs`):

- `discover_positions(&Request, &ScanConfig) -> Vec<InsertionPoint>` — delegates
  to `derive_insertion_points` with the config's insertion-point settings
  (kinds, nested derivation, swapping, skip list, per-request cap).
- `PositionFilter { selectors, kinds, all }` with `.apply(&points)`:
  selectors are `NAME` or `KIND:NAME` (known insertion kinds; otherwise the
  whole string is a name), matched case-insensitively; `kinds` restricts by
  `InsertionKind` and ANDs with selectors; `all` selects every point and cannot
  combine with selectors/kinds. Empty/matching-nothing filters error with the
  available positions listed.
- `describe_positions(&[InsertionPoint]) -> Vec<PositionInfo>` (`kind`, `name`)
  and `position_label(point)` (`kind:name`) for display.
- `fuzz(Request, ScanConfig, FuzzOptions, CancellationToken) -> Result<FuzzOutput>`.
- Payload processing and matcher helpers: `process_payload_sets`,
  `PayloadProcessor::parse` and `.apply`, `MatchRules::compile`, and
  `CompiledMatchRules::matches`.

### Request building

- Single and multi-position assignments are composed in one byte-level splice
  per request (ascending edits over the base raw bytes), so unselected
  parameters keep their base values.
- JSON insertion points (`param_json`) include their quotes in the derived
  range; payloads are re-quoted/escaped (`\"`, `\\`) exactly like built-in
  checks.
- Location-swapping points keep their `<name>=` prefix; points with
  `create_form_body` also add `Content-Type: application/x-www-form-urlencoded`
  to the head when the request had no body/content-type.
- Multi-position attacks reject overlapping selected ranges (including duplicate
  empty insertion spots) before sending: sniper sends one position per request,
  while battering-ram/pitchfork/cluster-bomb need non-overlapping positions.
- Every request goes through `HttpStack` with `SendPolicy::from_config(&config)`
  (`fuzz` label) so throttling, per-host concurrency, timeouts, redirect policy,
  traffic logging, and optional session login/re-auth are centrally enforced.
  If `[session] enabled`, the fuzzer performs the login once before sending and
  reports the outcome in `FuzzOutput.session`.

### Planning & concurrency

`plan_cases` is pure and validates everything before any request:

| Attack | Request count | Assignment semantics |
|---|---|---|
| `sniper` | positions × total payloads | one position at a time, every payload |
| `battering-ram` | total payloads | same payload into every selected position |
| `pitchfork` | shortest set length | one payload set per position in lockstep; a single set is reused for every position |
| `cluster-bomb` | product of set lengths | Cartesian product over sets, one per position; a single set is reused for every position |

For sniper/battering-ram all payload sets are flattened in order (inline values
first, then each file). Pitchfork/cluster-bomb require either one set per
selected position or exactly one shared set; an empty set errors. `max_cases`
caps the planned request count and errors before sending.

Cases run on `tokio::task::JoinSet` bounded by
`config.execution.parallelism` (`Semaphore`), and results are sorted back into
plan order with 1-based `index`. Transport errors become per-row `error`
strings with `status`/`body_len`/`elapsed_ms` = `null` and `matched = false`.
When the cancellation token trips, no new cases are scheduled; in-flight cases
finish, `FuzzOutput.cancelled` is `true`, and completed results are returned.

## 2. Payload processors

`PayloadProcessor` runs in order over every payload before planning; result
assignments show the processed payload actually sent:

| Spec | Effect |
|---|---|
| `url-encode` / `url_encode` | percent-encode non-unreserved bytes (space → `%20`) |
| `base64` | standard padded Base64 |
| `hex` | lowercase hex bytes |
| `uppercase` / `upper` | Unicode uppercase |
| `lowercase` / `lower` | Unicode lowercase |
| `prefix=TEXT` | prepend text |
| `suffix=TEXT` | append text |
| `replace=FROM=>TO` | string replace (`FROM` non-empty) |

## 3. Matchers

`MatchRules` categories are ANDed; within a category:

| Matcher | Semantics |
|---|---|
| `status` | response status is any listed code |
| `body_size` | exact body byte length is any listed size |
| `body_contains` | every substring appears in the body |
| `body_contains_any` | at least one substring appears |
| `body_not_contains` | none of the substrings appear |
| `body_regex` | at least one Rust regex matches the body (compiled before sending; invalid patterns error before network) |
| `header_contains` | each named header exists and contains at least one listed substring |

An empty `MatchRules` matches every completed response. Matchers are
case-sensitive substring/regex checks (matching the DSL's semantics).
`MatchRules` also implements `FromStr` for a compact comma-separated form
(`status=500,body=SQL,header=Server:nginx`) for library callers.

## 4. CLI `vane fuzz`

```sh
vane fuzz <request-file> [--url <scheme://host[:port]>] [--preset <id|path>]
```

`<request-file>` is a raw HTTP request (CRLF/LF normalized, URL derived from
the target line + `Host` header unless `--url` overrides the destination).
`--preset` resolves built-in names or a TOML path (registry shared with
`scan`/`phases`/`mcp`); its `execution` limits and `[session]` apply, while
`execution.redirect` is forced to `never` unless `--follow-redirects` is given.

### Positions

- `--list-positions` (with optional `--json` for `{count, positions:[{kind,name}]}`)
  prints derived positions and exits before requiring payloads/selection.
- `--position <SELECTOR>` (`NAME` or `KIND:NAME`, repeatable),
  `--kind <KIND>` (repeatable), or `--all-positions` select positions. An empty
  filter is an error listing available positions; `--all-positions` cannot
  combine with `--position`/`--kind`.

### Payloads & attack

- `-p, --payload <VALUE>` repeatable forms one inline payload set (first).
- `--payload-file <PATH>` repeatable reads one payload per line (blank lines
  skipped); each file is one set. Inline values and files together produce sets
  in that order.
- `--processor <SPEC>` repeatable applies payload processors in order.
- `--attack <sniper|battering-ram|pitchfork|cluster-bomb>` (default `sniper`).
- `--max-cases <N>` (default `10000`) caps the plan before sending.

### Match flags

- `--match-status <CODE>` exact status (repeatable)
- `--match-size <BYTES>` exact body size (repeatable)
- `--match-body <TEXT>` substring that must appear (repeatable, ALL)
- `--match-body-any <TEXT>` substring where at least one appears (repeatable)
- `--match-body-not <TEXT>` substring that must not appear (repeatable)
- `--match-regex <REGEX>` Rust regex matching body (repeatable, ANY)
- `--match-header <Name:substring>` header containment (repeatable; each named
  header must contain at least one listed substring)

### Output

Default output is an aligned table with columns `#`, `POSITION`, `PAYLOAD`,
`STATUS`, `SIZE`, `TIME(ms)`, `MATCH` (`*` when matched, `-` otherwise), and
`ERROR`, followed by
`fuzz: <matched>/<requests> matched (attack=<attack>, positions=<n>)`.
`--json` prints the serialized `FuzzOutput` instead:

- `target`, `attack`, `positions` (`kind`, `name`), `results`, `request_count`,
  `matched_count`, `cancelled`, and `session` when configured.
- Each `FuzzResult`: `index` (1-based plan order), `assignments` (`position`,
  `kind`, `payload`), `status`, `body_len`, `elapsed_ms`, `matched`, `error`.
- Session message prints to stderr (`· session: ...`); Ctrl-C cancels pending
  cases and reports partial results.

Validation errors (no positions, no payloads, unknown attack/kind/processor,
invalid regex/header matcher, plan over cap, missing files) exit non-zero before
sending network traffic.

## 5. Verification

- `vane-fuzz` unit tests (11): attack planning matrix for all four attacks,
  single-set reuse, empty/mismatched/max-cases validation, matcher category
  semantics + `FromStr`, payload processor order/base64/hex/URL-encode/parse
  errors, position filter/selectors, request building (multi-position splice,
  JSON quoting, form-body header, overlap rejection).
- `crates/vane-fuzz/tests/e2e_fuzz.rs` (3): live fixture sniper scan with
  status/body matcher and unselected-param preservation; battering-ram,
  pitchfork, and cluster-bomb compose real multi-position requests; header /
  regex / size / body-any / body-not matchers against real responses.
- `crates/vane-cli/tests/fuzz_cli.rs` (3): `--list-positions` table + JSON,
  payload-file + processor + table/JSON fuzz output, battering-ram multi-position
  request, redirect no-follow/follow behavior, and validation errors.
- Live demo: `examples/fuzz-demo/`.

## 6. Limits (roadmap)

- Output records status/size/time/match/error; full response bodies are not
  persisted in results (re-send a candidate with `vane send` for inspection).
- No OAST callback-aware payload templates yet (payloads are literal values;
  paste a minted callback URL from `vane mcp` if needed).
- No fuzzer state persistence/resume or content-discovery response-similarity
  filtering; TLS/proxy/HTTP-2/rewrite options come from the shared HTTP stack
  (`--http1`/`--h2c`, `--proxy`/`--no-proxy`, `--rewrite`, Phases 5g–5k), so
  `fuzz --rewrite` rules apply to every fuzzed request and response (see
  [`21-rewrite.md`](21-rewrite.md)).
- `VaneMcp` does not expose a fuzz tool yet; the library and CLI are the
  supported surface.
