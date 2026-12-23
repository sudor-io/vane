# Presets and Configuration Profiles

A preset is a reusable configuration profile that controls how a Vane scan
runs: which assessment phases are enabled, how requests are paced, how deeply
crawling and input discovery proceed, whether OAST and authenticated sessions
are used, and which transport, proxy, rewrite, or API settings apply.

Vane includes six built-in presets for common workflows and supports custom TOML
preset files for team- and environment-specific needs. This guide explains each
built-in preset, how to inspect and select profiles, how to author custom
presets, and how to troubleshoot preset resolution.

---

## Quick reference: built-in presets

| Preset | Best for | Enabled phases | OAST | Notable behavior |
|---|---|---|---|---|
| `passive` | Header/cookie hygiene review, documentation checks, zero active probes | `P1`, `P2`, `S1` | Off | Passive checks only; no active request probing. |
| `light` | Standard interactive assessments and general testing | `P1`, `P2`, `S1`, `A1`, `A2` | Off | Default profile; passive plus light active coverage. |
| `medium` | Deeper assessments that need callback-backed blind checks and timing SQLi | `P1`, `P2`, `S1`, `A1`, `A2`, `A3`, `A4`, `S2`, `S3` | On | Adds nested input exploration, location swapping, A3/A4, and stored XSS revisit (`S2`). |
| `intrusive` | Authorized full-tier testing in controlled environments | All ten phases: `P1`, `P2`, `S1`, `A1`–`A5`, `S2`, `S3` | On | Same as `medium` plus `A5` framing and desync checks. |
| `ci` | Fast pipeline checks and pull-request gates | `P1`, `P2`, `S1`, `A1`, `A2` | Off | Same phases as `light`, with crawl depth `2`, `25` pages, and `50` requests/second. |
| `deep` | Thorough scheduled or pre-release assessments | All ten phases: `P1`, `P2`, `S1`, `A1`–`A5`, `S2`, `S3` | On | Same phases as `intrusive`, with crawl depth `10`, `500` pages, and nested depth `3`. |

> **Note:** `light` is the default when no preset is specified. `light`
> disables OAST, so blind checks that require callbacks do not run under the
> built-in `light` profile even though some are associated with the `A2` tier.
> Use `medium` or a custom OAST-enabled profile when you need callback-backed
> checks.

> **Note:** `P2`, `S1`, and `S3` currently have no built-in checks. They run
> only checks you add yourself, for example custom declarative checks or
> Nuclei templates that target those phases.

---

## Choosing a preset

| Assessment goal | Suggested preset | Guidance |
|---|---|---|
| Review security headers, cookies, transport usage, CSP, CORS, or basic hygiene | `passive` | Generates no active probe traffic. Good for production-like systems where active testing is not yet approved. |
| Add a fast security gate to a pull request or deployment pipeline | `ci` | Bounded crawl and pacing with light active checks. Combine with `--fail-on high` (or your policy threshold) and upload reports. |
| Perform a standard manual or staging assessment | `light` | Includes light active checks. Add session configuration for authenticated areas and transport flags for TLS/proxy needs. |
| Validate blind vulnerabilities (SSRF, XXE, command injection, JNDI, expression injection, template/runtime code execution) or stored XSS and timing SQLi | `medium` | Enables OAST and medium phases. Configure `advertised_host` and listener addressing for remote targets. |
| Test HTTP request smuggling and client-side desync behavior | `intrusive` or a custom profile with `intrusive_active = true` | Only in an explicitly authorized environment. Review the [HTTP Smuggling and Desync Testing](15-smuggling.md) guide first. |
| Run a broad scheduled assessment over large sites or API specifications | `deep` | Larger crawl limits and deeper nested input exploration increase scan time and request volume; tune rate limits for the target. |

---

## Inspecting presets and phases

### List built-in presets

```sh
vane presets
```

This prints an aligned table with columns for preset ID, display name,
flags (`default`, `featured`), display order, tags, UUID, and description.

For machine-readable output:

```sh
vane presets --json
```

The JSON result contains a `count` and a `presets` array. Each preset entry
includes `id`, `name`, `uuid`, `description`, `featured`, `default`, `order`,
`tags`, and the enabled `phases` array. The `uuid` value is a stable identifier
for integrations that need to store or compare preset identities.

### Inspect phases and summary settings

```sh
vane phases medium
vane phases /path/to/custom-profile.toml
```

`vane phases` accepts either a built-in preset ID or a custom TOML preset path.
When omitted, it resolves the default preset (`light`). Example output for the
`medium` preset:

```text
preset: medium
selection: (true, true, true, false)
oast: enabled=true zone=oast.vane.test advertised=None
session: enabled=false login=None
active phases:
  P1  code=1  passive
  P2  code=2  passive
  S1  code=3  passive
  A1  code=11  active
  A2  code=12  active
  A3  code=13  active
  A4  code=14  active
  S2  code=21  active
  S3  code=22  active
```

| Output line | Meaning |
|---|---|
| `preset:` | Resolved label: canonical built-in ID or the supplied TOML path. |
| `selection:` | Boolean tuple in this exact order: `(passive, light_active, medium_active, intrusive_active)`. |
| `oast:` | Whether OAST is enabled, the configured zone, and the configured advertised host (or `None`). |
| `session:` | Whether a session is enabled and the configured login URL. |
| `active phases:` | All phases enabled by the resolved configuration, including passive phases; each line shows phase label, numeric code, and whether it is passive or active. |

> **Tip:** Run `vane phases <preset>` after editing a custom TOML file. It
> parses the file and shows the exact phases and summary settings before you
> send any target traffic.

> **Warning:** Misspelled or unknown keys are silently ignored. A file
> containing `medium_activ = true` loads as the defaults without any error.
> Always check that the printed `selection:` and `oast:` lines match what you
> intended. TLS, proxy, and HTTP values are not checked by `vane phases`; they
> are only validated when a scan starts.

---

## Phase reference

| Phase | Type | Minimum profile | Purpose |
|---|---|---|---|
| `P1`, `P2` | Passive | `passive` and all profiles | Inspect observed requests/responses without generating attack requests. |
| `S1` | Passive special stage | `passive` and all profiles | Follows passive selection and JavaScript analysis settings. |
| `A1` | Active (light) | `light` or higher; also `ci` | Initial validation checks such as open redirects, JWT behavior, and CORS origin probes. |
| `A2` | Active (light) | `light` or higher; also `ci` | Input validation and platform checks, including reflected XSS, error/boolean SQLi, traversal, template/expression evaluation, Put/GraphQL/disclosure checks, and light OAST checks when OAST is enabled. |
| `A3` | Active (medium) | `medium` or higher | OAST-backed blind checks for command injection, JNDI, OGNL/SpEL, SSTI/SSI, and runtime code injection. |
| `A4` | Active (medium) | `medium` or higher | Time-based SQL injection checks. |
| `A5` | Active (intrusive) | `intrusive` or `deep` only | HTTP request smuggling timing and client-side desync probes. |
| `S2`, `S3` | Second-order/extension | `medium` or higher | `S2` holds the stored XSS revisit. `S3` has no built-in checks; only custom declarative checks or Nuclei templates can target it. |

For the complete list of checks and rule IDs, see the
[Detection Catalog](03-detection-catalog.md).

---

## Detailed built-in preset behavior

The summaries below describe the effective settings used by each built-in
preset. Any setting not mentioned uses the default behavior documented in the
[Architecture and Configuration Guide](02-architecture.md).

### `passive` — Passive only

- **Selection:** `passive = true`; all active flags are `false`.
- **Phases:** `P1`, `P2`, `S1`.
- **OAST:** Disabled.
- **Behavior:** Performs discovery and passive checks only. No active probe
  requests are sent.
- **Recommended for:** Safe baseline inspection, hardening review, or targets
  where only non-intrusive analysis is authorized.

### `light` — Light active (default)

- **Selection:** `passive = true`, `light_active = true`, `medium_active = false`,
  `intrusive_active = false`.
- **Phases:** `P1`, `P2`, `S1`, `A1`, `A2`.
- **OAST:** Disabled.
- **Insertion points:** Default flat derivation; nested derivation and location
  swapping are off.
- **Execution defaults:** Parallelism `4`, rate cap `10` requests/second,
  per-host concurrency `2`, request timeout `20s`, crawl depth `5`, page limit
  `100`, crawl time limit `600s`, redirects followed.
- **Behavior:** Passive checks plus light active checks. OAST-dependent `A2`
  checks remain inactive because OAST is disabled.
- **Recommended for:** General testing and manual assessments where callback
  testing is not needed.

### `medium` — Medium active

- **Selection:** Passive, light, and medium active flags enabled; intrusive flag
  disabled.
- **Phases:** `P1`, `P2`, `S1`, `A1`, `A2`, `A3`, `A4`, `S2`, `S3`.
- **OAST:** Enabled (`zone = "oast.vane.test"`, wait window `1200ms`, loopback
  bind addresses by default).
- **Insertion points:** Nested derivation enabled at depth `2`; location
  swapping enabled.
- **Execution:** Default limits and pacing apply unless changed in a custom
  profile.
- **Behavior:** Adds callback-backed blind checks, timing SQLi, stored XSS
  revisit, staged/location-swapped inputs, and deeper input coverage.
- **Recommended for:** Authorized staging or test environments where out-of-band
  interactions are permitted. For remote targets, configure a reachable
  `[oast] advertised_host` and listener binding in a custom preset; see
  [Out-of-Band Testing Guide](06-oast.md).

### `intrusive` — Intrusive full audit

- **Selection:** Passive, light, medium, and intrusive active flags enabled.
- **Phases:** All ten phases, including `A5`.
- **OAST:** Enabled.
- **Insertion points:** Nested derivation and location swapping enabled.
- **Behavior:** Runs the full active ladder including framing integrity timing
  and client-side desync checks.
- **Recommended for:** Explicitly authorized controlled environments only.
  Confirm rules of engagement and monitor target behavior. See
  [HTTP Smuggling and Desync Testing](15-smuggling.md).

### `ci` — CI optimized

- **Selection:** Passive and light active flags enabled; medium and intrusive
  flags disabled.
- **Phases:** `P1`, `P2`, `S1`, `A1`, `A2`.
- **OAST:** Disabled.
- **Insertion points:** Default flat derivation.
- **Execution:** Rate cap `50` requests/second, crawl depth `2`, and page
  limit `25`.
- **Behavior:** Bounded, faster light scan tuned for pipelines. Use with
  `--fail-on` and artifact upload steps.
- **Recommended for:** Pull-request gates, recurring baseline checks, and fast
  staging validation. For deep or callback-backed assessment, run a separate
  job with a fuller profile.

### `deep` — Deep crawl and audit

- **Selection:** All four selection flags enabled.
- **Phases:** All ten phases.
- **OAST:** Enabled.
- **Insertion points:** Nested derivation enabled at depth `3`; location
  swapping enabled.
- **Execution:** Crawl depth `10` and page limit `500`.
- **Behavior:** Full active ladder with larger crawl limits and deeper nested
  input exploration.
- **Recommended for:** Thorough scheduled assessments against large or complex
  applications in authorized environments. Tune request pacing and confirm
  target capacity before running.

---

## Selecting a preset in commands

### `vane scan`

```sh
vane scan https://app.example.test/ --preset ci --out reports/ci
vane scan https://app.example.test/ --preset ./profiles/staging.toml --out reports/staging
```

Omit `--preset` to use the default `light` profile.

### `vane phases`

```sh
vane phases                 # resolve and show the default preset
vane phases medium          # built-in preset by ID
vane phases ./profile.toml  # custom TOML preset path
```

### `vane fuzz`

```sh
vane fuzz request.txt --url https://app.example.test/ --preset light --list-positions
```

The preset supplies execution limits, HTTP/TLS/proxy/rewrite settings, and
session configuration. Fuzzing redirect behavior defaults to no-follow unless
`--follow-redirects` is given.

### `vane mcp`

```sh
vane mcp --preset medium
```

The startup preset is the default for MCP tool calls and supplies `[oast]`
settings for the shared MCP OAST listener. Individual `start_scan` and
`run_dsl_checks` calls can pass a different built-in ID or TOML path in their
`preset` argument. `list_presets` returns the available built-in profiles.

### Preset resolution rules

1. If no preset is supplied, Vane uses the built-in default preset (`light`).
2. A supplied preset value is trimmed. An empty string is rejected.
3. If the value matches a built-in preset ID (case-insensitive), that built-in
   preset is used and labeled with its canonical lowercase ID.
4. Otherwise, if the value looks like a path (`*.toml`, contains `/` or `\`, or
   exists as a file), Vane reads and validates the TOML file and labels the
   resolved preset with the supplied path.
5. Any other value is rejected with an error that lists the available built-in
   preset IDs.

> **Note:** Custom preset files do not inherit from a named built-in preset.
> They are complete configurations in which omitted keys assume built-in
> defaults. Start from the default behavior described in the
> [Architecture and Configuration Guide](02-architecture.md) and specify the
> settings you want to change.

---

## Creating custom presets

Custom presets are TOML files supplied by path. They can live anywhere readable
by the Vane process and can be committed to version control when they do not
contain credentials.

### Minimal custom preset

```toml
# fast-staging.toml
# A light active scan with a higher rate cap and smaller crawl scope.

[selection]
passive = true
light_active = true
medium_active = false
intrusive_active = false

[execution]
max_requests_per_second = 100.0
crawl_max_depth = 3
crawl_max_pages = 40
```

Validate and use it:

```sh
vane phases ./fast-staging.toml
vane scan https://staging.example.test/ \
  --preset ./fast-staging.toml \
  --out reports/staging
```

### Medium profile with OAST, session, and rewrite rule

```toml
# staging-medium.toml
[selection]
passive = true
light_active = true
medium_active = true
intrusive_active = false

[execution]
speed = "normal"
request_timeout = { secs = 20, nanos = 0 }
crawl_max_depth = 4
crawl_max_pages = 80
crawl_time_limit = { secs = 600, nanos = 0 }
redirect = "follow"

[insertion_points]
max_per_request = 80
use_nested = true
nested_depth = 2
use_location_swapping = false
skip_parameters = ["csrf_token", "logout", "delete"]

[oast]
enabled = true
zone = "oast.vane.test"
wait_ms = 1500
dns_bind = "127.0.0.1:0"
http_bind = "127.0.0.1:0"

# [session]
# enabled = true
# login_url = "https://staging.example.test/login"
# username_field = "username"
# password_field = "password"
# username = "assessment-user"
# password = "use-a-protected-secret"
# success_indicator = "Dashboard"
# reauth = true

[tls]
min_version = "1.2"
max_version = "1.3"

[[rewrite.rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Assessment-Job: staging"
regex = true
enabled = true
```

> **Security:** Do not commit credentials to shared repositories. Keep
> credential-bearing presets in protected files or generate them at runtime from
> a secret store in your pipeline.

### Scan speed

Vane scans as fast as the target keeps up. The pace is only ever something you
turn down:

| `--speed` | Requests in flight | Rate cap | Use for |
|---|---:|---:|---|
| `fast` (default) | 40 | none | Test, staging, and robust targets |
| `normal` | 10 | 50/s | Shared environments |
| `slow` | 2 | 10/s | Production or fragile targets |

```sh
vane scan https://app.example.test                    # fast
vane scan https://app.example.test --speed slow
vane scan https://app.example.test --rate 25          # at most 25 requests/second
vane scan https://app.example.test --concurrency 5    # at most 5 in flight
```

At every pace, Vane halves its own concurrency when the target answers `429`
or `503`, times out, or refuses connections, and speeds up again once it
recovers. Rate-limited requests are repeated until answered, so throttling
costs time, not findings. In a preset, set `execution.speed`; explicit limits
such as `max_requests_per_second` take precedence over the pace.

> **Note:** `fast` puts real load on the target. Use `--speed slow` or `--rate`
> where you have not agreed on a load with the owner.

### Configuration sections available to custom presets

| Section | Optional settings |
|---|---|
| `[selection]` | Tier flags controlling enabled active phases. |
| `[execution]` | Concurrency, request rate, per-host limits, timeout, crawl depth/pages/time, redirect behavior. |
| `[insertion_points]` | Kinds, per-request cap, nested depth, location swapping, skipped parameters. |
| `[failure_budget]` | Per-insertion-point and per-item failure thresholds, and the scan-wide circuit breaker (`abort_after_consecutive_failures`). |
| `[oast]` | Listener enablement, zone, advertised host, wait window, bind addresses. |
| `[session]` | Login flow (form or JSON), login-form prefetch, token capture, credentials/fields, pre-seeded cookies, logged-out detection, reauth. |
| `[tls]` | Insecure mode, CA file, client certificate/key, min/max TLS versions. |
| `[http]` | HTTP/2 and h2c, static headers (API keys, bearer tokens), response size cap, decompression, retries, traffic log size. |
| `[scope]` | Include/exclude URL regexes, logout avoidance, destructive-action avoidance (`avoid_destructive`), form submission (active tiers only), JavaScript endpoint discovery, per-path variant cap, crawl concurrency. |
| `[proxy]` | Proxy URL and `no_proxy` entries. |
| `[rewrite]` | Ordered request/response rewrite rules. |
| `[api]` | OpenAPI/Swagger description path. |

See the [Architecture and Configuration Guide](02-architecture.md) for key
types, defaults, validation rules, and full examples.

---

## Configuration precedence and overrides

For a single invocation:

1. Built-in defaults provide values for any key not specified in the resolved
   preset.
2. The selected built-in preset or custom TOML file supplies the profile.
3. Explicit command-line options override specific profile settings for that
   run—for example `--tls-min`, `--ca-file`, `--http1`, `--h2c`, `--proxy`,
   `--no-proxy`, `--rewrite`, `--openapi`, `--checks`, `--nuclei-templates`,
   `--store`, `--resume`, `--out`, `--fail-on`, and `--no-banner`.
4. In MCP mode, a per-call `preset` argument and `oast_enabled` override the
   server's default preset for that task.

> **Important:** Not every configuration key has a dedicated CLI flag.
> Selection flags, insertion-point options, OAST listener settings, session
> configuration, proxy bypass lists beyond CLI flags, and similar sections are
> typically supplied through a preset TOML file. Use `vane phases <path>` to
> verify what a custom profile resolves to.

---

## Best practices for preset management

- **Store shared presets in version control.** Keep non-sensitive presets in a
  repository `profiles/` or `ci/` directory and review changes like code.
- **Keep one profile per environment or workflow.** Separate staging,
  production-like, CI, and deep assessment profiles so settings do not
  accidentally leak between contexts.
- **Choose the least intrusive tier that meets the goal.** Start with `passive`
  or `ci`, then promote specific workflows to `light`, `medium`, or authorized
  `intrusive`/`deep`.
- **Tune request pacing explicitly.** Built-in profiles have sensible defaults,
  but high-traffic or fragile applications benefit from lower
  `max_requests_per_second` and `per_host_concurrency` values.
- **Validate before automating.** Run `vane phases <preset>` in a local shell or
  CI step to catch TOML syntax and type errors before scanning, and check the
  printed `selection:` and `oast:` lines, since unknown keys are ignored.
- **Use OAST deliberately.** Enabling OAST requires reachable callback
  networking. For remote targets, configure `advertised_host` and listener binds
  and verify callback reachability.
- **Keep target URLs consistent for delta history.** Store-backed delta scans
  match the normalized target URL. Host case and a missing root slash are
  normalized, but any difference in scheme, host, path, or query starts a
  separate history; standardize the start URL used in each environment.
- **Document preset intent.** Add a short header comment in each custom preset
  describing its tier, target environment, rate limits, and last review date.

---

## Troubleshooting presets

| Symptom | Likely cause | Resolution |
|---|---|---|
| `unknown preset` error listing built-in IDs | Typo, unsupported name, or a path that does not contain `/`, `\`, `.toml`, and does not exist as a file. | Use one of the built-in IDs (`passive`, `light`, `medium`, `intrusive`, `ci`, `deep`) or pass a valid path to an existing `.toml` file. Built-in IDs are case-insensitive. |
| `preset spec must not be empty` | An empty preset string or empty argument was supplied. | Provide a valid built-in ID or omit the preset option to use the default `light` profile. |
| Custom preset fails with TOML parse error | Syntax error, invalid value type, wrong duration format, or unsupported option value. | Compare with the configuration reference. Durations use inline tables such as `{ secs = 20, nanos = 0 }`, not quoted strings like `"20s"`. Validate with `vane phases <file>`. |
| Custom preset phases are not what you expected | Omitted selection flags default to `light`, or you expected inheritance from another built-in preset. | Specify all desired selection flags explicitly. Custom presets do not inherit from named presets. Run `vane phases <file>` to confirm the resolved selection tuple and phases. |
| `light` scan runs no OAST checks | Built-in `light` disables OAST by default. | Use `medium` (or higher), or create a custom preset with `light_active = true` and `[oast] enabled = true` and supply it with `--preset`. |
| Medium or intrusive checks are missing | Selection flags for `medium_active` or `intrusive_active` are false in a custom preset, or the phase is disabled by the selected profile. | Enable the required selection flag in the preset and confirm with `vane phases`. Remember `intrusive_active` is only in `intrusive`/`deep` or custom profiles. |
| `vane phases` shows `oast: enabled=false` unexpectedly | Custom preset omitted `[oast]` settings or specified `enabled = false`. | Set `[oast] enabled = true` and provide zone/bind/advertised settings as appropriate. |
| `oast: advertised=None` for a remote target | Preset enables OAST but did not set `advertised_host`. | Add `advertised_host = "<reachable-host>:<port>"` under `[oast]` and ensure DNS/listener routing. See [Out-of-Band Testing Guide](06-oast.md). |
| MCP per-call preset fails | Relative path does not resolve on the MCP server process, file is unreadable, or TOML is invalid. | Use an absolute path reachable by the Vane server process or a built-in preset ID from `list_presets`. Validate the file with `vane phases <path>` on that host. |
| `--preset` rejected on a command | Command does not accept a preset option. | `--preset` is supported on `scan`, `fuzz`, and `mcp`; `phases` takes a positional preset argument; `presets` lists built-ins; `send` does not use presets. |
| `presets --json` consumers cannot parse fields | Fields are nested under `presets[]` with a top-level `count`; tags and phases are arrays. | Parse the `presets` array and treat future added fields as optional. See the field summary above. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current preset limitations

- **Built-in preset list is fixed:** The six built-in presets ship with Vane.
  Additional built-ins cannot be registered at runtime; custom profiles are
  supplied as standalone TOML file paths.
- **No preset inheritance or includes:** Custom presets do not inherit from
  another named preset or include other TOML files. Specify the complete desired
  overrides explicitly relative to defaults.
- **No environment-variable interpolation:** TOML values are static. Generate
  credential-bearing presets in a pipeline step or use protected mounted files
  when values differ by environment.
- **Fine-grained rule selection is reserved:** The current release selects
  checks by preset phases and rule metadata; per-rule include/exclude lists are
  not available through preset selection in this preview.
- **Labels with no effect:** `execution.speed`, `execution.accuracy`,
  `execution.skip_ineffective_checks`, and `selection.selected_issues` are
  parsed but currently have no effect on scanning. Built-in presets differ only
  in phases, OAST, crawl and rate limits, and nested-input and location-swapping
  settings.
- **Preset availability differs by interface:** CLI, MCP, scan, fuzz, and phases
  use the same resolution rules, but not every tool exposes every configuration
  section as a command-line flag; use TOML presets for full control.

---

## Related documentation

- [Architecture and Configuration Guide](02-architecture.md)
- [Detection Catalog](03-detection-catalog.md)
- [MCP Server Guide](11-mcp.md)
- [CI/CD and SARIF Reporting](09-ci.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [Troubleshooting Guide](23-troubleshooting.md)
