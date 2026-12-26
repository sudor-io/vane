# Active Scanning Guide

Active scanning is the part of Vane that sends additional requests to validate
suspected security issues. Unlike passive checks, which analyze traffic that
already occurred during crawling and login, active checks create new probes
against discovered inputs, requests, and host-level endpoints. This guide
explains how active phases work, where Vane tests inputs, how to tune active
scans for different environments, and how to interpret and verify the results.

> **Authorization and safety:** Active checks are more intrusive than passive
> checks. The `light` and `ci` profiles send bounded probe traffic, `medium`
> adds out-of-band and timing checks, and `intrusive`/`deep` include framing
> probes that must only be used where explicitly authorized. Confirm your rules
> of engagement before enabling higher tiers.

---

## How active scanning works

At a high level, an active scan performs four steps:

1. **Discover requests.** Vane crawls the target, performs login when a session
   is configured, and imports API operations when an OpenAPI or Swagger
   description is supplied or served by the site. API calls are also read from
   JavaScript and from GraphQL schemas. Pages that show no parameters are
   asked for common ones (turn off with `scope.guess_parameters = false`).
   Forms that need a real value, such as a customer number, get it from
   `--form-value NAME=VALUE` or `[scope.form_values]`.
   Endpoints that only take POST are sent a minimal XML document and tested if
   they accept it (turn off with `scope.submit_forms = false`).
2. **Identify test locations.** For eligible requests, Vane derives insertion
   points—individual input locations that can be varied without breaking the
   rest of the request.
3. **Run enabled checks.** Active checks selected by the current profile run
   against input positions, individual pages/requests, or host-level endpoints.
   Some checks require OAST callbacks; those checks run only when OAST is
   enabled.
4. **Record evidence.** Each finding carries the original exchange and the
   probe exchanges (or callback details) needed to understand and reproduce the
   result. Findings for the same rule, URL, and parameter are consolidated.

### Active phases

| Phase | Activation | What the phase adds |
|---|---|---|
| `A1` | Light or higher | Initial validation checks, including open redirects, JWT handling, and CORS origin probes. |
| `A2` | Light or higher | Reflected XSS, error/boolean SQL injection, path traversal, template and expression evaluation checks, HTTP `PUT` exposure, backup/source disclosure, GraphQL exposure, and light blind checks that require OAST. |
| `A3` | Medium or higher | Out-of-band command injection, JNDI/Log4Shell-style lookups, OGNL/SpEL object-graph evaluation, SSTI/SSI execution, and language-specific code-injection checks. Requires OAST. |
| `A4` | Medium or higher | Time-based SQL injection confirmation. |
| `A5` | Intrusive profiles only | HTTP request smuggling timing checks (CL.TE, TE.CL) and client-side desync detection. |
| `S2`/`S3` | Medium or higher | `S2` revisits pages for stored XSS. `S3` has no built-in checks; custom checks can target it. |

> **Note:** The `light` profile does not enable the OAST listener by default.
> As a result, blind checks in `A2` remain inactive under `light`. Use `medium`
> when you want light-tier checks plus OAST confirmation, or create a custom
> profile that enables `light_active = true` and `[oast] enabled = true`.

---

## Quick start

### Standard light scan

```sh
vane scan https://app.example.test/ --preset light --out reports/light
```

`light` is the default when no `--preset` is supplied. It combines passive
checks with light active phases `A1` and `A2`.

### Fast CI scan

```sh
vane scan https://app.example.test/ \
  --preset ci \
  --out reports/ci \
  --fail-on high
```

`ci` is optimized for pipelines: bounded crawl depth and page count, a
50 request-per-second rate limit, and no OAST listener.

### Medium scan with OAST

```sh
vane scan https://app.example.test/ \
  --preset medium \
  --out reports/medium
```

`medium` adds `A3`, `A4`, `S2`, and `S3`, enables nested insertion points and
location swapping, and turns on OAST. For remote targets, configure
`[oast] advertised_host` in a custom preset so the target can reach the
callback listener; see [Out-of-Band Testing Guide](06-oast.md).

### Intrusive or deep scan

```sh
vane scan https://staging.example.test/ \
  --preset intrusive \
  --out reports/intrusive
```

Use `intrusive` or `deep` only in an explicitly authorized environment and
after reviewing the warnings in
[HTTP Smuggling and Desync Testing](15-smuggling.md).

---

## Insertion points: where active checks test input

An insertion point is a single value location inside a request. Vane varies
that location while preserving the rest of the request, so the resulting probe
reflects the original request structure as closely as possible.

### Supported input kinds

| Kind | Location | Example input names you may see in findings |
|---|---|---|
| `param_url` | URL query string parameter value | `q`, `search`, `redirect_uri` |
| `param_body` | Field in an `application/x-www-form-urlencoded` body | `username`, `comment`, `profile.bio` when nested |
| `param_cookie` | Individual cookie value in a `Cookie` header | `session`, `tenant` |
| `param_json` | Top-level string or number value in a JSON request body (the payload is sent as a string) | `title`, `user.name` when nested |
| `header` | Eligible request headers (`User-Agent`, `Referer`, and `X-Forwarded-For` when present) | `User-Agent`, `Referer`, `X-Forwarded-For` |
| `entire_body` | Complete request body | `(body)` |
| `url_path_filename` | Final path segment of the request URL | `(filename)` |

### Derived names and location swapping

Finding parameter names reflect how the point was discovered:

- A top-level query parameter keeps its decoded name, such as `q` or
  `redirect_uri`.
- A nested parameter uses a dot-separated path, such as `next.q` for a
  forwarded URL or `user.profile.bio` for a JSON object.
- A swapped parameter uses `<name>@<kind>`, such as `tenant@param_cookie` when a
  query parameter named `tenant` is also tested in a cookie location.
- `<name>@base64` is a value the application keeps as base64. Payloads are
  encoded the same way.
- Cookies set by the site are tested although the crawled requests do not show
  them: on up to 20 pages that answer differently when the cookie changes, and
  on up to 4 others. Session identifiers, tokens, and statistics cookies are
  left out.
- Whole-body and filename targets appear as `(body)` and `(filename)`.

### Nested input exploration

Some applications accept structured data inside a single parameter—for
example, a `next` parameter that contains a URL with its own query string, a
JSON document stored inside a form field, or a Base64/percent-encoded JSON
value. When `insertion_points.use_nested` is enabled, Vane decodes structured
values, derives child insertion points, and maps payloads back into the original
encoding so the request reaches the application in the expected format.

```toml
[insertion_points]
use_nested = true
nested_depth = 2
```

Nested derivation is off in the default `light` profile and enabled in
`medium`, `intrusive`, and `deep`. `deep` increases `nested_depth` to `3`.

### Parameter location swapping

Frameworks often read the same parameter name from different request
locations—for example, a query parameter in one handler and a cookie or form
field in another. When `insertion_points.use_location_swapping` is enabled,
Vane offers query, body, and cookie parameters in the other two locations.
Where needed, Vane introduces the missing form body or `Cookie` header in the
probe request so the application actually parses the swapped value.

```toml
[insertion_points]
use_location_swapping = true
```

Location swapping is enabled in `medium`, `intrusive`, and `deep`. It can
increase the number of probes and generated findings; review
`max_per_request` and skip noisy parameters as needed.

### Excluding parameters

Use `skip_parameters` to prevent active testing of specific parameter names.
Matching is case-insensitive and applies to nested suffixes and swapped names as
well.

```toml
[insertion_points]
skip_parameters = ["csrf_token", "logout", "search_preview"]
```

### Managing the number of positions

`max_per_request` limits how many insertion points are derived from one
request. The default is `120`.

```toml
[insertion_points]
max_per_request = 80
```

| Recommendation | Why |
|---|---|
| Raise the limit for API-heavy or deeply structured requests | Ensures important fields are not omitted when a single request has many parameters. |
| Lower the limit on complex UI pages with many optional filters | Keeps request volume and scan duration predictable. |
| Prefer `skip_parameters` for fields you know are unsafe or noisy to mutate | Avoids generating probes against state-changing or irrelevant fields. |

> **Important:** Vane does not modify the target request outside the selected
> insertion range. However, testing state-changing parameters (such as delete,
> payment, or workflow actions) can still have side effects in some
> applications. Use dedicated test accounts and exclude risky parameters when
> appropriate.

---

## Active check scopes

Vane runs active checks at three scopes. Understanding scope helps you predict
how many probes a check sends and why a finding is (or is not) reported.

| Scope | Execution behavior | Typical examples |
|---|---|---|
| **Host** | Runs once per discovered scheme, host, and port. | Source code disclosure checks, request smuggling and desync checks. |
| **Request** | Runs once per crawled request or API seed operation. | JWT checks, CORS probes, HTTP `PUT` discovery, backup file checks, GraphQL checks, stored XSS, many OAST blind checks. |
| **Insertion point** | Runs for each derived input location that passes filters. | Reflected XSS, SQL injection, path traversal, open redirects, template/expression evaluation. |

Some checks fan out across several payload families or input positions for a
request, but they report findings anchored to the relevant URL and parameter so
results remain attributable.

---

## Active check reference by category

### Input validation and injection

| Finding type | Default phase | Behavior and interpretation |
|---|---|---|
| **Cross-site scripting (reflected)** | `A2` | Tests whether input can be reflected into an executable browser context. Findings are strongest when executable context is demonstrated; less specific reflection signals may be reported with lower confidence. |
| **Cross-site scripting (stored)** | `S2` | Submits marker-bearing values through eligible parameters, then revisits crawled pages to check whether a stored marker is rendered in an executable context. Evidence includes the injection exchange and the later page render. |
| **SQL injection** | `A2` / `A4` | Evaluates whether input alters database query behavior through response analysis at `A2` and time-based confirmation at `A4`. Review evidence exchanges to understand which behavior triggered the finding. |
| **File path traversal** | `A2` | Tests path-related inputs for traversal sequences reaching known file content outside the intended directory. |
| **Open redirection (reflected)** | `A1` | Tests inputs for influence over an external redirect `Location` target. |
| **Server-side template injection** | `A2` / `A3` | Evaluates template expression behavior at `A2`; `A3` adds callback-backed command execution templates when OAST is enabled. |
| **Expression language injection** | `A2` / `A3` | Proves arithmetic evaluation in common expression-language syntaxes at `A2`; `A3` adds Java object-graph OGNL/SpEL evaluation confirmed through OAST. |
| **External service interaction (HTTP)** | `A2` | Detects server-initiated HTTP requests to a unique callback URL (SSRF-style behavior). Requires OAST. |
| **XML external entity injection** | `A2` | Tests XML requests, and form or JSON requests resent as XML, for external entity resolution. Confirmed by returned file contents or, with OAST, by a callback. |
| **XPath and LDAP injection** | `A2` | Recognizes the parser's error message when a character with special meaning is added to an input. |
| **Client-side template injection** | `A2` | Tests whether input is evaluated as an AngularJS expression in the visitor's browser. |
| **DOM-based XSS** | `A2` | Runs in [browser mode](#browser-mode) only. |
| **Dangerous file upload** | `A3` | Sends harmless files through upload forms and requests them again. Reported when the server runs one, or serves it as a page with scripts. |
| **OS command injection** | `A3` | Confirms shell command execution through out-of-band HTTP callbacks. Requires OAST. |
| **External service interaction (DNS)** | `A3` | Detects Log4Shell-style JNDI lookup evaluation through DNS or HTTP callbacks. Requires OAST. |
| **Server-side includes injection** | `A3` | Confirms SSI directive execution through HTTP callbacks. Requires OAST. |
| **Code injection (PHP, JavaScript, Perl, Ruby, Python)** | `A3` | Reported per language. Confirms PHP, server-side JavaScript, Perl, Ruby, and Python code evaluation through callbacks. Requires OAST. |

### Authentication, access control configuration, and platform exposure

| Finding type | Default phase | Behavior and interpretation |
|---|---|---|
| **JWT none algorithm supported** | `A1` | Tests whether an observed bearer token can be replaced with an unsigned `alg=none` token and accepted. |
| **JWT weak HMAC secret** | `A1` | Checks observed `HS256` tokens for signing with common weak secrets and reports the recovered secret in evidence when found. |
| **JWT signature not verified** | `A1` | Alters an observed token's claims and replaces the signature; acceptance indicates signature verification is missing. |
| **CORS origin probes** | `A1` | Tests arbitrary origins, sibling subdomains, and `Origin: null` for credential-bearing reflection. |
| **Guessable session identifier** | `A2` | Collects cookies given to new visitors and looks for counters, times, and short values. |
| **Password reset secret returned** | `A2` | Repeats a reset request the crawl found up to five times and looks for a secret in the answers that is new each time. |
| **Web cache poisoning and deception** | `A3` | Uses an address of its own for every probe, so that no other visitor gets a changed page. |
| **Cross-site WebSocket hijacking** | `A2` | Opens the site's WebSockets with a foreign `Origin`. Messages found in scripts are also tested for SQL and command injection, if `scope.submit_forms` is on. |
| **HTTP PUT method enabled** | `A2` | Checks `OPTIONS` responses for advertised `PUT` support on discovered endpoints. |
| **Backup file / source code disclosure** | `A2` | Tests non-root paths for common readable backup variants whose content differs from the base page. |
| **Source code disclosure** | `A2` | Checks common source-control/environment paths on each host for recognizable content. |
| **GraphQL introspection enabled** | `A2` | Sends an introspection query to GraphQL-looking endpoints and checks for schema disclosure. |
| **GraphQL field suggestions enabled** | `A2` | Sends an invalid GraphQL query and checks for field-suggestion diagnostics. |

### Framing integrity

| Finding type | Default phase | Behavior and interpretation |
|---|---|---|
| **HTTP request smuggling (CL.TE)** | `A5` | Compares timing behavior of conflicting framing against a successful control request. Reported as `firm` confidence because timing can be affected by intermediaries. |
| **HTTP request smuggling (TE.CL)** | `A5` | Same timing-based detection approach for TE.CL disagreement. |
| **HTTP request smuggling (disguised Transfer-Encoding)** | `A5` | The same timing probes with unusually written headers. |
| **HTTP request smuggling (CL.0)** | `A5` | Compares the second answer on a connection with and without a request hidden in the first body. |
| **HTTP request smuggling (HTTP/2 downgrade)** | `A5` | Timing of HTTP/2 requests with contradictory length headers, compared with consistent ones. |
| **Race condition** | `A5` | Sends a request for something that can probably be used once, such as a voucher, ten times at the same moment. Tentative, since the limit may be higher than one. |
| **Client-side desync** | `A5` | Sends a single POST whose body is itself a request; reports when two complete final responses are observed on the connection. |

For the complete rule table including rule IDs, see the
[Detection Catalog](03-detection-catalog.md). For guidance on interpreting and
tuning each family, see
[Check Coverage and Tuning Guide](16-check-corpus.md).

---

## Configuring active scans

### Using built-in profiles

The simplest way to control active depth is to select a built-in preset:

```sh
vane phases passive
vane phases light
vane phases medium
vane phases intrusive
vane phases ci
vane phases deep
```

### Creating a focused custom profile

Use a custom TOML preset when you need to combine active depth with specific
rate limits, exclusions, OAST settings, or session configuration.

```toml
# active-profile.toml
[selection]
passive = true
light_active = true
medium_active = true
intrusive_active = false

[execution]
speed = "normal"            # fast (default), normal, or slow
max_requests_per_second = 20.0  # optional: overrides the pace
request_timeout = { secs = 20, nanos = 0 }
crawl_max_depth = 3
crawl_max_pages = 60
crawl_time_limit = { secs = 300, nanos = 0 }

[insertion_points]
max_per_request = 80
use_nested = true
nested_depth = 2
use_location_swapping = false
skip_parameters = ["csrf_token", "delete", "confirm_order"]

[failure_budget]
skip_insertion_point_after = 2
fail_item_after = 2

[oast]
enabled = true
zone = "oast.vane.test"
wait_ms = 1500
```

```sh
vane phases ./active-profile.toml
vane scan https://staging.example.test/ \
  --preset ./active-profile.toml \
  --out reports/staging-active
```

### Active-scan tuning reference

| Setting | Default | Tuning guidance |
|---|---:|---|
| `execution.speed` | `fast` | `normal` or `slow` for fragile, shared, or production targets (also `--speed`). |
| `execution.parallelism` | `40` | Increase for faster scans on isolated targets; decrease when target resources or local CPU are constrained. |
| `execution.max_requests_per_second` | none | Set a cap when the target owner has agreed to a specific rate (also `--rate`). |
| `execution.per_host_concurrency` | `40` | Upper bound; Vane backs off below it by itself (also `--concurrency`). |
| `execution.request_timeout` | `{ secs = 20, nanos = 0 }` | Increase for slow targets or latency-based checks; lower to fail fast on unreachable hosts. |
| `execution.crawl_max_pages` | `300` | Raise for large API specs or content-heavy sites within rate limits. |
| `insertion_points.max_per_request` | `120` | Lower on pages with many fields to control probe volume; raise for API requests with many parameters. |
| `insertion_points.skip_parameters` | `[]` | Exclude login, logout, CSRF, payment, destructive, or noisy parameters from active testing. |
| `failure_budget.skip_insertion_point_after` | `2` | Failures at a position cause Vane to move on rather than retrying indefinitely; lower for unstable targets, raise when expecting intermittent errors. |
| `failure_budget.fail_item_after` | `2` | Number of abandoned positions before an item is marked failed. |
| `[oast] wait_ms` | `1200` | Increase when targets or egress paths introduce callback latency; see [Out-of-Band Testing Guide](06-oast.md). |

### Active scans and authenticated sessions

Enable a session when protected pages require login. Vane authenticates before
crawling, stores session cookies, and applies them to active probes. If a probe
receives an authentication failure during the scan, Vane can re-authenticate
and retry once when `session.reauth = true`.

See the [Authenticated Scanning Guide](07-sessions.md) for configuration
details.

---

## Understanding findings and evidence

### What a finding contains

A typical active finding includes:

- **Finding name** (plus the rule ID in JSON and SARIF).
- **Severity and confidence.**
- **URL**, plus the parameter name in JSON and SARIF when the issue is tied to
  an input location.
- **Detail text** describing the observed behavior.
- **CWE identifiers**, where applicable.
- **Evidence exchanges**, including the baseline request/response and probe
  request/response pairs.
- **OAST interactions**, when a callback confirmed the defect.
- **Remediation guidance** in HTML and MCP findings.

### Reviewing evidence in reports

Open the HTML report and expand each finding's evidence sections. Compare:

- The request method, path, headers, and body of the base request.
- The probe request payload and how it was inserted at the target location.
- Response status, headers, body markers, redirect targets, or error signatures
  that support the finding.
- For OAST findings, the interaction protocol, remote address, and request
  detail.

The JSON report includes summary metadata and evidence counts plus OAST rows.
For full response bodies beyond the inline report preview, reproduce the
request with `vane send` or `vane fuzz` using the same transport options.

### Confidence and consolidation

- Findings with the same rule ID, URL, and parameter are consolidated into one
  result. Evidence from multiple probes and late OAST callbacks is accumulated.
- One problem that appears on many pages is reported once; the finding lists
  the other pages.
- A reflected XSS check may report higher confidence when it demonstrates
  executable context than when it only identifies reflection behavior. Review
  the evidence before escalating.
- OAST callback findings are reported as direct confirmation that the target
  processed the payload and attempted a callback. Impact still depends on the
  affected component, privileges, and network position.

---

## Manual follow-up and verification

When you need to reproduce or expand on an active finding:

### Replay a specific request

Create a raw request file containing the request line, headers, blank line, and
body:

```http
GET /search?q=hello HTTP/1.1
Host: app.example.test
User-Agent: vane/0.1
Accept: */*
```

Send it through the same transport controls used by the scan:

```sh
vane send request.txt \
  --url https://app.example.test/ \
  --ca-file ./internal-ca.pem
```

### Fuzz one parameter

List insertion positions first to confirm how Vane parses the request:

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --preset light \
  --list-positions
```

Then run a focused test against a single position:

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --position param_url:q \
  --payload "hello" \
  --payload "'" \
  --match-status 500 \
  --match-body "SQL"
```

See the [Fuzzing Guide](13-fuzz.md) for all attack modes, payload processors,
matchers, and output details.

---

## Troubleshooting active scanning

| Symptom | Likely cause | Resolution |
|---|---|---|
| No active checks ran at all | The selected preset is `passive`, or the crawl discovered no pages to assess. | Run `vane phases <preset>`. Verify the target is reachable, crawl errors are empty, and the scan discovered pages. |
| A page with many inputs produced few findings | `max_per_request` truncated derived points, a kind is excluded from `insertion_points.kinds`, or the parameter is in `skip_parameters`. | Review `[insertion_points]` configuration and raise/relax limits carefully. Use `vane fuzz --list-positions` against a representative request to inspect how positions are derived. |
| Active scan is much slower than expected | High page count, nested derivation, location swapping, large `parallelism`, low rate limit, or timing probes waiting on slow responses. | Reduce `crawl_max_pages`, `max_per_request`, nesting, or OAST tier as appropriate; increase `max_requests_per_second` only if authorized; review the `medium` timing phase. |
| `401`/`403` responses appear in probe evidence | Session expired, CSRF protection invalidated the session, or the probe triggered account lockout protections. | Enable/verify session configuration and `reauth`; use a dedicated test account; exclude sensitive authentication parameters. See [Authenticated Scanning Guide](07-sessions.md). |
| Many timeout or transport errors in findings | Low `request_timeout`, target rate limiting, network instability, proxy/TLS issues, or failure budgets being exceeded. | Increase `request_timeout`, lower request rate/concurrency, check proxy/TLS configuration, and inspect crawl errors. |
| JSON input findings stop after the first field or produce invalid request errors | Only top-level JSON string and number fields are derived; nested traversal or `max_per_request` may be limiting coverage. | Enable `use_nested = true` with appropriate depth, increase limits if safe, or target the field explicitly with `vane fuzz`. |
| Blind checks never report despite suspected SSRF/XXE/command injection | OAST is disabled or unreachable, the request has no eligible input, or the target cannot route to the listener. | Enable `medium` or custom OAST profile, set `[oast] advertised_host` and DNS/bind settings, and verify callbacks through a controlled request. |
| Active finding appears inconsistent or context-dependent | Some checks use heuristics or differential behavior that can be affected by dynamic content, WAFs, or intermediaries. | Review evidence, rerun with a stable session and rate limit, and reproduce with `vane send`/`vane fuzz`. |
| Scan exit code is `2` after adding an active profile | `--fail-on` policy was satisfied by active findings. | Review the generated reports, confirm whether findings are in scope, and adjust remediation or threshold as appropriate. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Browser mode

```bash
vane scan https://staging.example.test --browser
```

Applications that build their pages in JavaScript show little to a crawler that
reads HTML. With `--browser`, Vane opens the crawled pages in an installed
Chrome or Chromium, lets their scripts run, fills in fields, and presses
buttons. New requests, links, forms, and script routes such as `#/search` become
part of the scan.

- The browser has no network access of its own. Vane sends its requests, so
  scope, session, headers, and rate limits apply, and other hosts are not
  contacted unless `browser.allow_hosts` names them.
- Passive scans open pages but press nothing. Buttons that look destructive or
  end the session are never pressed while `scope.avoid_destructive` is on.
- **DOM-based XSS** is tested during the active audit. Payloads go into the URL
  fragment, query parameters, and parameters of script routes. A finding means
  that the injected code ran, twice, and that the server did not send it back.
- Pages whose scripts use them are also tested with messages from another
  window (`postMessage`), the referrer, the window name, and values in local and
  session storage. Messages get the fields the page's listener looks for.
  Storage findings are low severity, because something else has to write the
  value first. Nothing is really stored.
- Expect several hundred megabytes of memory. The browser is closed above
  `browser.memory_limit_mb` (1500 by default), and the scan continues.

Browser mode runs on Linux and macOS, and not as root. Settings are in the
[`browser` section](02-architecture.md#browser).

---

## Active scanning limitations

- **Derived input kinds:** Query, form body, cookie, top-level JSON strings,
  selected headers, entire body, and path filename are derived automatically.
  XML, multipart, and GraphQL string arguments are derived as well. GraphQL
  operations are only discovered when the server answers introspection.
- **JavaScript-heavy applications:** Pages are rendered only in
  [browser mode](#browser-mode). Without it, content that appears after scripts
  run may not be discovered; an [API description or recorded
  requests](22-openapi.md) help.
- **Authentication flows:** Logins with several steps and one-time codes are
  supported. CAPTCHAs and codes sent by SMS or e-mail are not; use pre-seeded
  cookies for such accounts.
- **Heuristic detections:** Timing, signature, and differential checks may
  require manual confirmation. Treat confidence levels as guidance and inspect
  evidence.
- **Intrusive checks:** Smuggling that shows only after a pause in the middle of
  a request is not tested, and nothing is exploited. See
  [HTTP Smuggling and Desync Testing](15-smuggling.md).

---

## Related documentation

- [Detection Catalog](03-detection-catalog.md)
- [Check Coverage and Tuning Guide](16-check-corpus.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [Authenticated Scanning Guide](07-sessions.md)
- [Fuzzing Guide](13-fuzz.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Troubleshooting Guide](23-troubleshooting.md)
