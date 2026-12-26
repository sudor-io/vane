# Check Coverage and Tuning Guide

This guide complements the [Detection Catalog](03-detection-catalog.md) by
explaining how Vane's built-in check families behave in practice, which scan
settings affect coverage and noise, how to tune assessments for different
environments, and how to validate findings before reporting them.

Use the catalog when you need a quick list of finding names, rule IDs, and
severities. Use this guide when you need to plan a scan, reduce noise, improve
coverage for an application type, or investigate why a check did or did not
produce a result.

---

## Coverage overview

Vane's built-in checks are organized into passive and active families. The
coverage available in a scan is the result of the selected preset, enabled
phases, discovered requests, eligible input locations, authentication,
transport connectivity, and OAST availability.

| Check family | Rule IDs | Phase | Minimum profile | Key dependency |
|---|---|---|---|---|
| Security headers, CSP, content type, framing, cache, HSTS | `2098441`, `2098436`, `2098437`, `2098435`, `2098438`, `5245360`, `16777984`, `8389888`, `8389632`, `9000300`, `9000301`, `7340288` | `P1` | Passive | Observed HTTP responses |
| Cookie, session, credential, and CSRF hygiene | `5244416`, `5243392`, `5243648`, `9000302`, `9000303`, `5244672`, `4195328`, `5244928`, `7340544`, `2098944` | `P1` | Passive | Observed cookies, URLs, and HTML forms |
| CORS response hygiene | `2098689` | `P1`/`A1` | Passive / Light | Origin-related response headers or active origin probes |
| Cleartext transport observation | `16777728` | `P1` | Passive | HTTP target |
| Reflected and stored XSS | `2097920`, `2097936` | `A2`, `S2` | Light / Medium | Eligible input positions; stored review needs crawled pages and `S2` |
| SQL injection | `1049088` | `A2`/`A4` | Light / Medium | Input positions; timing confirmation needs `A4` |
| Path traversal and open redirect | `1049344`, `5243136` | `A2`/`A1` | Light | Eligible positions and redirect behavior |
| Template and expression evaluation | `1052800`, `1052448` | `A2`/`A3` | Light / Medium with OAST | Arithmetic evaluation context; callbacks for `A3` |
| JWT handling | `2099457`, `2099459`, `9000304`, `9000439` | `A1` | Light | Tokens in requests, session cookies, or answers that hand them out |
| CORS active probes | `2098689`, `9000305`, `9000306` | `A1` | Light | Credentialed cross-origin response headers |
| Platform exposure (HTTP `PUT`, backup/source, GraphQL) | `9000307`, `9000308`, `9000309`, `9000310`, `9000311` | `A2` | Light | Discovered paths / GraphQL-looking requests |
| Out-of-band blind checks (SSRF, XXE, command injection, JNDI, OGNL/SpEL, SSTI/SSI, language code injection) | `3146256`, `1049600`, `1048832`, `3146240`, `1052448`, `1052800`, `9000312`, `1051648`, `1051904`, `1052160`, `1052416`, `1052432` | `A2`/`A3` | Medium (or custom OAST profile) | Target reachability to OAST listener |
| File upload | `9000430` | `A3` | Medium | Upload forms, and an address at which the file can be found again |
| Session IDs and password reset | `9000431`, `9000432`, `9000433` | `A2`, `P1` | Light / Passive | Cookies set for new visitors; reset and password forms |
| Files by number | `9000438` | `A2` | Light | Requests in which a number selects a document |
| Web caches | `9000434`, `9000435` | `A3` | Medium | Responses with cache headers |
| WebSockets | `9000436` | `A2` | Light | Addresses in crawled scripts; a session cookie |
| Race conditions | `9000437` | `A5` | Intrusive | Requests for something that can be used once |
| Intrusive framing checks | `9000200`–`9000205` | `A5` | Intrusive | Explicit authorization; raw connections to the target |
| Custom YAML checks | User-selected or `9000001` | User phase | Depends on phase/profile | Valid YAML and catalog rule reference |
| Nuclei HTTP templates | Per-template deterministic IDs | Template phase (default `A2`) | Depends on phase/profile | Supported template subset and template metadata |

For full finding names, descriptions, and classification, see the
[Detection Catalog](03-detection-catalog.md).

---

## Passive check families

Passive checks evaluate requests and responses already observed during crawl,
login, API seeding, and redirect handling. They are safe for baseline reviews
and run in every built-in preset.

### Security headers, CSP, framing, content type, cache, and HSTS

These checks inspect response headers, declared content types, and simple body
characteristics to identify browser-hardening gaps.

**What Vane looks for:**

- Missing or unenforced Content-Security-Policy, malformed CSP syntax, and
  policies that allow broad or untrusted script/style sources.
- Missing HSTS enforcement on HTTPS responses.
- Missing or incorrect `Content-Type` relative to HTML/JSON/form-shaped body
  content.
- Missing `X-Content-Type-Options: nosniff` on sniffable content types.
- Missing frame protection (`X-Frame-Options` or restrictive CSP
  `frame-ancestors`).
- Cacheable responses with potentially sensitive content.
- Legacy `X-XSS-Protection` settings that disable browser filtering.

**Tuning and interpretation:**

- Header-based findings reflect the final response Vane observed. If a reverse
  proxy, CDN, or application server adds or strips headers, verify which layer
  is responsible before opening remediation tickets.
- Some findings are intentionally informational (for example CSP policy
  quality observations) and are useful for hardening even when they do not trip
  a high-severity gate.
- For authenticated applications, header configuration can differ between
  public and private routes. Run with an authenticated session to review
  protected responses.
- CSP checks use syntax and policy inspection heuristics; manually review
  findings to confirm whether the reported source is actually exploitable in
  your application's context.

### Cookie, session, credential, CSRF, and information hygiene

These checks review `Set-Cookie` headers, URLs, forms, and parameter values for
common client-side security weaknesses.

**What Vane looks for:**

- Cookies missing `HttpOnly`, `Secure`, or explicit `SameSite` attributes.
- Cookies scoped broadly to parent domains.
- `__Secure-` or `__Host-` prefixed cookies that violate prefix rules.
- Session-like tokens or password-like values appearing in URLs.
- Password form fields that allow browser autocomplete.
- Base64-like parameter values (information exposure signal).
- State-changing HTML forms that appear to lack anti-CSRF tokens.

**Tuning and interpretation:**

- Session-like token detection uses naming and value heuristics. A cookie or
  parameter with a session-like name may be benign in your application; verify
  whether it carries sensitive state before treating it as a credential leak.
- `SameSite` absence can be intentional for cross-site flows (for example
  federated login), but it should be a reviewed exception.
- `Base64-encoded data in parameter` is an informational observation, not proof
  of credential exposure. Inspect the decoded content and transmission context.
- CSRF findings focus on HTML forms observed in crawled pages. JavaScript-driven
  requests that set custom headers or use token mechanisms not visible in HTML
  may not be represented; confirm with manual testing.
- Use HTTPS in scans so `Secure` cookies are sent appropriately and TLS
  observations are accurate.

### CORS response observations

Passive CORS checks flag responses that appear to reflect arbitrary origins with
credentials allowed. Active CORS probes under the light tier perform targeted
origin requests to validate behavior. Support for subdomain and `null` origin
reflection is enabled through the active CORS checks (`A1`).

**Tuning and interpretation:**

- CORS configuration is endpoint-specific. A single permissive endpoint does not
  necessarily mean all APIs are permissive; verify each affected URL.
- Confirm whether credentials are actually allowed and whether sensitive data or
  state-changing operations are exposed to the trusted origin.
- If your API requires authentication, ensure the request context includes the
  relevant session or authorization header so origin behavior is assessed on
  realistic responses.

---

## Active input validation families

### Reflected and stored cross-site scripting

**Reflected XSS (`2097920`, phase `A2`)**

- Sends unique canary values into derived insertion points and analyzes where
  the response reflects them.
- Uses context-aware breakout probes to validate executable browser contexts;
  findings may be reported with different confidence levels depending on the
  strength of evidence.
- Findings are anchored to the affected URL and parameter and include the
  original and probe exchanges.

**Stored XSS (`2097936`, phase `S2`)**

- Submits marker-bearing values through eligible input positions.
- Registers submitted markers and revisits crawled pages to inspect whether a
  marker is later rendered in an executable context.
- Reports the finding against the injection URL with both the submission and
  later rendering evidence.
- Available under `medium`, `intrusive`, and `deep`, or any custom profile
  enabling medium phases and stored revisit behavior.

**Tuning and interpretation:**

- Use an authenticated session when the vulnerable input or rendering page is
  behind login.
- Include pages that display stored content in crawl scope. Pages not reachable
  from the start URL by links, sitemaps, or API operations will not be revisited
  automatically.
- Client-side-only rendering may hide reflection or stored content from Vane's
  response-body analysis. Applications that render entirely in the browser may
  require manual testing.
- Both reflected and stored XSS are confirmed through server response contexts.
  Review evidence to determine whether CSP or browser mitigations reduce
  practical exploitability.

### SQL injection

SQL injection detection (`1049088`) spans multiple phases:

- **Error-based and boolean differential checks (`A2`, light and higher):**
  inspect responses to quote-bearing and boolean-pair inputs for database error
  signatures or differential response behavior.
- **Time-based checks (`A4`, medium and higher):** measure response timing
  against delay-inducing payloads to confirm database execution where response
  differences are not visible.

**Tuning and interpretation:**

- Error signatures can appear in generic error pages, WAF block pages, or
  unrelated stack traces. Confirm that status/body evidence corresponds to the
  target's database layer.
- Boolean checks compare response bodies against baseline behavior. Pages with
  dynamic tokens, randomized content, or personalization can reduce reliability;
  use authenticated/controlled requests where possible.
- Time-based checks are sensitive to network latency and target load. Increase
  `request_timeout` for slow targets, reduce concurrent load, and review the
  recorded request and response timing evidence.
- Use `skip_parameters` to exclude known non-input or state-changing fields and
  keep request volume focused.

### Path traversal and open redirects

- **Path traversal (`1049344`, `A2`):** tests eligible input positions,
  especially path filename positions, for traversal sequences that return file
  content outside the intended directory. A finding requires evidence of the
  target file response.
- **Open redirection (`5243136`, `A1`):** tests input positions for influence
  over redirect `Location` targets. Findings are rated low severity by default
  because exploitation depends on the redirect flow and user interaction.

**Tuning and interpretation:**

- Traversal checks expect a request or parameter to reach a file operation. API
  routes that take file identifiers or object keys may not behave like path
  traversal even if they accept path-like strings.
- Open redirect probes do not follow redirects automatically; they inspect the
  redirect response directly. Confirm whether the redirect requires user
  interaction or bypasses allowlist controls in your environment.

### Template and expression injection

- **Server-side template injection (`1052800`) and expression language
  injection (`1052448`)** include light-tier arithmetic evaluation checks at
  `A2` and callback-confirmed execution checks at `A3`.
- `A2` checks look for evidence that a template or expression engine evaluated
  arithmetic expressions and produced computed results rather than merely
  reflecting input.
- `A3` checks send expression/template payloads carrying OAST callback
  addresses. A callback confirms that the evaluated engine executed a payload
  that initiated outbound access.
- OGNL and SpEL callback checks share rule ID `1052448`; arithmetic and callback
  evidence for the same URL and parameter consolidate into one finding.

**Tuning and interpretation:**

- OAST must be enabled and reachable for `A3` confirmation.
- Inputs that only reflect or escape expressions will not produce arithmetic
  evaluation or callback evidence.
- Sandboxed template environments may block certain classes or commands while
  still evaluating simple expressions; review both `A2` and `A3` evidence.
- For detailed Java JNDI/OGNL/SpEL guidance, see
  [Java Expression and JNDI Testing](14-gadgets.md).

### Out-of-band blind checks

Blind checks confirm server-side request forgery, blind XML external entity
processing, command injection, JNDI lookup evaluation, template/SSI execution,
and language-specific code injection through DNS or HTTP callbacks.

**Coverage requirements and tuning:**

- Use `medium` or another OAST-enabled profile. Under the built-in `light`
  profile, OAST is disabled and callback checks remain inactive.
- Configure listener reachability (`advertised_host`, binds, zone, DNS
  wildcard, firewall) for remote targets.
- Increase `wait_ms` for slow targets; late callbacks that arrive before scan
  consolidation are still correlated.
- Blind XML external entity checks require a request with an XML body to test.
  If your application only receives XML through a POST form or API endpoint not
  discovered by GET crawling, seed the request through an API description or
  use a manual workflow.
- Language-specific code injection checks confirm execution through callback
  behavior; they do not return command output. Treat callback evidence as proof
  of code execution capability and assess impact separately.
- See the [Out-of-Band Testing Guide](06-oast.md) for setup and troubleshooting.

---

## Authentication, platform, and exposure checks

### JWT handling

**Covered checks:**

- `2099457` — a token with changed claims and `alg=none` is accepted.
- `2099459` — weak HMAC secret (`HS256`, `HS384`, and `HS512` tokens are checked
  offline against common secrets; a recovered secret is reported as evidence).
- `9000304` — JWT signature not verified (changed claims with an invalid or
  empty signature).
- `9000439` — the sender chooses the key: a public key inside the token
  (`jwk`), an empty file named as key (`kid`), or the public key from
  `/.well-known/jwks.json` used as a shared secret.

**How Vane finds tokens:** in query parameters, in the `Authorization` header
with or without `Bearer`, in the session's cookies, and in the `Set-Cookie` or
`Authorization` header of a page that hands out a token. A session cookie is
tested on the first page that depends on it, not on every page.

**What counts as proof:** the forged token gets the same page as the genuine
one, twice, and a wrongly signed token does not. Pages that answer everybody are
not reported.

**Tuning and interpretation:**

- Ensure the scan includes requests carrying the tokens you want tested. OpenAPI
  seeding, authenticated sessions, or rewrite rules that add an `Authorization`
  header can expose protected endpoints and tokens.
- Keys fetched from an address in the token (`jku`, `x5u`) are not tested.
- A weak HMAC secret finding includes the recovered secret in evidence; protect
  reports accordingly.

### CORS origin probes

Active CORS checks (`A1`) send attacker-controlled origins and inspect whether
the response permits cross-origin access with credentials. Variants cover:

- Arbitrary origin reflection (`2098689`).
- Subdomain-style origin reflection (`9000305`, only for domain hosts where a
  sibling subdomain can be constructed).
- `Origin: null` handling (`9000306`).

**Tuning:** Authenticated sessions and custom headers can change CORS behavior on
protected APIs. Ensure requests carrying credentials are in scope for the
endpoints you care about.

### HTTP `PUT` exposure

`9000307` sends an `OPTIONS` request to a discovered page target and checks
whether a successful response advertises `PUT` in the `Allow` header. The
finding indicates method advertisement; verify whether a `PUT` request is
actually accepted at the endpoint and whether it is authorized.

### Backup file and source code disclosure

- **Backup file disclosure (`9000308`):** probes common backup suffix variants
  for non-root file paths and reports a readable, non-empty response whose body
  differs from the base page.
- **Source code disclosure (`9000309`):** runs once per host and checks common
  source-control and environment paths for recognizable content signatures.

**Tuning and interpretation:**

- These checks use a fixed set of common suffixes and paths. They are
  high-signal coverage for obvious exposures, not a replacement for full content
  discovery.
- Applications with custom 404 pages that return HTTP 200 should be reviewed
  carefully; a backup finding requires content differing from the base page.
- Confirm that exposed files are actually sensitive and reachable by an
  unauthorized party.

### GraphQL exposure

- **Introspection enabled (`9000310`):** posts an introspection query to
  GraphQL-looking requests and reports successful schema disclosure.
- **Field suggestions enabled (`9000311`):** posts an invalid query and reports
  field-suggestion diagnostics.

**Tuning and interpretation:**

- GraphQL checks trigger on requests whose path contains `graphql` or whose
  query mentions `__schema`, or equivalent GraphQL-looking context. They do not
  perform broad hidden GraphQL endpoint discovery. Seed a known GraphQL endpoint
  via OpenAPI, direct crawlable links, or a request workflow.
- Introspection or field suggestions may be intentional in development
  environments; treat them according to exposure and authentication context.

---

## Framing integrity checks (intrusive)

The `A5` checks evaluate CL.TE, TE.CL, and client-side desync behavior using
raw HTTP/1.1 framing probes. They are available only under `intrusive`, `deep`,
or custom profiles that enable `intrusive_active`.

- Findings are `firm` confidence and require manual review and impact analysis.
- Timing checks depend on a successful control request and can be affected by
  WAF/tarpit behavior.
- Probes run once per host against the first observed page path, use HTTP/1.1
  raw framing, bypass rewrite rules, and do not send session cookies.
- See [HTTP Smuggling and Desync Testing](15-smuggling.md) for full guidance,
  limitations, and follow-up steps.

---

## Custom checks and Nuclei templates

### Native YAML checks

Custom checks loaded with `--checks` are appended to the active check set and
gated by their declared phase. Their coverage depends entirely on your YAML
definition, selected insertion kinds, match conditions, and OAST settings.

- Use the [Declarative Check DSL](10-dsl.md) for schema, validation, matching
  semantics, and examples.
- Choose a base `issue_def_id` from the [Detection Catalog](03-detection-catalog.md)
  or use `9000001` with inline metadata. `9000001` is a generic ID shared by
  every custom check that uses it: such checks share one SARIF rule and merge
  findings on the same URL and parameter, so give each check its own
  `issue_def_id` when they must be reported separately.
- Remember that custom checks use insertion-point scope and do not receive
  automatic OAST enablement from the CLI; enable OAST in the profile when using
  callback placeholders.

### Nuclei HTTP templates

`--nuclei-templates` loads a documented compatible subset of Nuclei HTTP
templates. Coverage depends on which template features are supported—HTTP
request blocks, variables, payload sets, sequential blocks with regex
extractors, supported matchers, and `interactsh` OAST placeholders.

- Templates run at Host scope with a default phase of `A2`, configurable via
  `x-vane-phase` or `--nuclei-phase`.
- Unsupported template types inside directories are skipped with warnings; an
  explicitly supplied invalid file fails loading.
- See [Nuclei Template Compatibility](17-nuclei.md) for supported template keys,
  matcher/extractor coverage, OAST details, and limits.

---

## Tuning scan coverage and noise

### Choose the right profile depth

| Objective | Profile | Additional tuning |
|---|---|---|
| Fast hygiene review | `passive` | Use HTTPS targets when TLS/cookie observations matter. |
| Pull-request gate | `ci` | Set `--fail-on high`, keep crawl/page limits appropriate for the target, upload reports. |
| Standard assessment | `light` | Add session, OpenAPI spec, custom checks, and rewrite rules as needed. |
| Deeper assessment with OAST/stored XSS | `medium` | Configure OAST advertised host/binds; tune rate and crawl limits; exclude sensitive parameters. |
| Full authorized testing | `intrusive` or `deep` | Use a controlled environment, explicit authorization, lower request rates, and documented probe window. |

### Control input coverage and request volume

| Setting | Effect | Practical tuning |
|---|---|---|
| `insertion_points.kinds` | Restricts which input locations are probed. | Narrow to relevant kinds (for example query + JSON + headers) for API-only scans. |
| `insertion_points.max_per_request` | Caps derived points per request. | Lower on form-heavy pages; raise for API requests with many parameters. |
| `insertion_points.skip_parameters` | Skips named parameters. | Exclude logout, delete, payment, CSRF, confirmation, and noisy preview parameters. |
| `insertion_points.use_nested` / `nested_depth` | Explores structured values inside parameters. | Enable for APIs with forwarded URLs or JSON-inside-form values; avoid unbounded depth. |
| `insertion_points.use_location_swapping` | Tests parameters in other locations. | Use when frameworks read parameters from cookies/body vs query; expect more probes. |
| `execution.max_requests_per_second` | Global request pacing cap. | Lower for fragile or shared targets; keep `ci` at its bounded profile value. |
| `execution.per_host_concurrency` | Concurrent requests per host. | Keep `2` or lower for sensitive systems. |
| `execution.request_timeout` | Per-request timeout. | Increase for slow sites/timing checks; ensure unreachable hosts fail in reasonable time. |
| `execution.crawl_max_depth` / `crawl_max_pages` / `crawl_time_limit` | Discovery size and duration. | Raise for large apps/API specs; tighten for CI time budgets. |
| `failure_budget.skip_insertion_point_after` / `fail_item_after` | Failure tolerance. | Lower when targets produce many transient errors; adjust when intermittent failures are expected. |

### Improve authenticated and API coverage

- Use `[session]` configuration for protected apps and verify login outcome in
  output.
- Use `--openapi` for unlinked API operations; raise crawl page limits if the
  spec has many operations.
- Configure rewrite rules to add Authorization headers when session cookies are
  not applicable.
- Use OpenAPI descriptions to supply requests with XML/JSON/form bodies that
  GET crawling would not generate.
- Use `vane fuzz` for targeted input testing outside the built-in scan rules.

### Improve OAST coverage

- Use `medium` or a custom OAST-enabled profile.
- Configure `[oast] advertised_host`, reachable bind addresses, wildcard DNS, and
  firewall permissions for remote targets.
- Increase `wait_ms` for slow targets.
- Verify callback reachability before concluding that blind issues are absent.

### Reduce false positives

- Review evidence exchanges in the HTML report rather than relying only on
  finding titles.
- Confirm application context: expected API behavior, WAF responses, reverse
  proxy headers, and dynamic page content.
- Reproduce findings with `vane send` or `vane fuzz` before reporting.
- Adjust scan configuration (`skip_parameters`, kinds, rate limits, auth) to
  produce cleaner signal rather than ignoring an entire category of findings.
- Use `--fail-on` thresholds appropriate to your confidence in the environment
  and scan depth.

### Reduce false negatives

- Ensure pages and APIs are actually discovered within crawl limits.
- Confirm authentication succeeded and sessions remain valid.
- Use OAST-enabled tiers for blind vulnerabilities.
- Seed API specifications or request workflows for endpoints not reachable from
  links.
- Use stable target URLs and fresh sessions for repeatable testing.
- Treat the product boundaries in the [Capabilities Reference](01-feature-map.md)
  as known coverage gaps and supplement with manual testing where needed.

---

## Pre-scan verification checklist

Before relying on a scan report:

1. Confirm written authorization and target scope.
2. Validate the preset with `vane phases <preset>`.
3. Confirm selected phases match the intended depth (`passive`, `light`, `ci`,
   `medium`, `intrusive`, or `deep`).
4. Ensure the target URL and redirects are correct and reachable.
5. Verify authentication succeeds when required.
6. Confirm OpenAPI specs, custom check files, and Nuclei templates load without
   errors or unexpected skips.
7. For OAST-enabled scans, confirm listener startup and callback reachability.
8. Review crawl errors, page counts, timeout messages, and request pacing.
9. Review generated HTML/JSON/SARIF reports and residual risks.
10. For repeatable assessments, preserve presets and use a store/delta workflow.

---

## Troubleshooting coverage and check behavior

| Symptom | Likely cause | Resolution |
|---|---|---|
| Passive hygiene findings missing on pages you know are reachable | Pages not crawled, redirect blocked, authentication failed, or content served by a different host/origin. | Confirm crawl limits and start URL, enable/verify session, and check redirect policy. Use `examples/` or manual `vane send` to compare headers. |
| Light active check never reports | Preset lacks active phases, page has no eligible input of that kind, parameter is skipped, or target is not vulnerable. | Confirm phases with `vane phases`, inspect eligible inputs with `vane fuzz --list-positions` for a representative request, and review `insertion_points` settings. |
| OAST checks from `medium` are missing | OAST is not enabled in the custom preset, `advertised_host` is unreachable, or XML inputs are not discovered. | Verify `oast: enabled=true` and callback networking; seed XML requests via API spec or manual workflow. |
| `light` profile didn't run blind SSRF/XXE checks | Built-in `light` disables OAST by default. | Use `medium` or a custom OAST-enabled profile. |
| Stored XSS not reported in `light` | Stored revisit (`S2`) requires medium or higher. | Use `medium` or a custom profile enabling `medium_active = true`. |
| Time-based or boolean SQLi results inconsistent | Network latency, target load, dynamic page content, or WAF interference. | Reduce concurrency, increase timeout, retest manually, and inspect evidence. |
| JWT findings missing on authenticated endpoints | No JWT-shaped value appeared in discovered requests, or Authorization headers were not present. | Seed the authenticated endpoint via session/OpenAPI/rewrite rules so a request with the token is audited. |
| GraphQL findings missing | Endpoint path or query did not look GraphQL-like to the check, or endpoint requires auth/headers. | Seed a known GraphQL endpoint and configure session/rewrite headers. |
| Backup/source findings missing | Backup/source paths use suffixes not in the fixed check set, or require authentication. | Perform manual content discovery or targeted request testing; use `vane send`/`fuzz` with authorized paths. |
| Too many findings from a single form or API request | Large number of eligible parameters and nested/swapped points under medium/deep tiers. | Lower `max_per_request`, restrict `kinds`, or add noisy/sensitive parameters to `skip_parameters`. |
| Custom checks loaded but no findings | Phase disabled, target has no eligible insertion kind, matcher conditions too strict, or OAST disabled for callback match. | Confirm phases, position kinds, matcher semantics, and OAST configuration. See [Declarative Check DSL](10-dsl.md). |
| Nuclei templates skipped or rejected | Template uses unsupported protocol/feature/key or invalid syntax; explicit files fail loading, directory files may be skipped with warnings. | Review progress messages and [Nuclei Template Compatibility](17-nuclei.md); fix or remove unsupported templates. |
| Framing checks missing on an authorized target | Profile does not enable `intrusive_active`; target had no successful control response; probes failed through proxy/TLS. | Use `intrusive`/`deep` or a custom profile enabling `intrusive_active`. Verify target connectivity, TLS/proxy controls, and authorization. |

For diagnostics that span multiple features, see the
[Troubleshooting Guide](23-troubleshooting.md).

---

## Current coverage notes

- **Heuristic checks require validation:** Header, signature, differential, and
  timing checks provide evidence, not proof of exploitability. Review reports and
  reproduce key findings.
- **Browser execution is optional:** Content or inputs visible only after
  client-side JavaScript execution need `--browser`.
- **Input derivation scope:** Automatic derivation supports query parameters,
  form-urlencoded, multipart, JSON, and XML bodies, GraphQL string arguments,
  cookies, eligible headers, entire bodies, and path segments.
- **Discovery scope:** Same-origin crawling with form submission,
  robots/sitemaps, API calls in scripts, and one imported file of each kind
  per scan. No wordlist content discovery.
- **GraphQL coverage:** Operations are generated from the server's introspection
  answer or from a schema file.
- **Backup/source coverage:** Uses a small fixed set of common suffixes and
  paths; not a replacement for comprehensive content discovery.
- **JWT coverage:** Basic unsigned-token, weak-HMAC, and unverified-signature
  scenarios only; advanced key-trust attacks are not included.
- **Timing checks:** Rely on response timing and can be affected by load,
  intermediaries, or WAF behavior.
- **Framing coverage:** Intrusive probes target the first observed page path per
  host (CL.0 also a few static ones). Pause-based smuggling is not tested.
- **Access control:** Tested only with a second account; see
  [Authenticated Scanning](07-sessions.md#testing-access-control-with-two-accounts).

---

## Related documentation

- [Detection Catalog](03-detection-catalog.md)
- [Active Scanning Guide](05-active-audit.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [Declarative Check DSL](10-dsl.md)
- [Nuclei Template Compatibility](17-nuclei.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Troubleshooting Guide](23-troubleshooting.md)
