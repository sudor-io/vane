# Detection Catalog

This catalog describes the built-in security checks available in Vane, how
findings are categorized and rated, which scan profiles enable each check, and
how to interpret and act on results. It also provides the public rule IDs used
in JSON reports, SARIF output, and custom YAML checks.

> **Important:** All Vane findings are intended for review by a qualified
> security professional. Checks range from objective out-of-band confirmations
> to heuristic configuration observations. Always validate a finding in the
> context of the application, its intended behavior, and its deployment
> environment before treating it as a confirmed vulnerability.

---

## Catalog at a glance

| Phase group | Checks | Default availability |
|---|---:|---|
| Passive checks (`P1`/`P2`/`S1`) | 35 | All built-in profiles |
| Light active checks (`A1`/`A2`) | 31 | `light`, `ci`, `medium`, `intrusive`, `deep` |
| Medium active checks (`A3`/`A4`) | 16 | `medium`, `intrusive`, `deep` |
| Second-order check (`S2`) | 1 | `medium`, `intrusive`, `deep` |
| Intrusive checks (`A5`) | 7 | `intrusive`, `deep` |
| **Total built-in checks** | **90** | Controlled by preset and configuration |

In addition to built-in checks, Vane can run custom YAML checks loaded with
`--checks` and a supported subset of Nuclei HTTP templates loaded with
`--nuclei-templates`.

---

## Scan profiles and phases

Built-in checks are grouped into phases. A preset enables a set of phases, and
each check runs only when its phase is enabled.

| Phase | Type | Enabled by minimum profile | Notes |
|---|---|---|---|
| `P1`, `P2` | Passive | `passive` and all other profiles | Analyze observed traffic without sending attack requests. |
| `S1` | JavaScript analysis stage | `passive` and all other profiles | Reserved stage controlled by `selection.passive` and `execution.javascript_analysis`; no checks run in it in the current release. |
| `A1`, `A2` | Light active | `light` or higher; also `ci` | Bounded input probes, authentication checks, discovery checks, and light OAST probes. |
| `A3` | Medium active | `medium` or higher | OAST-backed blind checks for command injection, JNDI, Java expressions, SSTI/SSI, and language code injection, which require OAST to be enabled; also file upload and web cache checks. |
| `A4` | Medium active | `medium` or higher | Timing-based SQL injection confirmation. |
| `A5` | Intrusive active | `intrusive` or `deep` only | HTTP framing integrity probes and race conditions. Requires explicit authorization. |
| `S2`, `S3` | Second-order/extension stages | `medium` or higher | Includes stored XSS revisit behavior and extension-stage checks. |

For a quick explanation of exactly which phases a profile enables, run:

```sh
vane phases light
vane phases medium
vane phases deep
```

For profile descriptions and selection guidance, see
[Presets and Configuration Profiles](12-presets.md).

---

## How to read finding metadata

Each finding in HTML, JSON, SARIF, and MCP output carries structured
metadata (the CLI summary shows severity, name, and URL only) that helps you prioritize and validate it.

### Severity

| Severity | Meaning |
|---|---|
| `high` | Likely to have significant security impact if confirmed (for example executable script injection, SQL injection, command injection, exposed sensitive interfaces, or request smuggling). |
| `medium` | Meaningful weakness or configuration risk that can enable or chain into higher-impact attacks. |
| `low` | Lower-impact configuration or disclosure issue worth tracking and remediating as part of hardening. |
| `info` | Observation or best-practice recommendation with limited direct security impact. |
| `false_positive` | A finding explicitly classified as a false positive; does not trip `--fail-on` gates. |

SARIF levels map as follows: `high` → `error`, `medium` → `warning`,
`low`/`info` → `note`, and `false_positive` → `none`.

### Confidence

| Confidence | Meaning |
|---|---|
| `tentative` | A signal that requires manual review. The observed behavior may be benign or context-dependent. |
| `firm` | Strong evidence consistent with the finding, such as differential behavior, a matched error signature, a configured exposure, or a rejected/accepted request comparison. Confirm business context where relevant. |
| `certain` | Direct confirmation, such as an out-of-band callback, proven evaluation of an injected expression, acceptance of an unsigned token, or an explicit callback-backed blind issue. |

### Public rule IDs

The numeric rule ID identifies the finding type. It appears in:

- JSON reports as `findings[].id`.
- SARIF results as `ruleId` and in rule indexes.
- Custom YAML checks as `issue_def_id`, which selects the built-in metadata
  (finding name, typical severity, CWE, remediation) unless overridden inline.

Multiple checks can share a rule ID when they confirm the same vulnerability
class through different techniques. For example, error-based, boolean-based,
and time-based SQL injection checks all report rule ID `1049088`.

> **Note:** Built-in rule IDs are stable identifiers intended for automation
> and reports. Nuclei templates create their own deterministic rule identities
> based on the template definition; see
> [Nuclei Template Compatibility](17-nuclei.md).

---

## Passive checks

Passive checks run in phase `P1` against observed request/response exchanges.
They do not mutate requests or generate attack traffic, making them safe for
baseline reviews and CI pipelines.

| Rule ID | Finding name | Category | What it reports |
|---:|---|---|---|
| `2098441` | Content security policy not enforced | Headers / CSP | No enforced Content-Security-Policy is present on an HTML response. |
| `2098436` | CSP allows untrusted script execution | Headers / CSP | The CSP permits script sources that could enable injected script execution. |
| `2098437` | CSP allows untrusted style execution | Headers / CSP | The CSP permits untrusted style sources. |
| `2098435` | CSP allowlisted script resources | Headers / CSP | CSP relies on allowlisted script origins that may be overly broad or bypassable. |
| `2098438` | Content security policy malformed | Headers / CSP | The CSP header contains syntax that cannot be parsed reliably. |
| `5245360` | Browser XSS filter disabled | Headers | Legacy `X-XSS-Protection` configuration disables browser filtering instead of relying on a modern policy. |
| `16777984` | Strict transport security not enforced | Headers / Transport | HTTPS responses do not declare effective HSTS protection. |
| `8389888` | Content type is not specified | Headers | A response lacks a `Content-Type` header. |
| `8389632` | Content type incorrectly stated | Headers | Declared content type conflicts with HTML, JSON, or form-shaped response content. |
| `9000300` | X-Content-Type-Options header missing | Headers | Sniffable content types lack `X-Content-Type-Options: nosniff`. |
| `9000301` | Frameable response (potential Clickjacking) | Headers / Framing | HTML responses lack both valid `X-Frame-Options` and restrictive CSP `frame-ancestors` protection. |
| `7340288` | Cacheable response with sensitive content | Headers / Caching | Responses containing potentially sensitive content are marked cacheable. |
| `5244416` | Cookie without HttpOnly flag | Cookies | A cookie that may carry session or sensitive state lacks `HttpOnly`. |
| `5243392` | Cookie without Secure flag | Cookies | A cookie lacks the `Secure` attribute. |
| `5243648` | Cookie scoped to parent domain | Cookies | A cookie is scoped broadly to a parent domain rather than closely constrained. |
| `9000302` | Cookie without SameSite attribute | Cookies | A session-like cookie does not declare `SameSite`. |
| `9000303` | Cookie prefix constraints not met | Cookies | A `__Secure-` or `__Host-` prefixed cookie violates the constraints required for that prefix. |
| `5244672` | Session token in URL | Session / URL | A session-like token appears in a URL query string. |
| `4195328` | Password returned in URL query string | Credentials / URL | A password-like value appears in a URL query string. |
| `5244928` | Password field with autocomplete enabled | Credentials / Forms | A password input does not prevent browser autocomplete. |
| `7340544` | Base64-encoded data in parameter | Information exposure | A parameter contains data that appears to be Base64-encoded. |
| `2098944` | Cross-site request forgery | CSRF | A state-changing form appears to lack an anti-CSRF token. |
| `2098689` | Cross-origin resource sharing: arbitrary origin trusted | CORS | A response reflects an arbitrary origin with credentials allowed. |
| `16777728` | Unencrypted communications | Transport | The target was accessed over plain HTTP rather than HTTPS. |
| `9000400` | Detailed error messages revealed | Information exposure | Stack traces (Java, .NET, Python, PHP, Node.js, Ruby, Go) or framework debug/error pages. |
| `9000401` | Software version disclosed in headers | Information exposure | `Server`, `X-Powered-By`, and similar headers carrying version numbers. |
| `9000402` | Private IP addresses disclosed | Information exposure | RFC 1918 / link-local addresses in a response from a non-internal host. |
| `9000403` | Email addresses disclosed | Information exposure | Email addresses in response bodies (documentation domains and asset names excluded). |
| `9000404` | Secret or credential exposed in response | Credentials | Cloud keys, private keys, and API tokens; values are masked in the finding. |
| `9000405` | JavaScript source map exposed | Information exposure | Production JavaScript referencing a source map. |
| `9000406` | Directory listing enabled | Information exposure | Auto-generated directory indexes. |
| `9000407` | Mixed content (active content over HTTP) | Transport | HTTPS pages loading scripts, frames, or styles, or submitting forms, over HTTP. |
| `9000408` | Cross-origin resource without Subresource Integrity | Supply chain | Third-party scripts/styles without an `integrity` attribute. |
| `9000409` | Vulnerable JavaScript dependency | Supply chain | Known-vulnerable versions of common client-side libraries, detected from URLs and file banners. |
| `9000433` | Password change without the current password | Session management | A form with a new password and its repetition, but no field for the current password. |

---

## Active checks

Active checks are grouped below by threat class. The **Minimum profile** column
describes the lowest built-in profile that enables the phase; custom presets
can enable the underlying phase directly.

### Injection and input validation

| Rule ID | Finding name | Phase | Minimum profile | What it evaluates |
|---:|---|---|---|---|
| `2097920` | Cross-site scripting (reflected) | A2 | Light | Whether user input breaks out of its reflection context into executable code. Confirmation parses the response as HTML5 and requires the canary to be live code (script element, event handler, or `javascript:` URL); encoded or inert reflections are not reported. |
| `9000428` | Cross-site scripting (DOM-based) | A2 | Light, with `--browser` | Whether scripts of a page run code taken from its address, from messages of other windows, from the referrer, the window name, or browser storage (low severity). Reported only when the injected code ran in the browser. |
| `9000429` | Broken access control | A2 | Light, with `[access_control]` | Whether a second account can read pages that belong to the first one and, with `test_changes`, overwrite its records. |
| `2097936` | Cross-site scripting (stored) | S2 | Medium | Whether submitted marker content is later stored and rendered in an executable context on a crawled page. |
| `1049088` | SQL injection | A2 / A4 | Light (A2), Medium (A4) | Database error signatures absent from the baseline (upgraded to Certain when a syntax-balanced control removes the error); boolean inference with dynamic-content-tolerant response diffing and an independent confirmation pair (`A2`); time delays that must scale across short, zero, and long probes (`A4`). |
| `1049344` | File path traversal | A2 | Light | Whether path traversal input reaches file content outside the intended directory. When no system file can be read but the parameter demonstrably follows `..`, the finding is medium severity and asks for a manual check. |
| `5243136` | Open redirection (reflected) | A1 | Light | Whether an input influences an outbound redirect target. |
| `1052800` | Server-side template injection | A2 / A3 | Light (A2), Medium (A3 OAST) | Arithmetic evaluation in template expressions (`A2`) and command-style template payloads confirmed through OAST callbacks (`A3`). |
| `1052448` | Expression language injection | A2 / A3 | Light (A2), Medium (A3 OAST) | Arithmetic evaluation in expression-language syntaxes (`A2`) and Java object-graph OGNL/SpEL evaluation confirmed by callback (`A3`). |
| `3146256` | External service interaction (HTTP) | A2 | Light with OAST | Server-side request forgery or other server-initiated HTTP requests confirmed by an HTTP callback. |
| `1049600` | XML external entity injection | A2 | Light | External entity resolution in XML request bodies, and in form or JSON requests resent as XML, confirmed in-band (local file contents returned) or by a callback with OAST. Endpoints that only take POST are tried with a minimal XML document. |
| `1048832` | OS command injection | A2 / A3 / A4 | Light (A2), Medium (A3/A4) | Echoed arithmetic output (`A2`), the same output on a later page that runs what was stored (`A3`), an HTTP callback (`A3`), or a scaling `sleep`/`ping` delay (`A4`). |
| `9000420` | HTTP response header injection | A2 | Light | Encoded CR/LF sequences that create a new response header. |
| `9000421` | Host header injection | A2 | Light | `Host` or forwarding headers reflected into redirects or absolute URLs. |
| `9000423` | NoSQL injection | A2 | Light | Operator objects (`{"$ne": …}` / `name[$ne]=`) that change query results reproducibly, or NoSQL error signatures. |
| `9000424` | XML entities declared in requests are expanded | A2 | Light | Whether the XML parser expands entities declared by the sender, the precondition for entity-expansion denial of service. Reported when no external entity is resolved. |
| `9000425` | Client-side template injection | A2 | Light | Whether input inside an AngularJS application is evaluated as an expression, using the delimiters the page configures. |
| `9000426` | XPath injection | A2 | Light | XPath parser errors caused by a quote or bracket and absent from the baseline. |
| `9000427` | LDAP injection | A2 | Light | LDAP filter errors caused by a filter metacharacter and absent from the baseline. |
| `3146240` | External service interaction (DNS) | A3 | Medium | JNDI/Log4Shell-style lookups that resolve an attacker-controlled hostname, confirmed by DNS or HTTP callback. |
| `9000312` | Server-side includes injection | A3 | Medium | SSI directive execution confirmed by an HTTP callback. |
| `1051648` | PHP code injection | A3 | Medium | PHP runtime code evaluation confirmed by a callback. |
| `1051904` | Server-side JavaScript code injection | A3 | Medium | Server-side JavaScript execution confirmed by a callback. |
| `1052160` | Perl code injection | A3 | Medium | Perl code execution confirmed by a callback. |
| `1052416` | Ruby code injection | A3 | Medium | Ruby code execution confirmed by a callback. |
| `1052432` | Python code injection | A3 | Medium | Python code execution confirmed by a callback. |

### Authentication, configuration, and platform exposure

| Rule ID | Finding name | Phase | Minimum profile | What it evaluates |
|---:|---|---|---|---|
| `2099457` | JWT none algorithm supported | A1 | Light | Whether a token with changed claims and `alg=none` gets the page of the genuine token, while a wrongly signed one does not. |
| `2099459` | JWT weak HMAC secret | A1 | Light | Whether an `HS256`, `HS384`, or `HS512` token is signed with a common or empty secret. Checked offline, also for tokens that a page returns. |
| `9000304` | JWT signature not verified | A1 | Light | Whether a token with changed claims and an invalid or empty signature is still accepted. |
| `9000439` | JWT accepted with a key chosen by the sender | A1 | Light | Whether a token is accepted that brings its own public key (`jwk`), names an empty file as key (`kid`), or is signed with the site's published public key as a shared secret. |
| `2098689` | Cross-origin resource sharing: arbitrary origin trusted | A1 | Light | Whether an arbitrary attacker-chosen origin is reflected with credentials allowed. |
| `9000305` | Cross-origin resource sharing: all subdomains trusted | A1 | Light | Whether a sibling subdomain origin is trusted with credentials. |
| `9000306` | Cross-origin resource sharing: null origin trusted | A1 | Light | Whether `Origin: null` is trusted with credentials. |
| `9000307` | HTTP PUT method enabled | A2 | Light | Whether an endpoint advertises `PUT` support in response to an `OPTIONS` request. |
| `9000308` | Backup file / source code disclosure | A2 | Light | Whether common backup file variants for a non-root path are publicly readable, differ from the base page, and differ from what the application returns for names that cannot exist. |
| `9000309` | Source code disclosure | A2 | Light | Whether common source-control or environment files (for example `.git/HEAD`, `.env`, `.svn/entries`, `WEB-INF/web.xml`) are exposed with recognizable content. |
| `9000430` | Dangerous file upload | A3 | Medium | Whether an uploaded file is run by the server, or served in a way that runs scripts in the visitor's browser. |
| `9000431` | Guessable session identifier | A2 | Light | Whether session cookies given to new visitors are short, counted up, or derived from the time. |
| `9000432` | Password reset secret returned to the requester | A2 | Light | Whether the answer to a reset request contains the secret, a new one each time. |
| `9000438` | Files handed out by a number that can be counted up | A2 | Light | Whether numbers next to the one in a request return other files, and a number out of range none. Tentative: whether the files belong to different people has to be checked by hand. |
| `9000434` | Web cache poisoning | A3 | Medium | Whether a header that is not part of the cache key changes a page that is then served from the cache. A cache key of its own keeps other visitors unaffected. |
| `9000435` | Web cache deception | A3 | Medium | Whether a private page is stored by a cache when its address is made to look like a static file. |
| `9000436` | Cross-site WebSocket hijacking | A2 | Light | Whether a WebSocket accepts the session cookie from a page of another site. |
| `9000310` | GraphQL introspection enabled | A2 | Light | Whether a GraphQL-looking request accepts an introspection query and returns schema details. |
| `9000311` | GraphQL field suggestions enabled | A2 | Light | Whether an invalid GraphQL query returns field-suggestion diagnostics. |

### Framing integrity and race conditions — intrusive

| Rule ID | Finding name | Phase | Minimum profile | What it evaluates |
|---:|---|---|---|---|
| `9000200` | HTTP request smuggling (CL.TE) | A5 | Intrusive | Whether conflicting `Content-Length`/`Transfer-Encoding` framing produces timing behavior consistent with CL.TE parser disagreement, compared with a successful control request. |
| `9000201` | HTTP request smuggling (TE.CL) | A5 | Intrusive | Whether conflicting framing produces timing behavior consistent with TE.CL parser disagreement, compared against a successful control request. |
| `9000202` | Client-side desync | A5 | Intrusive | Whether a crafted POST body is answered as an additional request on the same connection, indicating parser desynchronization. |
| `9000203` | HTTP request smuggling (disguised Transfer-Encoding) | A5 | Intrusive | The two timing probes above with `Transfer-Encoding` headers that only some servers recognise. |
| `9000204` | HTTP request smuggling (CL.0) | A5 | Intrusive | Whether the body of a request is answered as the next request on the connection. |
| `9000205` | HTTP request smuggling (HTTP/2 downgrade) | A5 | Intrusive | Whether contradictory length headers of HTTP/2 requests reach an HTTP/1.1 server behind the front end. |
| `9000437` | Race condition in a single-use action | A5 | Intrusive | Whether a request that is accepted only once is accepted several times when sent at the same moment. |

> **Warning:** `A5` checks are only enabled by `intrusive` and `deep` profiles or
> custom profiles that explicitly enable `intrusive_active`. These probes send
> malformed or ambiguous framing and must only be used against systems you are
> authorized to test. They are detection probes and do not attempt exploitation.
> See [HTTP Smuggling and Desync Testing](15-smuggling.md).

### Custom and template checks

| Rule ID | Source | Purpose |
|---:|---|---|
| `9000001` | YAML DSL generic finding | Used by custom declarative checks that want a generic base and override name, severity, CWE, and remediation inline. Custom checks may instead reference any catalog rule ID to inherit that rule's metadata. |
| Deterministic per template | Nuclei HTTP template | Each loaded Nuclei template receives its own finding identity derived from its template ID and reports metadata from `info`. |

Custom checks are loaded with `vane scan --checks <path>` or validated and run
through MCP tools. Nuclei templates are loaded with
`--nuclei-templates <path>` and can run alongside native Vane YAML checks. See
[Declarative Check DSL](10-dsl.md) and
[Nuclei Template Compatibility](17-nuclei.md).

---

## Coverage by profile

| Check family | `passive` | `light` | `ci` | `medium` | `intrusive` | `deep` |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Passive checks (`P1`/`P2`) | Yes | Yes | Yes | Yes | Yes | Yes |
| Light active (`A1`/`A2`) | No | Yes | Yes | Yes | Yes | Yes |
| Blind OAST checks (`A2`/`A3`) | No | A2 only, OAST off | A2 only, OAST off | Yes, OAST on | Yes, OAST on | Yes, OAST on |
| Time-based SQLi (`A4`) | No | No | No | Yes | Yes | Yes |
| Stored XSS revisit (`S2`) | No | No | No | Yes | Yes | Yes |
| Intrusive framing (`A5`) | No | No | No | No | Yes | Yes |
| Nested input and location swapping | No | No | No | Yes | Yes | Yes, depth 3 |
| API description seeding | If `--openapi` supplied | If `--openapi` supplied | If `--openapi` supplied | If `--openapi` supplied | If `--openapi` supplied | If `--openapi` supplied |
| Custom YAML checks | If `--checks` phase enabled | If phase enabled | If phase enabled | If phase enabled | If phase enabled | If phase enabled |
| Nuclei templates | If phase enabled | If phase enabled | If phase enabled | If phase enabled | If phase enabled | If phase enabled |

> **Note:** `light` disables the OAST listener by default, so OAST-required `A2`
> checks such as SSRF and blind XXE remain inert under the built-in `light`
> profile. Use `medium` or create a custom preset with `light_active = true`
> and `[oast] enabled = true` when you want light-tier checks plus OAST.

---

## Choosing an assessment depth

| Goal | Recommended profile | Additional configuration |
|---|---|---|
| Review security headers, cookies, transport, and basic hygiene | `passive` | None required. |
| Fast pull-request or pipeline check for common active issues | `ci` | Set `--fail-on` to the policy threshold appropriate for your pipeline. |
| Standard interactive assessment including light active checks | `light` | Add `[session]` for authenticated areas and transport options as needed. |
| Deeper assessment with OAST, timing SQLi, nested inputs, and stored XSS review | `medium` | Configure `[oast] advertised_host` for remote targets and keep request rates conservative. |
| Controlled, explicitly authorized full assessment | `intrusive` or `deep` | Confirm rules of engagement for framing probes; tune crawl and rate limits; use a store for delta/resume. |
| API-focused assessment | Any profile | Supply `--openapi` and raise `crawl_max_pages` if the specification has many operations. |

For tuning strategies per check family, see
[Check Coverage and Tuning Guide](16-check-corpus.md).

---

## Interpreting findings responsibly

- **Review evidence first.** HTML reports include request/response exchanges and
  callback details. Use these to confirm that the finding corresponds to a real
  behavior and not expected application behavior, a WAF response, or an
  environment artifact.
- **Use confidence as guidance, not a substitute for judgment.** A `firm`
  finding can still be a false positive in a custom application, and a
  `certain` callback demonstrates execution or interaction that still needs
  scoping and impact analysis.
- **Confirm authenticated and unauthenticated behavior.** If an issue only
  appears with a test account, verify whether the affected role is expected to
  have access and document the account context in your report.
- **Treat OAST callbacks as proof of interaction, not proof of maximum impact.**
  A DNS or HTTP callback confirms that the target processed the payload and
  attempted an outbound request. Assess impact separately.
- **Differentiate application behavior from infrastructure artifacts.** Some
  findings may originate from proxies, load balancers, WAFs, or custom error
  pages. Confirm where the behavior is introduced.
- **Respect data handling requirements.** Reports contain raw request/response
  evidence and may include session cookies, tokens, or sensitive response
  bodies. Store and share reports according to your organization's handling
  policy.

---

## Troubleshooting detections

| Symptom | Likely cause | Resolution |
|---|---|---|
| No passive findings on a page that is clearly missing headers | The page was not crawled, the scan failed before fetching it, or the response is served by a redirect that was not followed. | Confirm the start URL and redirect policy, check crawl errors and progress output, and verify the URL is same-origin. |
| A light active check did not run | The selected preset is `passive`, the phase is disabled, the target path was not discovered, or the input position is not eligible. | Run `vane phases <preset>`. Confirm the page is reachable, authenticated if needed, and contains a derived insertion point of the right kind. |
| Blind/OAST checks produce no findings | OAST is disabled, the target cannot reach the listener, or the target is not vulnerable. | Use `medium` or a custom profile with OAST enabled. Verify `[oast]` bind settings and `advertised_host`, DNS routing, and firewalls. See [Out-of-Band Testing Guide](06-oast.md). |
| Medium or intrusive checks are missing | The selected preset does not enable those phases. | Use `medium`, `intrusive`, or `deep`, or create a custom preset enabling the required selection flags. |
| A check is skipped for a specific parameter | The parameter is listed in `skip_parameters`, not included in `insertion_points.kinds`, or the per-request insertion-point cap was reached. | Review `[insertion_points]` settings, raise `max_per_request` carefully, or remove the skip entry. |
| Few findings on an authenticated application | The session did not authenticate, or protected pages are not discoverable. | Check the `session:` status line in scan output and follow the [Authenticated Scanning Guide](07-sessions.md). Provide direct links or API specs for pages not linked from navigation. |
| Timing or boolean SQL injection findings vary between runs | Timing checks depend on network latency; boolean checks can be affected by dynamic page content or reflected payloads. | Increase request timeout or retest manually; use evidence exchanges and `vane send` to reproduce. |
| Findings appear duplicated or missing after adding custom checks | Custom checks share metadata with a built-in rule ID and target the same URL/parameter, so findings consolidate. | Inspect finding evidence and detail. Use a distinct base rule ID or metadata overrides when you need separate reporting. |
| `--fail-on` triggers on an informational or false-positive rule | Threshold is set to a lower severity than intended, or a finding is classified with a severity at or above the threshold. | Review report severity/confidence. `false_positive` findings do not trip the gate; adjust policy threshold or remediation scope. |
| A known vulnerability is not reported | The feature is not covered by the current release, the check requires authentication/parameters not discovered, the page relies on client-side JavaScript rendering, or OAST was off. | Review current product boundaries in the [Capabilities Reference](01-feature-map.md). Use OpenAPI seeding, `vane send`, or `vane fuzz` for manual validation where appropriate. |

For troubleshooting outside detection behavior, see the
[Troubleshooting Guide](23-troubleshooting.md).

---

## Related documentation

- [Capabilities Reference](01-feature-map.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Active Scanning Guide](05-active-audit.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [Check Coverage and Tuning Guide](16-check-corpus.md)
- [Declarative Check DSL](10-dsl.md)
