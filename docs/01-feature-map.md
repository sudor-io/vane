# Vane Capabilities Reference

This guide provides a complete view of what Vane supports in the current
release. Use it to confirm whether a workflow is available, identify the right
command or configuration section, and understand the boundaries of the public
preview before you plan an assessment.

> **Tip:** Every capability listed in this guide is exposed through the `vane`
> command-line interface unless a specific section notes otherwise. Most
> capabilities can also be configured in a TOML preset and shared across scans,
> CI jobs, and the MCP server.

---

## Capabilities at a glance

| Workflow area | Key capabilities |
|---|---|
| **Discovery** | Same-origin crawling, robots and sitemap discovery, seeding from API descriptions and recorded requests, configurable crawl limits |
| **Assessment** | Passive checks, tiered active checks, authenticated scanning, second-order stored XSS review, OAST blind checks |
| **Inputs and protocols** | Query/form/cookie/JSON/header/body/path testing, raw request replay, request fuzzing, HTTP/1.1, HTTP/2, h2c, TLS controls |
| **Network traversal** | Custom certificate authorities, mutual TLS, TLS version bounds, HTTP proxy forwarding and `CONNECT` tunneling, `no_proxy` bypass |
| **Customization** | Built-in and custom presets, TOML configuration, request/response rewrite rules, YAML check DSL, Nuclei HTTP template compatibility |
| **Reporting** | Self-contained HTML, structured JSON, SARIF 2.1.0, evidence exchanges, OAST callback details, CI severity gates |
| **Operations** | SQLite run history, delta comparisons, checkpointed resume, Docker image, MCP stdio server |

---

## Discovery and target acquisition

### Web crawling

Vane begins each scan at the URL you provide and discovers same-origin content
through linked pages, `robots.txt`, and sitemaps. Crawling is bounded so scans
remain predictable in both interactive and pipeline environments.

| Capability | What it does |
|---|---|
| **Same-origin crawling** | Follows links that stay within the target origin. |
| **Start URL handling** | Fetches the provided URL first and discovers reachable content from it. |
| **Robots and sitemap discovery** | Reads robots-declared sitemap references when available. |
| **Depth and page limits** | Stops discovery at configurable maximum depth, page count, and elapsed crawl time. |
| **Redirect handling** | Follows redirects according to the configured redirect policy. |
| **API seed requests** | Fetches operations imported from API descriptions, Postman collections, HAR files, WSDL files, and GraphQL schemas at depth 0. |

Relevant settings include `execution.crawl_max_depth`,
`execution.crawl_max_pages`, `execution.crawl_time_limit`, and
`execution.redirect`. See the
[Architecture and Configuration Guide](02-architecture.md) for defaults and
examples.

### Raw request replay

Use `vane send` when you need to send one raw HTTP request through the same
transport controls used by scans—TLS options, HTTP version selection, proxy
routing, rewrite rules, and redirect policy.

```sh
vane send request.txt --url https://app.example.test/
```

`send` prints the response status line, headers, and a body preview (up to
2,048 bytes, followed by a total byte count when truncated). Redirects are
followed by default; use `--no-redirect` to display the first response instead.
The target URL can come from the request's absolute target line or a `--url`
override. Without either, Vane uses the `Host` header with the request path over
`http://`; this works only when `Host` is the first header in the file, so
prefer `--url` for HTTPS targets or reordered headers.

### OpenAPI and Swagger API seeding

When an application exposes unlinked API routes, provide an OpenAPI 3.x or
Swagger 2.0 description to seed those operations automatically.

```sh
vane scan https://app.example.test/ \
  --openapi ./api/openapi.yaml \
  --out reports/api-scan
```

- Supported formats: OpenAPI 3.x and Swagger 2.0, in JSON or YAML.
- Supported operations: `GET`, `PUT`, `POST`, `DELETE`, `OPTIONS`, `HEAD`,
  `PATCH`, and `TRACE`.
- Supported parameters: path, query, header, and cookie parameters, plus JSON
  and form-urlencoded request bodies.
- Imported operations become seed requests and follow the same passive, active,
  OAST, store, and reporting workflow as crawled pages.

Postman collections (`--postman`), HAR files (`--har`), WSDL files (`--wsdl`),
and GraphQL schemas (`--graphql-schema`) are imported the same way.

See [OpenAPI and Swagger API Scanning](22-openapi.md) for the complete feature
list and limitations.

---

## Assessment capabilities

### Passive checks

Passive checks inspect requests and responses that already occurred during
discovery, login, API seeding, and crawler activity. They do not send attack
payloads. Passive coverage includes:

- Security headers, content security policy, HSTS, framing protection, content
  type correctness, and cache controls.
- Cookie attributes and prefix rules.
- Session and credential exposure in URLs and forms.
- Cross-site request forgery signals on state-changing forms.
- CORS responses that allow any origin together with credentials.
- Cleartext HTTP usage and basic information exposure.

Passive checks run in every built-in profile, including `passive`, `ci`,
`light`, `medium`, `intrusive`, and `deep`.

### Active checks

Active checks send additional requests to validate potential issues. They are
organized into phases so you can choose an appropriate depth for each
environment:

| Phase group | What it enables | Typical profiles |
|---|---|---|
| **A1–A2** | Light active validation: reflected XSS, error/boolean SQL injection, path traversal, open redirects, template/expression evaluation, weak or unsigned JWT handling, CORS origin probes, HTTP `PUT` exposure, backup/source disclosure, GraphQL introspection and suggestions, and light blind checks | `light`, `ci`, `medium`, `intrusive`, `deep` |
| **A3** | Out-of-band validation for command injection, JNDI lookups, OGNL/SpEL gadget evaluation, SSTI/SSI, and language-specific code injection | `medium` (with OAST enabled), `intrusive`, `deep` |
| **A4** | Time-based SQL injection confirmation | `medium`, `intrusive`, `deep` |
| **A5** | Intrusive HTTP framing integrity checks: CL.TE, TE.CL, and client-side desync | `intrusive`, `deep` only |
| **S2/S3** | Second-order and extension stages, including stored XSS revisit behavior | `medium`, `intrusive`, `deep` |

Active checks can operate at three scopes:

- **Host scope:** runs once per discovered scheme, host, and port.
- **Request scope:** evaluates each crawled request or page.
- **Insertion-point scope:** evaluates each derived input position in a request.

Start with `light` or `ci` for routine checks, move to `medium` when OAST and
deeper input coverage are appropriate, and reserve `intrusive` or `deep` for
explicitly authorized, controlled environments.

### Input coverage and active precision

Vane identifies where input enters an application and targets those positions
individually. Supported input locations include:

- URL query parameters.
- Form-encoded request body fields.
- Cookies.
- Top-level JSON string fields.
- Request headers.
- Entire request bodies.
- The final path segment of a URL.

For deeper assessments, two optional behaviors extend coverage:

- **Nested input testing:** evaluates structured values embedded inside another
  value, such as a forwarded URL containing its own query parameters, encoded
  JSON fields, or form data inside a value.
- **Parameter location swapping:** tests a known parameter name in alternate
  locations—for example, sending a query parameter as a cookie or form field—
  to catch frameworks that read the same input name from a different source.

See the [Active Scanning Guide](05-active-audit.md) for configuration details.

### Out-of-band application security testing (OAST)

Vane includes a self-hosted DNS and HTTP callback listener for blind
vulnerabilities that do not produce a visible response difference. When the
selected profile enables OAST and a check requires callbacks, Vane:

1. Generates a unique callback address for the probe.
2. Injects a payload containing that address into the target input.
3. Associates any DNS or HTTP interaction with the originating URL, parameter,
   and finding.
4. Adds callback details to the finding and report, including callbacks that
   arrive after the initial wait window.

Supported OAST-enabled check families include SSRF, blind XXE, command
injection, Log4Shell-style JNDI lookups, OGNL/SpEL expression evaluation, SSTI,
SSI, and PHP, Node.js, Perl, Ruby, and Python code-injection families.

See the [Out-of-Band Testing Guide](06-oast.md) for network setup, callback
configuration, and troubleshooting.

### Authenticated scanning

Authenticated scanning lets Vane reach protected application areas by signing
in before discovery and carrying the resulting session across all scan
activity.

- Login flow supports form `POST` or `GET` submissions, JSON logins, further
  steps, and one-time codes of authenticator apps.
- Form tokens that expire are renewed during the active audit.
- With a second account, Vane tests whether it can read the first one's pages
  and, if `access_control.test_changes` is on, change its records.
- Session cookies are stored in a cookie jar and applied automatically to
  crawler requests, passive exchanges, active probes, and fuzz requests.
- Pre-seeded cookies can be supplied when form login is not practical.
- When a response indicates an expired session—using `401`, `403`, or a redirect
  to the configured login URL—Vane can re-authenticate once and retry the
  request.
- Login outcome is reported in the scan output so you know whether the scan ran
  authenticated or anonymously.

See the [Authenticated Scanning Guide](07-sessions.md).

### Second-order and stored XSS review

When the medium tier or higher is active, Vane can evaluate whether
marker-bearing input submitted through one request is later rendered in an
executable context on a crawled page. The resulting finding is associated with
the injection location and includes evidence from both the submission and the
later page render.

---

## Transport and network controls

### HTTPS and TLS

Vane supports HTTPS with verified certificates by default and provides options
for private or controlled environments:

- System-trusted public certificate authorities via the bundled Mozilla root
  store.
- Additional PEM root CA bundles for internal certificate authorities.
- Mutual TLS with client certificate chain and private key.
- TLS minimum and maximum version selection for 1.2 and 1.3.
- Explicit `--insecure` mode for self-signed lab targets only.

These controls are available on `scan`, `send`, and `fuzz`, and can be stored in
the `[tls]` section of a preset. See [HTTPS and TLS Configuration](18-https.md).

### HTTP/1.1, HTTP/2, and h2c

- HTTPS defaults to ALPN negotiation with HTTP/2 preferred and HTTP/1.1 as
  fallback.
- `--http1` forces HTTP/1.1 for TLS and disables cleartext HTTP/2 negotiation.
- `--h2c` enables cleartext HTTP/2 prior knowledge for `http://` targets.
- Protocol settings are available in the `[http]` preset section.

See the [HTTP/2 and h2c Guide](19-http2.md).

### HTTP proxy support

Vane can route scan, send, and fuzz traffic through an upstream HTTP proxy:

- Plain HTTP requests use forward-proxy absolute-form requests.
- HTTPS, h2c, and raw framing probes use HTTP/1.1 `CONNECT` tunnels.
- Basic proxy authentication is configured using URL userinfo.
- `no_proxy` supports bare domains and subdomains, leading-dot domains, IP
  addresses, CIDR ranges, and `*`.
- Proxy routing is explicit; environment proxy variables are not read
  automatically.

See the [HTTP Proxy Guide](20-proxy.md).

### Request and response rewrite rules

Rewrite rules transform outbound requests or inbound responses inside the
normal transport path. You can use them for custom authentication headers,
environment normalization, or test-harness behavior.

- Rules can target `request` or `response` direction.
- They can operate on `headers`, `body`, or the entire message (`all`).
- Patterns support regular expressions with capture expansion or literal byte
  substring replacement.
- Rule files are supplied with `--rewrite` or configured under
  `[[rewrite.rules]]` in a preset.

See the [Rewrite Rules Guide](21-rewrite.md).

---

## Fuzzing, extensions, and custom checks

### Raw request fuzzing

`vane fuzz` performs payload-driven testing over insertion positions derived
from a raw HTTP request file.

- List and select positions explicitly with `--list-positions`, `--position`,
  `--kind`, or `--all-positions`.
- Choose from four attack modes: `sniper`, `battering-ram`, `pitchfork`, and
  `cluster-bomb`.
- Provide payloads inline (`--payload`) or from payload files
  (`--payload-file`).
- Transform payloads with processors such as URL encoding, Base64, hex,
  case conversion, prefix/suffix, or string replacement.
- Match responses by status, size, body substrings, regex patterns, headers, or
  negative body conditions.
- Emit aligned tables or machine-readable JSON.

See the [Fuzzing Guide](13-fuzz.md).

### Native YAML check DSL

You can add custom active checks without changing Vane's binary by loading YAML
check definitions with `--checks`.

- Checks select an input-position kind and optional parameter skip list.
- Probes can use placeholders for unique markers, original values, and OAST
  callback addresses.
- Match conditions include status codes, body substrings, regexes, headers,
  marker presence, and OAST callbacks.
- Metadata overrides let you set custom finding names, severities, CWE entries,
  and remediation text.
- Checks are gated by the active phase and profile in the same way as built-in
  checks.

See the [Declarative Check DSL](10-dsl.md).

### Nuclei HTTP template compatibility

Vane supports a documented subset of ProjectDiscovery Nuclei HTTP templates via
`--nuclei-templates`. Native Vane YAML checks and Nuclei templates can be used
in the same scan.

- Supports HTTP request blocks, `path` and `raw` requests, variables, payload
  combinations, sequential blocks, regex extractors, and common matcher types.
- Supports interactive `{{interactsh-url}}`-style OAST placeholders through
  Vane's callback listener.
- Supports phase gating with `x-vane-phase` or `--nuclei-phase`.
- Accepts template files or directories, with skipped unsupported templates
  reported clearly during directory loads.

See [Nuclei Template Compatibility](17-nuclei.md).

### Java expression and JNDI checks

For medium-tier scans with OAST enabled, Vane includes checks for
Log4Shell-style JNDI lookups and OGNL/SpEL object-graph expression evaluation.
Confirmed callbacks are reported with out-of-band evidence. See
[Java Expression and JNDI Testing](14-gadgets.md).

### Intrusive framing checks

The intrusive tier adds host-scope probes for:

- HTTP request smuggling: CL.TE and TE.CL timing, also with disguised
  `Transfer-Encoding` headers, CL.0, and HTTP/2 requests that are rewritten as
  HTTP/1.1.
- Values that can be used only once (race conditions).
- Client-side desync behavior based on early responses to a crafted POST body.

These checks are detection probes only. They report observed framing
disagreement and do not attempt exploitation. See
[HTTP Smuggling and Desync Testing](15-smuggling.md).

---

## Reporting and operations

### Report formats

Each `vane scan --out <base>` produces three files:

| File | Format | Typical use |
|---|---|---|
| `<base>.html` | Self-contained HTML | Human review with inline request/response evidence and callback details |
| `<base>.json` | Structured JSON | Dashboards, scripts, and automation |
| `<base>.sarif` | SARIF 2.1.0 | Code scanning and security dashboards that consume SARIF |

See [CI/CD and SARIF Reporting](09-ci.md) for report handling and pipeline
examples.

### CI severity gates

Use `--fail-on` to make a scan fail a pipeline when findings meet or exceed a
chosen severity:

```sh
vane scan https://app.example.test/ --fail-on high --out reports/security
```

- Accepted thresholds: `high`, `medium`, `low`, and `info`.
- Reports are written before the severity policy is evaluated.
- When the gate trips, Vane exits with code `2` so pipelines can distinguish a
  policy failure from a runtime or configuration error.

### Persistence, delta scans, and resume

When `--store <database>` is supplied, Vane records each run in a SQLite
database, computes a delta against the previous completed run for the same
target, and checkpoints the crawl, the passive stage, and every finished check
of the active audit.

- **Delta output:** reports findings as `new`, `persisting`, or `resolved`.
- **Resume:** `--resume` with `--store` continues an interrupted unfinished run
  for the same target.
- **Evidence storage:** request/response evidence and archived crawl pages are
  stored so reports and resumes can be reconstructed.

See [Persistence, Resume, and Delta Scans](08-store.md).

### Presets and configuration profiles

Vane includes six built-in presets: `passive`, `light`, `medium`, `intrusive`,
`ci`, and `deep`. `light` is the default. Custom TOML preset files can be
supplied anywhere a preset is accepted.

- `vane presets` lists built-in profiles.
- `vane presets --json` outputs profile metadata, tags, flags, and phases.
- `vane phases <preset>` shows the enabled phases and summary settings for a
  built-in profile or custom TOML path.

See [Presets and Configuration Profiles](12-presets.md).

### Automation through MCP

`vane mcp` runs a Model Context Protocol server over standard input and output
using newline-delimited JSON-RPC. Compatible clients can use it to:

- List built-in presets.
- Start, monitor, cancel, and inspect background scan tasks.
- Query findings with filters for severity, confidence, rule ID, URL substring,
  and parameter.
- Validate and run custom YAML DSL checks.
- Generate OAST payloads and list callbacks observed by the shared MCP
  listener.

See the [MCP Server Guide](11-mcp.md).

---

## Configuration and deployment summary

Vane can be configured through built-in presets, custom TOML files, and
command-line options:

- **Built-in presets** provide ready-to-use profiles for common workflows.
- **Custom TOML presets** override selected settings while inheriting defaults.
- **CLI flags** override specific transport, TLS, proxy, rewrite, API,
  extension, and output settings for a single command.
- **MCP tool arguments** choose presets and per-scan options for agent-driven
  runs.

The complete key-by-key reference, defaults, precedence rules, and custom preset
examples are in the
[Architecture and Configuration Guide](02-architecture.md) and
[Presets and Configuration Profiles](12-presets.md).

---

## Current product boundaries

The following capabilities are not included in the current public preview.
They should not be assumed to exist when designing workflows:

- Graphical desktop or web user interface.
- Mobile application testing or network-layer vulnerability scanning.
- Exploit generation or automated exploitation.
- Distributed scan queues or multi-node scan orchestration.
- Form auto-submission during crawling or wordlist-based content discovery.
- Automatic API key, OAuth, or OpenAPI security-scheme credential generation.
- Tests whether a second account can delete data.
- Scripting runtime or arbitrary third-party check sandbox.
- HTTP/3/QUIC transport.
- Environment-variable proxy auto-discovery, SOCKS proxies, or HTTPS proxy
  endpoints.
- Prometheus metrics export, distributed job scheduling, or built-in ticketing
  integrations.

For statement of current release status and planned areas, see
[Roadmap and Support](04-roadmap.md).

---

## Related documentation

- [Vane Overview](00-overview.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Detection Catalog](03-detection-catalog.md)
- [Troubleshooting Guide](23-troubleshooting.md)
