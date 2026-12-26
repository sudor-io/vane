# Vane Architecture and Configuration Guide

This guide explains how Vane is deployed in local, CI/CD, and automation
environments, how scan data and artifacts move through a run, and how to
configure every supported capability. It is intended for operators,
security engineers, platform teams, and anyone responsible for creating
reusable Vane profiles.

> **Audience:** This is an operational and configuration reference. For a
> feature overview, start with the [Capabilities Reference](01-feature-map.md).
> For task-specific instructions, use the individual guides linked throughout
> this document.

---

## Deployment architecture

Vane runs as a self-contained command-line executable. It does not require a
central service, external database, or always-on control plane. The same
executable provides the interactive CLI and the MCP stdio server.

### Core components

| Component | Purpose | Where it runs |
|---|---|---|
| **Vane CLI** | Runs scans, raw request sends, fuzzing, preset inspection, and phase inspection. | Operator workstation, CI runner, or container. |
| **MCP server** | Exposes scan tasks, finding queries, custom check validation, and OAST payload controls over stdio. | Spawned by an MCP-compatible client process. |
| **Target application** | The authorized web application or API being assessed. | Reachable over HTTP or HTTPS from the system running Vane. |
| **OAST listener** | Optional DNS and HTTP callback endpoints used to confirm blind vulnerabilities. | Local loopback by default, or an address reachable by the target when `advertised_host` is configured. |
| **Report files** | HTML, JSON, and SARIF outputs for human review and downstream tooling. | Local filesystem, CI working directory, or mounted volume. |
| **SQLite store** | Optional run history for delta reporting and checkpointed resume. | Local filesystem or persistent CI storage. |
| **Preset and input files** | TOML presets, rewrite rule files, OpenAPI/Swagger descriptions, YAML check definitions, Nuclei templates, and TLS certificates. | Local filesystem or repository checkout. |

### Operational view

```text
                   +--------------------------------------+
                   | Operator / CI job / MCP client       |
                   +------------------+-------------------+
                                      |
                                      | CLI commands or MCP over stdio
                                      v
                   +--------------------------------------+
                   | Vane                                 |
                   |  - preset resolution                 |
                   |  - crawl / API seeding               |
                   |  - passive + active assessment       |
                   |  - OAST correlation                  |
                   |  - HTML / JSON / SARIF reports       |
                   |  - optional SQLite history           |
                   +----+-----------------------------+---+
                        |                             |
        HTTP/HTTPS,     |                             |  optional callback traffic
        proxy tunnel,   v                             v
        TLS / HTTP2   +----------------+       +-------------------+
                      | Target         |       | OAST listener     |
                      | application    |       | DNS + HTTP        |
                      | or API         |       | (if enabled)      |
                      +----------------+       +-------------------+

                   Local filesystem artifacts:
                   <out>.html  <out>.json  <out>.sarif  optional store.db
```

### Deployment models

| Model | Description | Recommended use |
|---|---|---|
| **Local workstation** | Run `vane` from a terminal against a test environment or an authorized staging system. | Interactive assessments, exploratory testing, report review, and debugging custom checks. |
| **CI/CD runner** | Install or containerize Vane and run scans as a pipeline step with `--fail-on` and uploaded reports. | Repeatable policy checks, baseline scanning, and regression gates. |
| **Container job** | Build the included Docker image and run `vane` with mounted report and store volumes. | Isolated pipeline jobs and consistent runtime environments. |
| **MCP automation** | Launch `vane mcp` as a stdio server from an MCP-compatible agent or orchestration tool. | Agent-driven scans, finding queries, validation of custom checks, and programmatic OAST workflows. |
| **Scheduled assessment** | Invoke the CLI from a scheduler against approved targets and retain reports or a SQLite store for comparison. | Periodic checks with delta reporting. |

### Connectivity requirements

| Direction | Protocol | Requirement |
|---|---|---|
| Vane to target | HTTP/HTTPS | Outbound network access from the Vane host to the target host and port. If a proxy is required, configure `[proxy]` or `--proxy`; environment proxy variables are not read automatically. |
| Vane to proxy (optional) | HTTP/1.1 forward proxy or `CONNECT` | Outbound access to the configured proxy. The destination protocol inside a `CONNECT` tunnel can be HTTP/1.1, HTTP/2 over TLS, or h2c. |
| Target to OAST listener (optional) | DNS (UDP) and HTTP (TCP) | For remote targets, the target must be able to resolve the configured zone and reach the listener through `advertised_host`. Loopback defaults are intended for local tests only. |
| MCP client to Vane | Stdio JSON-RPC | The client process launches `vane mcp` locally and exchanges newline-delimited JSON-RPC messages over standard input and output. |
| Vane to local files | Filesystem | Read access for presets, rules, specs, templates, checks, and certificates; write access to the report directory and SQLite store location. |

### Platform and runtime requirements

- **Supported platform:** Linux x86_64.
- **Prebuilt binary:** Linux x86_64 with glibc 2.34 or later.
- **Build from source:** Rust 1.88 or later with Cargo.
- **Container:** The provided Dockerfile builds a slim Debian-based runtime image
  containing the `vane` binary and CA certificates.
- **Local demos:** Python 3 is needed only to run the optional local
  demonstration targets under `examples/`.
- **No external database or daemon:** SQLite storage is embedded in the
  executable and used only when `--store` is supplied.

---

## Operational data flow

A scan follows a consistent sequence. Understanding the order helps explain how
configuration options interact and how artifacts are produced.

### 1. Command initialization

Vane loads built-in presets, parses the command-line arguments, and resolves
the selected configuration. When running interactively, a terminal banner may
be printed to standard error; banner behavior can be controlled with
`--no-banner` and `--color`. Standard output remains available for command
results and machine-readable output, and MCP mode keeps standard output
reserved for protocol traffic.

### 2. Pre-flight validation

Before sending network traffic, Vane validates settings that could make a scan
ambiguous or unsafe:

- Preset identifier or custom TOML file syntax.
- TLS certificate, key, CA bundle, and version settings.
- HTTP/2 and h2c compatibility.
- Proxy URL format and `no_proxy` entries.
- Rewrite rule files and regular expressions.
- OpenAPI/Swagger file parsing and operation extraction.
- Custom YAML checks and Nuclei templates.
- `--fail-on` severity value.
- Store access and `--resume` eligibility.

Errors at this stage stop the command before target traffic begins.

### 3. Discovery

Discovery begins with the start URL. If a session is enabled, Vane signs in
before crawling so authenticated navigation can be discovered. If an
OpenAPI/Swagger description is supplied, Vane converts operations into seed
requests at depth zero. Crawled pages, API seed requests, robots/sitemap
references, and same-origin links are then fetched within configured limits.

All requests pass through the same transport layer, so TLS controls, HTTP
version selection, proxies, rewrite rules, cookies, rate limits, timeouts, and
redirect policy apply consistently.

### 4. Passive assessment

Passive checks inspect the requests and responses observed during discovery and
login. They do not create new attack traffic. Findings are anchored to the
affected URL and include rule metadata, evidence exchanges, severity, and
confidence.

### 5. Active assessment

For profiles that enable active phases, Vane derives insertion points from
eligible requests and runs selected checks according to phase and scope:

- **Host-scope checks** run once per discovered scheme, host, and port.
- **Request-scope checks** evaluate each page or request.
- **Insertion-point-scope checks** evaluate derived input positions.

When OAST is enabled and a selected check requires callbacks, Vane starts the
listener, supplies unique callback addresses to the check, and correlates DNS
or HTTP interactions with the originating finding. Late callbacks that arrive
after an in-check wait window are still incorporated before consolidation.

### 6. Consolidation and reporting

Findings that refer to the same rule, URL, and parameter are consolidated with
their evidence and callback details. Vane writes:

- `<out>.html` — a self-contained HTML report with inline evidence.
- `<out>.json` — structured findings for automation and dashboards.
- `<out>.sarif` — SARIF 2.1.0 results for code-scanning platforms.

If `--fail-on` is provided, Vane evaluates the consolidated findings after the
reports are written and exits with code `2` when any finding meets or exceeds
the threshold.

### 7. Store recording and resume

With `--store <path>`, the run is recorded in SQLite with finding metadata,
evidence, archived crawl pages, and phase checkpoints. Subsequent completed
runs for the same target produce a delta containing new, persisting, and
resolved findings. If a store-backed scan is interrupted, `--resume` continues
the target's unfinished run and skips the crawl, the passive stage, and the
checks of the active audit that had finished.

---

## Configuration model

Vane configuration is layered. Understanding the precedence rules helps you
create predictable custom presets and avoid duplicating settings.

### Configuration sources and precedence

1. **Built-in defaults.** Every key has a default value equivalent to the
   standard `light` profile behavior unless noted in the reference tables below.
2. **Selected preset.** Each command resolves a built-in preset ID or a custom
   TOML preset file. If no preset is specified, `light` is used.
3. **Command-line options.** Flags such as `--tls-min`, `--http1`, `--proxy`,
   `--rewrite`, `--openapi`, `--store`, `--fail-on`, `--checks`, and
   `--nuclei-templates` override the corresponding configuration for that
   invocation.
4. **Per-call MCP arguments.** In MCP mode, individual tool calls may supply a
   different preset or override OAST enablement for a task.

### Built-in presets versus custom preset files

- **Built-in presets** are named, validated profiles maintained with Vane. Use
  `vane presets` to list them and `vane phases <id>` to view enabled phases and
  summary settings.
- **Custom presets** are TOML files passed by path to `--preset` (or the MCP
  `preset` argument). They are evaluated as a complete configuration: any key
  you omit takes its built-in default. Custom preset files do not inherit from
  another named preset. To start from a built-in profile, copy the relevant
  settings shown in this guide and adjust them.
- Built-in preset names are matched case-insensitively. A value that contains a
  path separator, ends in `.toml`, or resolves to an existing file is treated as
  a custom preset path.

### TOML conventions used in this guide

- Sections are declared with `[section]` headers, such as `[execution]`.
- Dotted keys can be used for nested maps or tables. Repeated tables use
  `[[rewrite.rules]]`.
- Durations use inline tables with `secs` and `nanos`, for example:

  ```toml
  request_timeout = { secs = 20, nanos = 0 }
  ```

- Optional values are omitted when not needed. Booleans are lowercase `true`
  and `false`.
- File paths in configuration are resolved by the running process. Use absolute
  paths in CI jobs and shared profiles to avoid working-directory ambiguity.
- Use double-quoted TOML strings when a replacement value contains escapes such
  as `\r\n`. Single-quoted strings preserve backslashes literally.

### Configuration sections

| Section | Controls |
|---|---|
| `[selection]` | Which assessment tiers and phase groups are enabled. |
| `[execution]` | Request pacing, timeouts, redirects, crawl limits, and concurrency. |
| `[insertion_points]` | Which input locations are tested and how deeply structured values are explored. |
| `[failure_budget]` | When repeated probe failures cause Vane to skip an input position or mark an item failed. |
| `[oast]` | Out-of-band listener behavior, bind addresses, zone, and advertised host. |
| `[session]` | Login flow, form fields, one-time codes, pre-seeded cookies, and re-authentication. |
| `[access_control]` | A second account, to test whether it can read or change what belongs to the first one. |
| `[browser]` | Optional discovery and DOM XSS testing with an installed browser. |
| `[tls]` | Certificate verification, custom CA files, client certificates, and TLS version bounds. |
| `[http]` | HTTP/2 over TLS and cleartext h2c behavior. |
| `[proxy]` | Upstream HTTP proxy URL and bypass list. |
| `[rewrite]` | Ordered request and response match/replace rules. |
| `[api]` | API descriptions and recorded requests used as seeds. |

---

## Complete configuration reference

The tables below describe every user-configurable setting in the current
release. Defaults reflect the standard `light` profile unless a preset
explicitly changes them.

### `selection`

Controls which assessment phases run. These flags are mutually compatible: each
higher tier builds on the lower tiers.

| Key | Type | Default | Description |
|---|---|---|---|
| `passive` | Boolean | `true` | Enables the JavaScript analysis stage (`S1`). Passive checks (`P1`, `P2`) run whenever any tier is enabled. |
| `light_active` | Boolean | `true` | Enables light active phases (`A1`, `A2`). |
| `medium_active` | Boolean | `false` | Enables medium active phases (`A3`, `A4`) and second-order stages (`S2`, `S3`). Requires OAST for blind checks. |
| `intrusive_active` | Boolean | `false` | Enables intrusive framing checks (`A5`). Only use with explicit authorization. |

> **Note:** The optional `selection.selected_issues` list is reserved for future
> fine-grained rule selection and does not change phase selection in the current
> preview.

Built-in preset mappings:

| Preset | `passive` | `light_active` | `medium_active` | `intrusive_active` |
|---|---:|---:|---:|---:|
| `passive` | `true` | `false` | `false` | `false` |
| `light` | `true` | `true` | `false` | `false` |
| `medium` | `true` | `true` | `true` | `false` |
| `intrusive` | `true` | `true` | `true` | `true` |
| `ci` | `true` | `true` | `false` | `false` |
| `deep` | `true` | `true` | `true` | `true` |

### `execution`

Controls crawl limits, request pacing, timeouts, concurrency, and redirect
handling.

| Key | Type | Default | Description |
|---|---|---|---|
| `speed` | `fast` \| `normal` \| `slow` | `fast` | Scan pace; sets the four limits below unless they are configured explicitly. |
| `parallelism` | Integer | `40` | Checks worked on at once. |
| `max_requests_per_second` | Float | none | Global request rate cap. Unset or `0` means no cap. |
| `per_host_concurrency` | Integer | `40` | Upper bound on requests in flight per server. The effective limit drops automatically on `429`, `503`, timeouts, and connection failures, and recovers afterwards. |
| `request_timeout` | Duration table | `{ secs = 20, nanos = 0 }` | Per-request timeout. |
| `crawl_max_depth` | Integer | `5` | Maximum link-following depth from the start URL. API seed requests are depth `0`. |
| `crawl_max_pages` | Integer | `300` | Maximum number of distinct pages or API operations fetched in one scan. What the browser loads by itself does not count. The scan says so when the limit is reached. |
| `crawl_time_limit` | Duration table | `{ secs = 600, nanos = 0 }` | Maximum wall-clock time allowed for crawling before discovery stops. |
| `javascript_analysis` | Boolean | `true` | Enables the JavaScript analysis stage (`S1`) when `selection.passive` is also `true`. |
| `redirect` | String | `"follow"` | Scan redirect behavior: `"follow"`, `"never"`, or `"auditonlyfirst"`. Active probe traffic uses first-response auditing regardless of this setting. |

> **Tip:** Built-in `ci` and `deep` presets override crawl bounds and pacing
> for their intended use cases. For example, `ci` caps crawl depth at `2`,
> pages at `25`, while `deep` allows depth
> `10` and `500` pages with OAST enabled.

> **Note:** `execution.speed`, `execution.accuracy`,
> `execution.skip_ineffective_checks`, and `insertion_points.quick_kinds` are
> accepted in preset files but do not change scan behavior in the current
> release. Use the keys in the tables above to tune a scan.

### `insertion_points`

Controls which request locations active checks test and whether advanced
derivation is enabled.

| Key | Type | Default | Description |
|---|---|---|---|
| `max_per_request` | Integer | `120` | Maximum insertion points derived from a single request. Increase carefully; higher values increase scan time and traffic. |
| `kinds` | String array | `["param_url", "param_body", "param_cookie", "param_json", "header", "entire_body", "url_path_filename"]` | Input location kinds eligible for active testing. |
| `use_nested` | Boolean | `false` | Enables recursive discovery of structured input inside values, such as forwarded URLs, form-encoded strings, and JSON fields. |
| `use_location_swapping` | Boolean | `false` | Tests known query/body/cookie parameters in alternate request locations. |
| `nested_depth` | Integer | `2` | Maximum nesting depth explored when `use_nested` is enabled. |
| `skip_parameters` | String array | `[]` | Parameter names to exclude from active testing. Matching is case-insensitive and also applies to nested suffixes. |

Supported input kind names:

| Kind | Input location |
|---|---|
| `param_url` | URL query parameter value. |
| `param_body` | Field in an `application/x-www-form-urlencoded` request body. |
| `param_cookie` | Cookie value in the `Cookie` header. |
| `param_json` | Top-level string field in a JSON request body. |
| `header` | Eligible request headers. |
| `entire_body` | Complete request body. |
| `url_path_filename` | Final segment of the URL path, often used for traversal testing. |

> **Important:** The `medium`, `intrusive`, and `deep` presets enable
> `use_nested` and `use_location_swapping` and may increase request volume
> substantially. Confirm rate limits and authorization before enabling them
> against shared environments.

### `failure_budget`

Prevents repeated transport or probe failures from stalling a scan.

| Key | Type | Default | Description |
|---|---|---|---|
| `skip_insertion_point_after` | Integer | `2` | Number of consecutive check failures before Vane skips the current insertion point. |
| `fail_item_after` | Integer | `2` | Number of abandoned insertion points before the current audit item is marked failed. A successful request resets the failure streak. |

### `oast`

Configures the built-in DNS and HTTP listener used by blind checks and
Nuclei `interactsh` placeholders.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | Boolean | `false` | Starts the listener when a selected check requires callbacks. `medium`, `intrusive`, and `deep` enable this; `light`, `passive`, and `ci` leave it off. |
| `zone` | String | `"oast.vane.test"` | Base domain suffix used for generated callback hostnames. |
| `advertised_host` | String or omitted | Not set | Public `host:port` or hostname that the target can reach. When omitted or empty, loopback callback URLs are generated with the payload ID in the URL path. |
| `wait_ms` | Integer | `1200` | Time in milliseconds an in-flight check waits for callbacks before returning. Late callbacks are correlated before scan consolidation. |
| `dns_bind` | String | `"127.0.0.1:0"` | Local address and port for the UDP DNS listener. Port `0` selects an available ephemeral port. |
| `http_bind` | String | `"127.0.0.1:0"` | Local address and port for the TCP HTTP listener. Port `0` selects an available ephemeral port. |

### `session`

Configures optional authenticated scanning.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | Boolean | `false` | Enables login before crawling. Has no effect unless `login_url` is set. |
| `login_url` | String | Not set | URL of the login endpoint. If it is missing or not a valid URL, the scan continues without authentication and the session summary reports that no login is configured. |
| `login_method` | String | `"POST"` | Login request method: `"POST"` (form body) or `"GET"` (query string). |
| `username_field` | String | `"username"` | Form field name used for the username. |
| `password_field` | String | `"password"` | Form field name used for the password. |
| `username` | String | Not set | Credential value for the test account. |
| `password` | String | Not set | Credential value for the test account. |
| `extra_fields` | Table of strings | Empty | Additional form fields sent during login, such as CSRF tokens or tenant identifiers. |
| `cookies` | Table of strings | Empty | Pre-seeded cookies (`name = "value"`) applied to outgoing requests before the first request. |
| `success_status` | Integer | Not set | Optional expected HTTP status for a successful login. |
| `success_indicator` | String | Not set | Optional body substring that confirms login succeeded. |
| `reauth` | Boolean | `true` | Re-authenticate once and retry when a response returns `401`/`403` or redirects to the login URL. |
| `totp_secret` | String | Not set | Shared secret of an authenticator app (base32). `{totp}` in a field value becomes the current code. |
| `totp_digits` / `totp_period_secs` | Integer | `6` / `30` | Length and lifetime of the codes. |
| `steps` | List of tables | Empty | Further requests that complete the login. See [Logins with several steps](07-sessions.md#logins-with-several-steps). |

### `access_control`

A second account. Setting a user name, a cookie, or a header turns the test on.
See [Testing access control with two accounts](07-sessions.md#testing-access-control-with-two-accounts).

| Key | Type | Default | Description |
|---|---|---|---|
| `username` / `password` | String | Not set | Logs in the way `[session]` describes. |
| `totp_secret` | String | Not set | Authenticator secret of the second account. |
| `cookies` | Table of strings | Empty | Session cookies of the second account, instead of a login. |
| `headers` | Table of strings | Empty | Headers that identify the second account, such as `Authorization`. |
| `max_pages` | Integer | `200` | Pages of the first account tested at most. |
| `test_changes` | Boolean | `false` | Also test whether the second account can change records of the first one. Values are overwritten and then written back. |

### `browser`

Off by default, because a browser needs far more memory than the rest of a
scan. `vane scan --browser` turns it on. See
[Browser mode](05-active-audit.md#browser-mode).

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | Boolean | `false` | Opens pages in a browser after the crawl. |
| `path` | Path | Not set | Browser executable. By default the first installed Chrome or Chromium is used. |
| `max_pages` | Integer | `30` | Pages opened at most. |
| `tabs` | Integer | `2` | Pages open at the same time. |
| `page_timeout_ms` | Integer | `10000` | Longest time spent waiting for one page to settle. |
| `memory_limit_mb` | Integer | `1500` | The browser is closed when it uses more, and the scan goes on without it (Linux). `0` means no limit. |
| `allow_hosts` | List of strings | Empty | Other hosts that pages may load scripts and data from, such as a CDN. The browser contacts these directly. |
| `local_storage` | Table of strings | Empty | Local storage entries set before pages run. `{token}` stands for the token captured at login. |

### `tls`

Configures HTTPS client trust and client authentication.

| Key | Type | Default | Description |
|---|---|---|---|
| `insecure` | Boolean | `false` | Disables server certificate and hostname verification. Intended only for isolated lab targets. |
| `ca_file` | Path or omitted | Not set | PEM file containing one or more additional trusted CA certificates. |
| `client_cert` | Path or omitted | Not set | PEM client certificate chain for mutual TLS. Requires `client_key`. |
| `client_key` | Path or omitted | Not set | PEM client private key (PKCS#8, PKCS#1, or SEC1). Requires `client_cert`. |
| `min_version` | String | Not set (`1.2`) | Minimum accepted TLS version: `"1.2"` or `"1.3"`. Alternative spellings such as `tls1.2` are accepted on the CLI. |
| `max_version` | String | Not set (`1.3`) | Maximum accepted TLS version: `"1.2"` or `"1.3"`. |

### `http`

Controls protocol negotiation for HTTP targets.

| Key | Type | Default | Description |
|---|---|---|---|
| `http2` | Boolean | `true` | Offers HTTP/2 over TLS via ALPN with HTTP/1.1 fallback. The `--http1` command-line flag disables both this and h2c. |
| `h2c` | Boolean | `false` | Uses cleartext HTTP/2 prior knowledge for `http://` targets. Requires `http2 = true`. |

### `proxy`

Routes HTTP/HTTPS traffic through one upstream HTTP proxy.

| Key | Type | Default | Description |
|---|---|---|---|
| `url` | String or omitted | Not set | Proxy URL in the form `http://[user:pass@]host[:port]`. A scheme-less `host:port` is treated as HTTP. Proxying is disabled when omitted. |
| `no_proxy` | String array | `[]` | Destinations that connect directly: bare domains (including subdomains), leading-dot domains, IP addresses, CIDR networks, or `*`. |

### `rewrite`

Applies ordered match/replace rules to requests and responses.

```toml
[[rewrite.rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Assessment-Job: nightly"
regex = true
enabled = true
```

| Rule key | Type | Default | Description |
|---|---|---|---|
| `direction` | String | `"request"` | Target message: `"request"` or `"response"`. |
| `part` | String | `"all"` | Region to rewrite: `"headers"`, `"body"`, or `"all"`. |
| `pattern` | String | Required | Regular expression (default) or literal byte substring when `regex = false`. Empty patterns are rejected. |
| `replacement` | String | `""` | Replacement text. An empty replacement removes the match. Regex mode expands captures such as `$1` and `${name}`. |
| `regex` | Boolean | `true` | When `false`, uses literal non-overlapping substring replacement without capture expansion. |
| `enabled` | Boolean | `true` | When `false`, the rule is ignored, including pattern validation. |

`match` and `replace` are accepted aliases for `pattern` and `replacement` in
TOML, but `pattern` and `replacement` are the recommended keys. See the
[Rewrite Rules Guide](21-rewrite.md) for ordering, wire-behavior, and examples.

### `api`

Files whose operations become seed requests. See
[OpenAPI and Swagger API Scanning](22-openapi.md).

| Key | Type | Default | Description |
|---|---|---|---|
| `openapi` | Path or omitted | Not set | Path to an OpenAPI 3.x or Swagger 2.0 file in JSON or YAML. The CLI equivalent is `--openapi <path>` on `scan`. |
| `postman` | Path or omitted | Not set | Postman collection, format 2.0 or 2.1 (`--postman`). |
| `har` | Path or omitted | Not set | HAR file with recorded traffic (`--har`). |
| `wsdl` | Path or omitted | Not set | WSDL 1.1 file of a SOAP service (`--wsdl`). |
| `graphql_schema` | Path or omitted | Not set | GraphQL schema as text, or a saved introspection answer (`--graphql-schema`). |
| `graphql_url` | URL or omitted | `/graphql` | Address of the GraphQL service for `graphql_schema` (`--graphql-url`). |

### Environment variables

| Variable | Effect |
|---|---|
| `NO_COLOR` | When `color` mode is `auto`, disables ANSI colour in the terminal banner. The plain monochrome banner is still printed when standard error is a terminal. |
| `TERM=dumb` | When `color` mode is `auto`, disables ANSI colour in the terminal banner. |

Vane does not infer proxy settings from `HTTP_PROXY`, `HTTPS_PROXY`, or
`NO_PROXY`. Configure proxy behavior explicitly with `[proxy]` or `--proxy` and
`--no-proxy`.

---

## Example custom preset

The following example shows a moderately customized profile. It enables the
medium tier with OAST, bounds crawling and request pacing, reduces active input
testing on a form-heavy application, and applies a request header rewrite.

```toml
# assessment-profile.toml
# A custom medium-depth profile for an authenticated staging application.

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
skip_parameters = ["csrf_token", "search_preview"]

[failure_budget]
skip_insertion_point_after = 2
fail_item_after = 2

[oast]
enabled = true
zone = "oast.vane.test"
# For remote targets, configure an address the target can reach:
# advertised_host = "198.51.100.10:8080"
wait_ms = 1500
dns_bind = "127.0.0.1:0"
http_bind = "127.0.0.1:0"

# Enable authenticated scanning by uncommenting and supplying test credentials.
# [session]
# enabled = true
# login_url = "https://staging.example.test/login"
# login_method = "POST"
# username = "assessment-user"
# password = "use-a-secret-manager-or-protected-file"
# success_indicator = "Dashboard"
# reauth = true
#
# [session.extra_fields]
# csrf = "static-csrf-token-if-required"

# Optional transport controls.
# [tls]
# ca_file = "/etc/vane/certs/staging-root.pem"
# min_version = "1.2"
# max_version = "1.3"

[http]
http2 = true
h2c = false

# [proxy]
# url = "http://proxy.example.test:8080"
# no_proxy = ["localhost", "127.0.0.1", ".internal.test"]

[[rewrite.rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Assessment-Job: staging-weekly"
regex = true
enabled = true

# Optional API seeding.
# [api]
# openapi = "/etc/vane/specs/staging-openapi.yaml"
```

Validate the profile and inspect its enabled phases before running a scan:

```sh
vane phases ./assessment-profile.toml
```

Then scan the target:

```sh
vane scan https://staging.example.test/ \
  --preset ./assessment-profile.toml \
  --out reports/staging-weekly \
  --fail-on high
```

If you need to override a transport or input option for one run, add the
corresponding CLI flag—for example, `--http1`, `--proxy`, `--rewrite`, or
`--openapi`.

---

## Configuration validation and failure behavior

Vane validates configuration before sending target traffic. The following
conditions produce a clear error and stop the run:

| Area | Conditions rejected before network activity |
|---|---|
| **Presets** | Empty preset name, unknown built-in ID, missing or malformed TOML, invalid value types. |
| **TLS** | Missing or empty CA file, missing certificate or key file, half-specified client authentication (only cert or only key), invalid certificate/key material, unknown TLS versions, or a minimum version higher than the maximum version. |
| **HTTP** | `h2c = true` with `http2 = false`. (`--http1` combined with `--h2c` is rejected as a command-line usage error.) |
| **Proxy** | Empty URL, unsupported proxy scheme (only `http://` is supported), missing host, port `0`, or any path other than `/`, query, or fragment. Userinfo is not echoed in validation errors. |
| **Rewrite rules** | Missing or unparseable rule file, rule file containing no rules, empty patterns, invalid regular expression syntax. |
| **OpenAPI/Swagger** | Missing file, invalid JSON/YAML, unsupported version, missing `paths`, empty operation set, unresolved or external `$ref`, malformed server/path template. |
| **Custom checks / Nuclei templates** | Invalid YAML, duplicate check or template IDs, unsupported DSL fields, unknown placeholders or matcher functions, invalid phases. Explicit bad files fail; unsupported template files inside directories are skipped with a warning that names the file and reason. |
| **Policy / store** | Invalid `--fail-on` severity, `--resume` without `--store`, or a store path that cannot be opened. |

---

## Outputs, exit codes, and terminal behavior

### Report outputs

`vane scan --out <base>` writes three files into the directory of `<base>`:

| File | Content |
|---|---|
| `<base>.html` | Self-contained human-readable report with findings, inline evidence, remediation guidance, and OAST details. |
| `<base>.json` | Structured report containing `target`, `finding_count`, and `findings` with rule ID, name, severity, confidence, URL, parameter, detail, CWE list, evidence count, OAST count, and callback rows. |
| `<base>.sarif` | SARIF 2.1.0 log with deduplicated rules, result levels, locations, properties, and partial fingerprints for cross-run tracking. |

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Command completed successfully and, if `--fail-on` was used, no finding met the configured severity threshold. |
| `1` | Configuration, validation, runtime, network, file, or store error prevented successful completion. |
| `2` | Policy failure: a scan completed and reports were written, but at least one finding met or exceeded the `--fail-on` threshold. Also returned for command-line usage errors (unknown flag, missing value, conflicting flags). |

Because exit code `2` is shared, a pipeline should not treat it as a policy
failure on its own. Confirm that the output contains a `policy: failing`
message, or that the report files were written, before reporting it as findings
over the threshold.

### Standard output and standard error

- **Standard output** carries normal command results: scan summaries, finding
  lists, table output, JSON output for commands that support `--json`, and
  report paths. In `vane mcp` mode, standard output is reserved exclusively for
  MCP JSON-RPC traffic.
- **Standard error** carries progress messages, warnings, errors, banner
  output, and diagnostic context. Non-terminal standard error suppresses the
  banner so redirected output and pipeline logs remain clean.
- **Terminal banner** can be disabled with `--no-banner`. Set `--color never`
  or `NO_COLOR` to force monochrome output; set `--color always` to force
  ANSI true-colour output when you intentionally pipe the banner to another
  terminal-capable consumer. In `auto` mode, colour is used only when standard
  error is a terminal, `NO_COLOR` is unset, and `TERM` is not `dumb`.

---

## Deployment best practices

- **Define authorization and scope first.** Vane crawls same-origin content from
  the start URL. Choose a start URL that is within your authorized scope and
  configure credentials, proxies, and headers to match your rules of
  engagement.
- **Use presets for repeatability.** Store curated TOML profiles alongside your
  assessment runbooks or pipeline definitions. Avoid relying on interactive
  overrides for scheduled jobs.
- **Start with lower tiers.** Use `passive` or `ci` for broad routine coverage,
  then promote specific targets to `light`, `medium`, or authorized
  `intrusive`/`deep` runs as confidence grows.
- **Control request rates.** Set `max_requests_per_second` and
  `per_host_concurrency` conservatively for production-like environments.
- **Keep OAST reachable and isolated.** For remote targets, configure
  `advertised_host` and ensure DNS for the callback zone points to the listener.
  Do not expose the listener to untrusted networks.
- **Protect credentials and sensitive files.** Session credentials, proxy
  credentials, and client private keys should live in protected files or secret
  management systems and never be committed to source control.
- **Use absolute paths in CI.** Reference presets, rewrite files, OpenAPI specs,
  CA bundles, and report outputs with paths that are explicit in the runner
  working directory or mounted volume.
- **Retain reports and stores as artifacts.** Upload HTML/JSON/SARIF files even
  when `--fail-on` fails the job; the reports are written before the policy exit
  code is returned.
- **Back up and monitor store files.** The `--store` database grows with run
  history and archived evidence. Treat it as sensitive assessment data and plan
  retention, backups, and access controls accordingly.

---

## Troubleshooting configuration and deployment

| Symptom | Likely cause | Resolution |
|---|---|---|
| `invalid preset` / parsing error | Unknown preset ID, typo in TOML, invalid value type, or wrong duration format. | Run `vane phases <file>` to validate the preset. Use duration tables such as `{ secs = 20, nanos = 0 }`, not quoted strings. |
| Unknown or invalid TLS option | Missing certificate/key pair, invalid CA bundle, unsupported version string, or inverted min/max bounds. | Verify both `--client-cert` and `--client-key` are provided together, check file paths, and use `1.2` or `1.3`. |
| `http.h2c requires http.http2 = true` | A preset disabled HTTP/2 while enabling h2c. | Set `http2 = true` or remove `h2c = true`. Do not combine `--http1` with `--h2c`. |
| Invalid proxy URL | Unsupported scheme such as `https://` or `socks5://`, missing host, port `0`, or a URL path/query/fragment. | Use `http://[user:pass@]host[:port]`. See the [HTTP Proxy Guide](20-proxy.md). |
| Rewrite rules fail to load | Missing file, malformed TOML, empty rule list, or an invalid regex. | Check the file has at least one `[[rules]]` entry and validate regex syntax. Disabled rules are skipped. |
| OpenAPI file rejected | Unsupported spec version, invalid JSON/YAML, external `$ref`, or no operations. | Confirm the document declares OpenAPI 3.x or Swagger 2.0, has `paths`, and uses local `$ref` values. |
| No banner in captured output | Standard error is not a terminal, or `--no-banner` was used. | This is expected for clean logs and pipelines. Use `--no-banner` explicitly if desired. |
| Colored banner not displayed | `NO_COLOR`, `TERM=dumb`, `--color never`, or non-terminal stderr. | Check environment variables and terminal settings. Use `--color always` only when the destination supports ANSI escapes. |
| CI job exits `2` unexpectedly | `--fail-on` threshold was met by one or more findings. | Review the HTML/JSON/SARIF reports; raise the threshold or remediate findings as appropriate for the pipeline policy. |
| `--resume requires --store <path>` | Resume was requested without a persistent store. | Supply the same `--store` path used for the interrupted run. |
| Report files not created | Output directory is missing/unwritable or validation failed before reporting. | Create the output directory, check permissions, and review standard error for pre-flight errors. |

For broader diagnostics across crawling, authentication, transport, OAST,
custom checks, and MCP, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Related documentation

- [Vane Overview](00-overview.md)
- [Capabilities Reference](01-feature-map.md)
- [Presets and Configuration Profiles](12-presets.md)
- [CI/CD and SARIF Reporting](09-ci.md)
- [Troubleshooting Guide](23-troubleshooting.md)
