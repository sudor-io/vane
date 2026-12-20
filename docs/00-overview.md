# Vane Overview

Vane is an open-source web application security assessment tool for authorized
security testing. It helps security teams, penetration testers, and DevSecOps
engineers discover web application and API attack surface, evaluate common
security weaknesses, confirm blind vulnerabilities through out-of-band
callbacks, and deliver consistent reports for manual review or CI/CD pipelines.

Vane provides a single command-line interface for crawling, passive and active
testing, authenticated sessions, API description seeding, fuzzing, and
reporting. It also includes a Model Context Protocol (MCP) server so AI agents
and automation platforms can run scans and query findings through a standard
stdio interface.

> **Responsible use:** Use Vane only against systems you own or have explicit
> written authorization to test. Some capabilities—including active probing,
> timing-based checks, out-of-band callbacks, and intrusive framing checks—send
> non-standard or potentially disruptive traffic. Enable them only where your
> rules of engagement permit.

---

## Who this documentation is for

This documentation is written for:

- **Security engineers and penetration testers** who need repeatable web and
  API assessment workflows.
- **Application security teams** evaluating weaknesses across authenticated
  applications and modern HTTP/HTTPS services.
- **DevSecOps and platform teams** integrating security checks into CI/CD
  pipelines with machine-readable reports and policy gates.
- **Automation and AI platform teams** integrating Vane through the MCP stdio
  server.
- **Technical reviewers** who need to understand configuration options,
  supported protocols, and operational requirements before deployment.

No source-code knowledge is required to use Vane. Each guide in this
documentation set focuses on installation-adjacent setup, configuration,
day-to-day usage, expected output, best practices, and troubleshooting.

---

## What Vane helps you do

### Discover web applications and APIs

- Crawl same-origin HTML sites using links, `robots.txt`, and sitemap discovery.
- Respect configurable depth, page-count, and time limits.
- Import OpenAPI 3.x and Swagger 2.0 descriptions (JSON or YAML) so unlinked API
  operations become scan targets.
- Replay raw HTTP requests with `vane send` and fuzz insertion positions with
  `vane fuzz`.

### Test authenticated applications

- Sign in once with a username/password form flow before crawling.
- Keep session cookies across crawling, passive checks, active probes, and
  fuzzing.
- Re-authenticate automatically when a session expires.
- Start from pre-seeded cookies for environments where a form login is not
  practical.

### Run passive and active assessments

- Review response headers, cookies, content security policy, CORS behavior,
  caching, framing protection, transport usage, and information exposure.
- Test inputs across URL parameters, form bodies, cookies, JSON fields, headers,
  full request bodies, and path filenames.
- Apply tiered scan profiles so quick CI checks, standard assessments, deeper
  audits, and intrusive testing are deliberate choices.
- Verify evaluation-based issues through response evidence and confidence
  levels rather than reflection alone.

### Confirm blind vulnerabilities with OAST

- Use the built-in DNS and HTTP out-of-band listener to detect server-side
  request forgery, blind XML external entity processing, command injection,
  JNDI lookups, Java expression injection, template/SSI execution, and
  language-specific code injection.
- Attach callback metadata to findings and reports for clear evidence.
- Generate and inspect callback payloads through the MCP interface for manual
  testing workflows.

### Control modern HTTP transports

- Scan HTTP/1.1 and HTTP/2 over TLS, with optional cleartext HTTP/2 prior
  knowledge (`h2c`).
- Connect to private or lab environments using custom CA bundles, mutual TLS,
  TLS version bounds, or explicit lab-only insecure mode.
- Route traffic through an HTTP proxy with Basic authentication and `no_proxy`
  bypass rules.
- Rewrite requests and responses with ordered match/replace rules for custom
  authentication headers, test harnesses, or environment normalization.

### Integrate with CI/CD and automation

- Produce self-contained HTML, structured JSON, and SARIF 2.1.0 reports from
  every scan.
- Gate pipeline jobs with `--fail-on` severity thresholds and a dedicated exit
  code.
- Persist runs in SQLite with `--store`, compare results across runs with delta
  reporting, and resume interrupted scans with `--resume`.
- Run Vane through the MCP stdio server to let compatible agents start scans,
  monitor progress, query findings, validate custom checks, and generate OAST
  payloads.

---

## Supported environment

| Area | Support |
|---|---|
| **Operating platform** | Linux x86_64 is the tested and officially supported platform for this release. Prebuilt Linux binaries require glibc 2.34 or later. |
| **Build from source** | Rust 1.88 or later with Cargo. Other platforms may build from source but are not officially supported in the public preview. |
| **Container deployment** | A Dockerfile is provided for building a slim runtime image containing the `vane` binary and CA certificates. |
| **Local demonstrations** | Python 3 is required to run the optional local demo targets under `examples/`. |
| **Client interfaces** | Command-line interface (`vane`), MCP over stdio (`vane mcp`), and file-based reports. A desktop or web graphical interface is not included. |
| **Configuration** | Built-in named presets and custom TOML profile files. |
| **Network targets** | HTTP and HTTPS web applications and APIs reachable from the system running Vane. |

> **Preview release:** Vane is currently an experimental public preview. The
> command-line options, configuration keys, report schemas, and MCP tool
> definitions may evolve before a 1.0 release. Validate results manually and
> pilot the tool in a controlled environment before relying on it for
> production decisions.

---

## Scan lifecycle at a glance

Every `vane scan` run follows the same high-level workflow, regardless of which
preset or transport options you choose:

1. **Load configuration.** Vane resolves the selected preset (or default
   `light` profile), applies command-line overrides, validates transport and
   extension settings, and checks local files such as TLS certificates, rewrite
   rules, OpenAPI descriptions, custom check YAML, or Nuclei template paths.
2. **Authenticate, if configured.** When a session profile is enabled, Vane
   signs in before discovery begins so authenticated navigation and protected
   content are reachable.
3. **Discover targets.** Vane fetches the start URL, imports API operations
   when an OpenAPI or Swagger description is provided, and follows same-origin
   links, robots-declared sitemaps, and other crawlable references within the
   configured limits.
4. **Run passive checks.** Vane inspects observed requests and responses without
   modifying them.
5. **Run active checks.** Based on the selected tier, Vane tests eligible input
   positions, authentication artifacts, host-level configuration, and optional
   second-order storage behavior. Out-of-band checks wait for DNS or HTTP
   callbacks when OAST is enabled.
6. **Correlate and consolidate findings.** Findings are associated with URLs,
   parameters, evidence exchanges, CWE metadata, confidence, and callback
   interactions. Duplicate signals for the same issue and location are merged.
7. **Write reports and apply policy.** Vane writes `<out>.html`, `<out>.json`,
   and `<out>.sarif`. If `--fail-on` is configured, the command exits with code
   `2` when any finding meets or exceeds that severity.
8. **Record history, if requested.** With `--store`, the run, evidence, crawl
   pages, and phase checkpoints are saved for delta comparison or later resume.

To review which phases a preset enables before scanning, run:

```sh
vane presets
vane phases medium
```

---

## Documentation map

The following guides cover every supported workflow and option.

| Guide | What it covers |
|---|---|
| [Capabilities Reference](01-feature-map.md) | Complete product capability map organized by workflow and supported boundaries. |
| [Architecture and Configuration Guide](02-architecture.md) | Deployment models, operational data flow, configuration precedence, and the complete TOML reference. |
| [Detection Catalog](03-detection-catalog.md) | Built-in passive and active checks, tiers, finding metadata, and rule identifiers. |
| [Roadmap and Support](04-roadmap.md) | Release status, compatibility, planned direction, support channels, and responsible disclosure. |
| [Active Scanning Guide](05-active-audit.md) | Insertion-point coverage, active tier behavior, scan tuning, evidence, and manual verification. |
| [Out-of-Band Testing Guide](06-oast.md) | DNS/HTTP listener configuration, timeout behavior, blind check coverage, and callback troubleshooting. |
| [Authenticated Scanning Guide](07-sessions.md) | Form login, cookie handling, re-authentication, session profiles, and security practices. |
| [Persistence, Resume, and Delta Scans](08-store.md) | SQLite run history, delta reports, checkpointed resume, and database operations. |
| [CI/CD and SARIF Reporting](09-ci.md) | Report artifacts, SARIF format, severity gates, exit codes, Docker usage, and pipeline recipes. |
| [Declarative Check DSL](10-dsl.md) | Complete YAML schema for custom active checks, placeholders, matchers, OAST, and validation. |
| [MCP Server Guide](11-mcp.md) | Server setup, client configuration, tool reference, task workflows, and security considerations. |
| [Presets and Configuration Profiles](12-presets.md) | Built-in profiles, selection guidance, custom TOML presets, and phase introspection. |
| [Fuzzing Guide](13-fuzz.md) | Request fuzzing positions, attacks, payload processors, matchers, output formats, and recipes. |
| [Java Expression and JNDI Testing](14-gadgets.md) | JNDI/Log4Shell-style, OGNL, and SpEL testing with OAST confirmation. |
| [HTTP Smuggling and Desync Testing](15-smuggling.md) | Intrusive framing checks, authorization requirements, interpretation, and follow-up testing. |
| [Check Coverage and Tuning Guide](16-check-corpus.md) | Detailed check behavior, coverage by preset, tuning strategy, and verification guidance. |
| [Nuclei Template Compatibility](17-nuclei.md) | Supported Nuclei HTTP template subset, matchers, extractors, OAST integration, and limits. |
| [HTTPS and TLS Configuration](18-https.md) | Certificate trust, private CAs, mutual TLS, version controls, and TLS troubleshooting. |
| [HTTP/2 and h2c Guide](19-http2.md) | ALPN negotiation, forced HTTP/1.1, cleartext HTTP/2, transport limits, and troubleshooting. |
| [HTTP Proxy Guide](20-proxy.md) | Proxy configuration, Basic authentication, `no_proxy` rules, tunneling, and error handling. |
| [Rewrite Rules Guide](21-rewrite.md) | Request/response rewrite rule syntax, ordering, examples, and behavior details. |
| [OpenAPI and Swagger API Scanning](22-openapi.md) | Importing API descriptions, operation seeding, supported schema features, and limitations. |
| [Troubleshooting Guide](23-troubleshooting.md) | Diagnostic workflow, common error patterns, exit codes, and recovery steps across all features. |

---

## Documentation conventions

- Commands assume the `vane` executable is installed and available on your
  `PATH`. If you are using a source checkout, replace `vane` with
  `./target/release/vane`.
- Example URLs use reserved domains such as `example.test` or local loopback
  addresses such as `http://127.0.0.1:18090/`. They are placeholders only.
- Configuration files use TOML. YAML examples are used for declarative checks
  and Nuclei templates.
- Values shown as `<path>`, `<url>`, `<severity>`, or `<host>` are placeholders
  you replace with values for your environment.
- The documentation uses the following callout styles:

| Callout | Meaning |
|---|---|
| **Note** | Additional context or behavior worth knowing. |
| **Important** | A requirement or consequence that can affect scan results. |
| **Warning** | A safety, security, or operational risk requiring attention. |
| **Tip** | A recommended practice that improves results or efficiency. |

---

## Key terminology

| Term | Meaning |
|---|---|
| **Target** | The starting URL and same-origin web application or API being assessed. |
| **Preset** | A named configuration profile that controls enabled phases, crawl bounds, rate limits, OAST, and related behavior. |
| **Phase** | A logical stage of assessment, such as passive checks (`P1`, `P2`) and JavaScript analysis (`S1`), active checks (`A1`–`A5`), or second-order extension stages (`S2`, `S3`). |
| **Passive check** | Evaluates observed requests and responses without sending new attack traffic. |
| **Active check** | Sends additional probes to validate a suspected issue. Active phases increase in depth and intrusiveness from `A1` to `A5`. |
| **Insertion point** | A specific input location in a request—such as a query parameter, form field, cookie, JSON value, header, body, or path segment—that can be varied during active testing. |
| **OAST** | Out-of-band application security testing. Vane provides unique DNS or HTTP callback addresses and records when a target contacts them. |
| **Finding** | A reported security observation with severity, confidence, location, evidence, guidance, and optional callback details. |
| **Evidence exchange** | The request/response pair associated with a finding, included in reports for verification. |
| **Report base path** | The value passed to `--out`. Vane appends `.html`, `.json`, and `.sarif`. |
| **MCP** | Model Context Protocol interface used by compatible agents or automation tools over stdio to control scans and query findings. |

---

## Getting started

If you are new to Vane, follow this sequence:

1. Read the [Capabilities Reference](01-feature-map.md) to understand supported
   workflows and current product boundaries.
2. Review the [Presets and Configuration Profiles](12-presets.md) guide to select
   an appropriate scan depth for your environment.
3. Use the [Authenticated Scanning Guide](07-sessions.md) if your application
   requires login.
4. Configure any transport requirements from the
   [HTTPS and TLS](18-https.md), [HTTP/2](19-http2.md), or
   [Proxy](20-proxy.md) guides.
5. Review the [CI/CD and SARIF Reporting](09-ci.md) guide if you plan to run
   scans in pipelines.
6. Keep the [Troubleshooting Guide](23-troubleshooting.md) available for
   diagnosing configuration, connectivity, and scan behavior.

---

## Related documentation

- [Capabilities Reference](01-feature-map.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Detection Catalog](03-detection-catalog.md)
- [Troubleshooting Guide](23-troubleshooting.md)

Repository-level information such as licensing, contribution guidelines,
security reporting, and third-party notices is available in the project root:
[README](../README.md), [CONTRIBUTING](../CONTRIBUTING.md),
[SECURITY](../SECURITY.md), [CODE_OF_CONDUCT](../CODE_OF_CONDUCT.md),
[CHANGELOG](../CHANGELOG.md), and
[THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES.md).
