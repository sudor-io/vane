# Vane Roadmap and Support

This page describes the current release status of Vane, compatibility
expectations for the public preview, the areas planned for future development,
and how to get help or report issues.

---

## Current release status

Vane is available as an **experimental public preview** at version **0.1.0**.
The preview is suitable for evaluation, controlled assessments, and
integration prototyping. It is not yet a 1.0 release, and production rollout
decisions should account for the compatibility notes below.

### What is included

The current release provides:

- Same-origin web crawling with configurable depth, page, time, and rate
  limits.
- OpenAPI 3.x and Swagger 2.0 API description seeding.
- Passive and tiered active assessment across headers, cookies, CORS,
  credentials, CSRF, JWTs, reflected and stored XSS, SQL injection, path
  traversal, open redirects, template/expression injection, GraphQL exposure,
  backup/source disclosure, and HTTP method configuration.
- Out-of-band application security testing with a self-hosted DNS and HTTP
  callback listener and callback-confirmed blind checks.
- Authenticated sessions with form login, cookie preservation, pre-seeded
  cookies, and re-authentication.
- HTTP/1.1, HTTP/2 over TLS, optional cleartext HTTP/2 prior knowledge, TLS
  configuration controls, HTTP proxy support, and request/response rewrite
  rules.
- Native YAML custom checks, a documented Nuclei HTTP template compatibility
  subset, and a raw request fuzzer.
- Self-contained HTML, structured JSON, and SARIF 2.1.0 reports.
- SQLite-backed run history, delta scans, and checkpointed resume.
- A Model Context Protocol server over stdio for agent and automation
  integration.
- Linux x86_64 prebuilt binaries and a Docker build definition.

For details and product boundaries, see the
[Capabilities Reference](01-feature-map.md) and
[Detection Catalog](03-detection-catalog.md).

---

## Compatibility and versioning

Because Vane is in a pre-1.0 preview phase, components may evolve as the
product matures.

| Area | Preview expectation |
|---|---|
| **Command-line interface** | Commands and flags are intended to remain stable within a release line, but options may be added, renamed, or refined before 1.0. Review release notes before upgrading automation. |
| **Configuration files** | TOML sections and keys are documented and intended for reuse. New optional keys may be added; deprecated keys will be documented before removal where practical. |
| **Report formats** | HTML, JSON, and SARIF offer structured output for integration. Review JSON field expectations when upgrading between releases; SARIF output follows the 2.1.0 schema. |
| **Custom checks and Nuclei templates** | Supported DSL fields and Nuclei compatibility rules are documented. Unsupported template features are rejected or skipped with clear messages. |
| **MCP tools** | Tool names, arguments, and result fields are designed for automation clients. Clients should tolerate additional fields added in future releases. |
| **Rule identifiers** | Public rule IDs used in reports and custom checks are intended to remain stable. New rules may be added in any release. |
| **Supported platforms** | Linux x86_64 is the supported target for the current preview. Additional platforms are planned as future release work. |

> **Recommendation:** Pin the Vane version used in CI jobs and production-like
> automation. Review release notes and test preset, report, and custom-check
> behavior in a non-production pipeline before upgrading.

---

## Validation and quality priorities

Security assessment results depend on context, target behavior, and
configuration. Vane's near-term validation priorities focus on making results
easier to evaluate and compare.

### Independent validation

- Build reproducible vulnerable-lab environments covering web applications,
  APIs, and authentication flows.
- Define documented expected-findings matrices per target and scan profile.
- Measure detection coverage, false-positive behavior, duplicate consolidation,
  severity/confidence calibration, evidence completeness, request counts, and
  scan duration.
- Publish repeatable scorecards and use them as regression checks for future
  releases.
- Compare results with other tools only under matched scope, credentials, rate
  limits, and feature tiers.

### Clear product boundaries

- Maintain the documented list of supported and unsupported capability areas in
  the [Capabilities Reference](01-feature-map.md).
- Make skipped checks, disabled phases, unsupported Nuclei template features,
  and pre-flight validation errors explicit in command output.
- Continue expanding troubleshooting guidance for common setup, networking,
  authentication, and reporting issues.

> **Important:** A completed scan is not a guarantee that a target is secure or
> that every finding represents a real vulnerability. Treat results as
> decision-support evidence and validate findings manually.

---

## Planned roadmap themes

The following themes describe planned areas of investment. They are directional
priorities rather than commitments to specific delivery dates or exact feature
scope.

| Theme | Planned focus | Status |
|---|---|---|
| **Validation and benchmarking** | Vulnerable-lab test environments, reproducible scoring, coverage matrices, calibration review, and regression gates. | Planned / in progress |
| **Platform and release hardening** | Additional prebuilt platforms (including Linux ARM64, macOS, and Windows), checksums, software bill of materials, build provenance, and container usage guidance. | Planned |
| **API and application modeling** | Additional API description formats and request collections, such as Postman collections, HAR files, WSDL/SOAP, and GraphQL schemas. | Evaluating |
| **Modern application discovery** | Static JavaScript endpoint extraction, deeper API discovery from script bundles, and controlled browser-based rendering research. | Evaluating |
| **Access-control testing** | Broader authorization-differential testing for BOLA/IDOR and related access-control classes. | Evaluating |
| **Rule coverage and tuning** | Continued expansion of built-in check coverage, tuning guidance, and safer defaults for production-like environments. | Planned |
| **Reporting and operations** | Richer machine-readable progress, coverage summaries, metrics export, and broader verification/retest workflow support. | Evaluating |
| **Automation and extensibility** | Expanded MCP tooling, additional fuzzing workflows, and sandboxed extension options after the declarative check surface is established. | Evaluating |
| **Documentation and enablement** | Expanded deployment recipes, upgrade guidance, troubleshooting scenarios, and integration examples. | In progress |

### How priorities are selected

Roadmap work is prioritized by:

1. **User safety and responsible testing** — avoiding destructive behavior,
   making intrusive features explicit, and protecting credentials and evidence.
2. **Correctness and evidence quality** — ensuring findings have clear evidence
   and predictable behavior.
3. **Reproducibility** — making scans, presets, reports, and validation results
   repeatable across environments.
4. **Operational fit** — improving installation, platform coverage, CI
   integration, observability, and troubleshooting.
5. **Maintainability** — keeping configuration, extension formats, and
   documentation coherent as new capabilities are added.

---

## Support

Vane is an open-source project. Community support is provided through the
project repository and documentation on a best-effort basis. No commercial
service-level agreement is included with the public preview.

### Documentation

Start with the guide that matches your task:

| Task | Guide |
|---|---|
| Understand capabilities and product boundaries | [Capabilities Reference](01-feature-map.md) |
| Configure presets, limits, sessions, TLS, proxying, or rewrites | [Architecture and Configuration Guide](02-architecture.md) |
| Choose or create scan profiles | [Presets and Configuration Profiles](12-presets.md) |
| Diagnose errors, connectivity, and scan behavior | [Troubleshooting Guide](23-troubleshooting.md) |
| Integrate with CI/CD and SARIF consumers | [CI/CD and SARIF Reporting](09-ci.md) |
| Automate through an agent or MCP client | [MCP Server Guide](11-mcp.md) |

### Reporting an issue or requesting a feature

Use the project issue tracker for reproducible bugs, documentation gaps, and
feature requests:

- Repository: `https://github.com/sudor-io/vane`
- Include the Vane version from `vane --version`.
- Include the exact command or MCP tool call, with credentials, tokens, internal
  hostnames, and customer data removed.
- Describe the target environment and configuration at a level that lets
  someone reproduce the behavior: preset settings, transport mode (HTTP/1.1,
  HTTP/2, h2c, TLS, proxy), authentication mode, and OAST configuration.
- Include expected behavior and actual behavior.
- Attach sanitized logs or report excerpts when helpful. Do not upload
  unredacted reports containing session cookies, secrets, or sensitive response
  bodies.

### Reporting a security vulnerability in Vane

Do not open a public issue for a security vulnerability affecting Vane itself.
Follow the disclosure process in [SECURITY.md](../SECURITY.md). Include a clear
description of the affected component, reproduction steps, potential impact,
and any suggested mitigation.

### Feature requests

Feature requests are most useful when they describe:

- The assessment workflow you are trying to support.
- The target protocol, framework, or environment involved.
- The output or integration you need from Vane.
- Whether the request fits an existing planned roadmap theme or introduces a
  new capability area.

---

## Preview limitations

Before deploying Vane in a new workflow, review the full product boundaries in
the [Capabilities Reference](01-feature-map.md). In summary, the current
preview does not include:

- A graphical user interface.
- Mobile app testing or network-layer vulnerability scanning.
- Exploit generation or automated exploitation.
- Distributed scan queues or multi-node orchestration.
- Headless browser rendering or automatic JavaScript endpoint extraction.
- Postman/HAR/WSDL/SOAP/GraphQL schema import.
- Full BOLA/IDOR authorization-differential automation.
- HTTP/3/QUIC, SOCKS proxies, or environment-variable proxy auto-discovery.
- Prometheus metrics export or built-in ticketing integrations.

---

## Related documentation

- [Vane Overview](00-overview.md)
- [Capabilities Reference](01-feature-map.md)
- [Troubleshooting Guide](23-troubleshooting.md)
- [Security policy](../SECURITY.md)
- [Changelog](../CHANGELOG.md)
