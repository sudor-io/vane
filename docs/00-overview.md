# Vane Overview

Vane is an independent, open-source web application security assessment engine
written in Rust. It provides a library-first audit core with a command-line
interface, declarative extension points, and a Model Context Protocol (MCP)
server for automating scans and reports.

> **Project status:** Vane is an experimental public preview (v0.1.0, pre-1.0).
> The repository includes a substantial internal test suite and local fixture
> demos. Independent validation against vulnerable labs and cross-tool
> benchmarking is planned and has not yet been completed.

## Purpose

Vane helps authorized testers and security teams:

- crawl and map web applications and APIs;
- apply passive and active checks across requests, responses, and insertion
  points;
- confirm blind vulnerabilities with self-hosted out-of-band callbacks;
- test authenticated and proxied applications with shared session and transport
  controls;
- import OpenAPI/Swagger descriptions to seed unlinked API operations;
- produce machine-readable and human-readable reports suitable for CI.

Vane is designed for defensive assessment and reproducible reporting. It does
not generate exploits or attempt destructive actions.

## Scope

**In scope**

- HTTP/HTTPS crawling, API seed-request crawling, and redirect handling
- Passive response checks and active request probing
- Out-of-band application security testing (OAST)
- Authenticated sessions, cookies, and re-authentication
- Transport controls: HTTP/2, TLS, proxy chaining, and rewrite rules
- Declarative YAML checks and a subset of Nuclei HTTP templates
- Fuzzing of insertion positions
- Persistence, delta scans, checkpointed resume, and CI reports
- MCP stdio control plane

**Out of scope for v0.1.0**

- Graphical user interface
- Mobile application testing and network-layer scanning
- Exploit generation
- Distributed scan queues
- Headless browser DOM execution
- Automatic BOLA/IDOR or full access-control reasoning

## Design principles

1. **Engine as a library** — capabilities are exposed as Rust APIs first; the
   CLI and MCP server are adapters.
2. **Data-driven configuration** — checks, issue definitions, presets, and
   rules are data where practical.
3. **Selection vs. execution** — what runs (phase/tier selection) is separate
   from how it runs (speed, accuracy, throttling).
4. **Evidence-first findings** — findings carry requests, responses, OAST
   interactions, and parameter metadata for review.
5. **Deterministic core, async I/O shell** — pure derivation and decision logic
   stays separate from network and storage concerns.
6. **Cancellation and resumability** — store-backed scans use cancellation
   tokens and checkpoints.
7. **Coverage accounting** — skipped checks and phase outcomes are recorded
   rather than silently omitted.

## Supported environment

- **Language:** Rust (workspace declares `rust-version = "1.88"`; CI uses the
  stable toolchain).
- **Tested platform:** Linux x86_64. macOS and Windows builds are not currently
  tested in CI.
- **Prebuilt binary:** Linux x86_64 (glibc 2.34+) for v0.1.0.
- **Local demos:** Python 3 for fixture targets under `examples/`.
- **Container:** Dockerfile provided for building a slim runtime image.

## Documentation map

| Document | Contents |
|---|---|
| [01-feature-map.md](01-feature-map.md) | Implemented capabilities and future candidates |
| [02-architecture.md](02-architecture.md) | Current workspace architecture and data flow |
| [03-detection-catalog.md](03-detection-catalog.md) | Built-in checks, issue definitions, and detection model |
| [04-roadmap.md](04-roadmap.md) | Public roadmap and validation priorities |
| [05-active-audit.md](05-active-audit.md) | Insertion points and active audit engine |
| [06-oast.md](06-oast.md) | Out-of-band listener, payloads, and blind checks |
| [07-sessions.md](07-sessions.md) | Authenticated sessions and re-authentication |
| [08-store.md](08-store.md) | SQLite persistence, deltas, and resume |
| [09-ci.md](09-ci.md) | CI mode, SARIF, and exit gates |
| [10-dsl.md](10-dsl.md) | Declarative YAML check DSL |
| [11-mcp.md](11-mcp.md) | MCP stdio server |
| [12-presets.md](12-presets.md) | Named preset registry |
| [13-fuzz.md](13-fuzz.md) | Fuzzer engine and CLI |
| [14-gadgets.md](14-gadgets.md) | JNDI/OGNL/SpEL gadget probes |
| [15-smuggling.md](15-smuggling.md) | HTTP smuggling and client-side desync checks |
| [16-check-corpus.md](16-check-corpus.md) | Built-in check corpus details |
| [17-nuclei.md](17-nuclei.md) | Nuclei HTTP template compatibility |
| [18-https.md](18-https.md) | TLS transport and controls |
| [19-http2.md](19-http2.md) | HTTP/2 transport |
| [20-proxy.md](20-proxy.md) | HTTP proxy chaining |
| [21-rewrite.md](21-rewrite.md) | Match/replace rewrite rules |
| [22-openapi.md](22-openapi.md) | OpenAPI/Swagger API seeding |

Governance and compliance files live at the repository root:
[CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md),
[CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md), [CHANGELOG.md](../CHANGELOG.md),
and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
