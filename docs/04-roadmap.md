# Roadmap

## Current status

Vane v0.1.0 is an **experimental public preview** (pre-1.0). The current tree
contains:

- a 13-crate Rust workspace with a library-first engine;
- 60 built-in checks (24 passive + 36 active) backed by 55 issue definitions;
- crawling, authenticated sessions, stored XSS revisit, nested insertion
  points, OAST blind testing, smuggling/desync checks, and OpenAPI/Swagger API
  seeding;
- HTTP/1.1, HTTP/2 (ALPN/h2c), TLS controls, proxy chaining, rewrite rules, and
  session/cookie handling on one scoped HTTP stack;
- declarative YAML checks, a Nuclei HTTP template subset, a fuzzer engine, and
  an MCP stdio server;
- HTML, JSON, and SARIF 2.1.0 reports; SQLite persistence; delta scans;
  checkpointed resume; CI severity gating; and a Dockerfile.

The workspace test suite exercises internal fixtures and local end-to-end
scenarios. **Passing internal tests does not establish independent detection
accuracy or production readiness.** Independent validation has not been
completed yet.

## Near-term priorities

### 1. Validation and benchmark harness

- Create reproducible vulnerable-lab environments for independent testing
  (for example OWASP Benchmark, DVWA, OWASP Juice Shop, and WebGoat).
- Define a documented expected-findings matrix per target and preset.
- Add positive and negative fixture coverage for every built-in check.
- Track recall, precision/false positives, duplicates, severity/confidence
  calibration, evidence completeness, request counts, and scan time.
- Publish repeatable scorecards and run them in CI as regression gates.
- Compare against other scanners only under matching scope, credentials, rate
  limits, and feature tiers.

### 2. Release and platform hardening

- Publish reproducible prebuilt binaries for additional platforms (Linux ARM64,
  macOS Intel/ARM64, Windows) alongside Linux x86_64.
- Add checksums, software bill of materials (SBOM), and build provenance to
  release artifacts.
- Verify the Docker image and document container usage.
- Expand installation, upgrade, and troubleshooting documentation.
- Add release notes and changelog discipline for each tag.

### 3. Coverage and architecture work

- Static JavaScript endpoint extraction and API discovery from script bundles.
- Additional API description formats and request collections (Postman, HAR,
  WSDL/SOAP, GraphQL schemas).
- Expanded per-check live fixtures and mutation/fuzz testing for parsers.
- Metrics/coverage reporting and richer machine-readable progress output.
- Scripting or sandboxed check extensions after the declarative DSL surface is
  stable.
- Longer-term candidates: headless DOM analysis, distributed scan queue,
  verification/retest workflows, and broader access-control testing.

## How priorities are chosen

Changes are prioritized by user safety, correctness and evidence quality,
reproducibility, and maintainability. New scanning behavior is added only with
fixtures, tests, documentation, and a clear update to the detection catalog and
release notes.

## How to contribute

See [`CONTRIBUTING.md`](../CONTRIBUTING.md) for development setup, testing, and
pull-request expectations. Security issues should follow
[`SECURITY.md`](../SECURITY.md).
