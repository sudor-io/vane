# Changelog

All notable changes to Vane are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows
[Semantic Versioning](https://semver.org/) with pre-1.0 compatibility caveats.

## [Unreleased]

### Changed

- Documentation cleanup and public repository restructuring: removed legacy
  research exports and internal planning notes from the current tree; rewrote
  the README and documentation around Vane's own workflows; added governance,
  security, changelog, and third-party notice files.
- Release notes and repository metadata aligned with experimental preview
  status.

### Documentation

- Added contributor, security reporting, code of conduct, and changelog
  guidance.
- Documented the current check corpus, architecture, roadmap, and known
  limitations.

## [0.1.0] - 2026-12-17

Experimental public preview (pre-1.0).

### Added

- Rust workspace with 13 crates covering core domain models, HTTP transport,
  API import, crawling, auditing, checks, OAST, reporting, persistence, DSL,
  fuzzing, MCP, and CLI.
- Built-in check corpus: 60 checks (24 passive + 36 active) backed by 55 issue
  definitions.
- Crawling, authenticated sessions, cookie jar, stored XSS revisit, nested
  insertion points, and location swapping.
- Self-hosted DNS/HTTP OAST listener with blind probes for SSRF, XXE, command
  injection, JNDI/gadget expressions, SSTI/SSI, and language code-injection
  families.
- Intrusive HTTP smuggling (CL.TE/TE.CL) and client-side desync checks.
- HTTP/1.1 and HTTP/2 transport (ALPN with HTTP/1.1 fallback plus opt-in
  cleartext h2c), rustls TLS controls (custom CA, mTLS, version bounds,
  explicit lab insecure mode), upstream HTTP proxy chaining, and match/replace
  rewrite rules.
- OpenAPI 3.x and Swagger 2.0 (JSON/YAML) import that converts operations into
  scan seed requests.
- Declarative YAML check DSL, Nuclei HTTP template subset, fuzzer engine, and
  MCP stdio server.
- HTML, JSON, and SARIF 2.1.0 reports; SQLite persistence with delta scans and
  checkpointed resume; CI severity gate; Dockerfile.
- Linux x86_64 release archive and `SHA256SUMS` release asset.

### Known limitations

- Experimental pre-1.0 release; CLI and library APIs may change.
- Independent vulnerable-lab validation and cross-tool benchmarking are not
  yet completed.
- Prebuilt binaries are published only for Linux x86_64; other platforms are
  untested in CI.
- API import supports one OpenAPI/Swagger spec per scan with local `$ref`s and
  JSON or form bodies.
- No headless browser DOM analysis, scripting/WASM extension runtime,
  distributed queue, or full BOLA/IDOR automation yet.

[Unreleased]: https://github.com/sudor-io/vane/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sudor-io/vane/releases/tag/v0.1.0
