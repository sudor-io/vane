# Vane

[![CI](https://github.com/sudor-io/vane/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sudor-io/vane/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Status](https://img.shields.io/badge/status-experimental%20preview-informational)

Vane is an independent, open-source web application security assessment engine
written in Rust. It combines a library-first audit core with a command-line
interface and a Model Context Protocol (MCP) server for crawling, passive and
active testing, out-of-band detection, authenticated sessions, API description
seeding, resumable storage, and CI-ready reporting.

## Project status

**Experimental public preview — v0.1.0 (pre-1.0).**

The repository contains a 14-crate Rust workspace, 90 built-in checks (35
passive and 55 active) backed by 85 issue definitions, and a workspace test
suite with 459 tests. The CI workflow runs formatting, clippy, workspace tests,
and a release build, and builds the program on Windows.

Internal tests and local fixtures verify expected behavior in this repository;
they do **not** establish independent detection accuracy, comparative
performance, or production readiness. Independent testing against vulnerable
labs and cross-tool benchmarks is planned in [docs/04-roadmap.md](docs/04-roadmap.md).
The additions listed under *Unreleased* in [CHANGELOG.md](CHANGELOG.md) have not
yet been tried on practice applications.
The CLI, configuration schema, and library APIs may change before 1.0.

## Key capabilities

- **Crawling and sessions** — same-origin HTML/robots/sitemap crawling,
  authenticated login and re-authentication, multi-step logins with one-time
  codes, cookie jar, and seed requests from OpenAPI 3.x / Swagger 2.0, Postman
  collections, HAR files, WSDL (SOAP), and GraphQL schemas.
- **Browser mode (optional)** — `--browser` opens pages in an installed Chrome
  or Chromium to find what only scripts show, and tests for DOM-based XSS from
  the address, messages, the referrer, the window name, and storage. Its
  requests go through Vane's own scope, session, and rate limits.
- **Access control with two accounts** — pages of one account are requested as
  a second one to find records that are not checked for their owner. Optionally
  it is also tested whether the second account can change them.
- **Passive and active auditing** — 90 built-in checks covering header and
  cookie hygiene, content security policy, CORS, credentials, JWT, reflected
  and stored XSS, error/boolean/time-based SQL injection, path traversal, open
  redirects, template and expression injection, GraphQL introspection and
  suggestions, file upload, session IDs, password reset, web cache poisoning,
  WebSockets, disclosure checks, and http method configuration.
- **Out-of-band testing** — a self-hosted DNS/HTTP listener and 13 blind probes
  for SSRF, XXE, command injection, JNDI/gadget expressions, SSTI/SSI, and
  language code-injection families.
- **Framing integrity** — intrusive Host-scope HTTP smuggling (CL.TE, TE.CL,
  disguised Transfer-Encoding, CL.0, HTTP/2 downgrade) and client-side desync checks using exact raw request bytes.
- **Transport controls** — HTTP/1.1 and HTTP/2 (ALPN `h2` with HTTP/1.1
  fallback), opt-in cleartext `h2c`, rustls TLS with custom CA, mTLS, and TLS
  version bounds, upstream HTTP proxy chaining with Basic auth and `no_proxy`,
  and request/response rewrite rules.
- **Extensibility** — declarative YAML checks, a Nuclei HTTP template
  compatibility subset, a reusable fuzzer (`vane fuzz`), and an MCP stdio
  server.
- **Operations** — HTML, JSON, and SARIF 2.1.0 reports; SQLite persistence with
  delta scans and checkpointed resume; `--fail-on` CI exit gating; and a
  Dockerfile.

See [docs/01-feature-map.md](docs/01-feature-map.md) and
[docs/03-detection-catalog.md](docs/03-detection-catalog.md) for details.

## Installation requirements

- **Rust:** Cargo workspace declares `rust-version = "1.88"`. CI uses the stable
  toolchain.
- **Platform:** Linux x86_64 is the tested platform. A prebuilt v0.1.0 binary
  is published for Linux x86_64 (glibc 2.34+). CI builds the program
  on Windows but does not run the tests there. The macOS build has not been
  verified. Browser mode does not work on Windows.
- **Local demos:** Python 3 for fixture targets under `examples/`.
- **Container (optional):** Docker for the provided `Dockerfile`.

### Prebuilt binary

Download the archive and checksum from the
[Releases](https://github.com/sudor-io/vane/releases) page (Linux x86_64 for
v0.1.0):

```sh
sha256sum -c SHA256SUMS
tar -xzf vane-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
./vane-v0.1.0-x86_64-unknown-linux-gnu/vane --version
```

The archive contains the native `vane` binary, `README.md`, `LICENSE`, and
`USAGE.txt`.

### Build from source

```sh
git clone https://github.com/sudor-io/vane.git
cd vane
cargo build --release
cargo test --workspace
./target/release/vane --help
```

Optional installation from the workspace:

```sh
cargo install --path crates/vane-cli
docker build -t vane .
```

## Quick start using a local test environment

The examples run against local loopback fixtures and do not require external
targets.

```sh
# Start a local reflected-XSS fixture
python3 examples/ci-demo/target.py 18090 &

# Scan it with the CI preset and enforce a high-severity exit gate
./target/release/vane scan http://127.0.0.1:18090/ \
  --preset examples/ci-demo/preset.toml \
  --out /tmp/vane-report --fail-on high
```

The scan writes `/tmp/vane-report.html`, `/tmp/vane-report.json`, and
`/tmp/vane-report.sarif`. `--fail-on high` exits with code `2` when a finding
meets the threshold; reports are written before the exit code is determined.

To exercise other capabilities locally:

```sh
# OpenAPI/Swagger API seeding
python3 examples/openapi-demo/target.py 18310 &
./target/release/vane scan http://127.0.0.1:18310/ \
  --openapi examples/openapi-demo/openapi.yaml \
  --out /tmp/openapi-report --fail-on high

# Inspect the built-in presets and raw-request send path
./target/release/vane presets
./target/release/vane send request.txt --url http://127.0.0.1:8000/
```

Additional runnable fixtures for OAST, sessions, stored XSS, smuggling,
fuzzing, rewrite rules, HTTP/2, TLS, proxy chaining, Nuclei templates, MCP,
and the DSL are available under [`examples/`](examples/), each with a local
`README.md`.

## Report formats

`vane scan --out <base>` writes:

| File | Format | Purpose |
|---|---|---|
| `<base>.html` | Self-contained HTML | Human review with inline request/response evidence |
| `<base>.json` | Structured JSON | Scripting and dashboards (`target`, `finding_count`, findings, evidence counts, OAST metadata) |
| `<base>.sarif` | SARIF 2.1.0 | CI and code-scanning integrations with rules, severity levels, CWE tags, and partial fingerprints |

Reports include request/response evidence and OAST interactions where
available. No report screenshots are committed to the repository; generate
reports locally with the quick-start fixture above.

## Documentation

| Document | Contents |
|---|---|
| [docs/00-overview.md](docs/00-overview.md) | Purpose, scope, principles, supported environment |
| [docs/01-feature-map.md](docs/01-feature-map.md) | Implemented capabilities and future candidates |
| [docs/02-architecture.md](docs/02-architecture.md) | Workspace architecture, data flow, and configuration |
| [docs/03-detection-catalog.md](docs/03-detection-catalog.md) | Built-in checks and issue definition format |
| [docs/04-roadmap.md](docs/04-roadmap.md) | Public roadmap and validation priorities |
| [docs/05-active-audit.md](docs/05-active-audit.md) | Active audit engine and insertion points |
| [docs/06-oast.md](docs/06-oast.md) | Out-of-band listener, payloads, and blind checks |
| [docs/07-sessions.md](docs/07-sessions.md) | Authenticated sessions and cookie jar |
| [docs/08-store.md](docs/08-store.md) | Persistence, delta scans, and resume |
| [docs/09-ci.md](docs/09-ci.md) | CI mode, SARIF, and severity gate |
| [docs/10-dsl.md](docs/10-dsl.md) | Declarative YAML check DSL |
| [docs/11-mcp.md](docs/11-mcp.md) | MCP stdio server |
| [docs/12-presets.md](docs/12-presets.md) | Named preset registry |
| [docs/13-fuzz.md](docs/13-fuzz.md) | Fuzzer engine and CLI |
| [docs/14-gadgets.md](docs/14-gadgets.md) | JNDI/OGNL/SpEL gadget probes |
| [docs/15-smuggling.md](docs/15-smuggling.md) | HTTP smuggling and client-side desync checks |
| [docs/16-check-corpus.md](docs/16-check-corpus.md) | Built-in check details |
| [docs/17-nuclei.md](docs/17-nuclei.md) | Nuclei HTTP template compatibility |
| [docs/18-https.md](docs/18-https.md) | TLS transport and controls |
| [docs/19-http2.md](docs/19-http2.md) | HTTP/2 transport |
| [docs/20-proxy.md](docs/20-proxy.md) | HTTP proxy chaining |
| [docs/21-rewrite.md](docs/21-rewrite.md) | Match/replace rewrite rules |
| [docs/22-openapi.md](docs/22-openapi.md) | API descriptions and recorded requests as seeds |

## Known limitations

- **Pre-1.0 status:** internal tests and local fixtures are not a substitute for
  independent validation. Comparative accuracy and production suitability have
  not been established.
- **Platform coverage:** Linux x86_64 is the tested platform; prebuilt v0.1.0
  binaries exist only for Linux x86_64 (glibc 2.34+).
- **API import:** one file of each kind per scan. OpenAPI: local `$ref`s only,
  first server only, and JSON or form-urlencoded bodies. WSDL: version 1.1
  without imported schemas. Scripts in Postman collections are not run.
- **Browser and JavaScript scope:** without `--browser`, API calls are read
  from JavaScript source but pages are not rendered. Browser mode needs an
  installed Chrome or Chromium on Linux or macOS, does not run as root, and
  finds stored values only where scripts read them with `getItem`.
- **Extensions:** no scripting runtime or WASM check sandbox; Nuclei support
  covers a documented HTTP template subset only.
- **Operations:** no distributed queue mode or Prometheus metrics export.
- **Access-control depth:** changes by a second account are tested only with
  `access_control.test_changes = true`, for text fields whose value is shown on
  a page of the first account. Deletion is never tested.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for
development setup, testing requirements, and pull-request expectations, and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations. Report
security vulnerabilities in Vane itself according to [SECURITY.md](SECURITY.md),
not in a public issue. Changes are summarized in [CHANGELOG.md](CHANGELOG.md).

Third-party dependency licenses and attribution notes are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Responsible use

Vane is intended for authorized security testing only: systems you own or have
explicit written permission to assess. Enable intrusive presets, OAST
callbacks, timing probes, or smuggling checks only where your rules of
engagement allow them. Vane does not generate exploits or attempt destructive
actions.

## License

MIT — see [LICENSE](LICENSE). Third-party names and trademarks remain the
property of their respective owners.
