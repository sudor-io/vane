# Vane

[![CI](https://github.com/sudor-io/vane/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sudor-io/vane/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Status](https://img.shields.io/badge/status-pre--1.0-informational)

Vane is an independent, clean-room web application vulnerability assessment
engine written in Rust. It combines a library-first audit core with a single
CLI and an MCP control plane for crawling, passive and active testing,
out-of-band detection, authenticated sessions, API description seeding,
resumable storage, and CI-ready reporting.

> **Project status:** Vane is pre-1.0 and under active development. The
> internal test suite and local fixture demos pass; independent benchmark
> validation against vulnerable labs and other scanners is the next milestone.
> It is not yet positioned as a drop-in replacement for mature commercial
> scanners in production workflows.

## Highlights

- **Transport coverage** — HTTP/1.1 and HTTP/2 (ALPN `h2` with HTTP/1.1
  fallback plus opt-in cleartext `h2c`), rustls TLS with custom CA and mTLS
  client certificates, TLS version bounds, explicit lab insecure mode, and
  upstream HTTP proxy routing with forward/CONNECT support, Basic auth, and
  `no_proxy` matching. Redirects, throttling, per-host concurrency, timeouts,
  cookies, rewrite rules, and traffic logging stay on one shared stack.
- **Discovery and auditing** — HTML/robots/sitemap crawling, authenticated
  session login and re-auth, stored and second-order XSS, nested insertion
  points, and OpenAPI 3.x / Swagger 2.0 JSON/YAML API seeding for unlinked
  endpoints.
- **Detection** — 60 built-in checks (24 passive + 36 active) backed by 55
  issue definitions: reflected/stored XSS, error/boolean/time-based SQLi, path
  traversal, open redirects, JWT checks, CORS probes, template/expression and
  code injection, SSRF/XXE/command-injection OAST callbacks, HTTP smuggling and
  client-side desync, disclosure checks, GraphQL introspection/suggestions,
  and transport/header hygiene.
- **Extensibility** — declarative YAML checks, Nuclei HTTP template
  compatibility, match/replace request/response rewrite rules, a reusable
  fuzzer engine, and an MCP stdio server adapter.
- **Operations** — HTML, JSON, and SARIF 2.1.0 reports; SQLite persistence with
  delta scans and checkpointed resume; deterministic `--fail-on` CI exit codes;
  and a slim Docker image.

## Quick start

Requirements: Rust 1.88+ (stable toolchain), Python 3 for the local fixture
demos, and Linux/macOS (Windows is not currently tested).

```sh
git clone https://github.com/sudor-io/vane.git
cd vane

cargo build --release
cargo test --workspace
./target/release/vane --help
```

Run a local reflected-XSS fixture and scan it:

```sh
python3 examples/ci-demo/target.py 18090 &
./target/release/vane scan http://127.0.0.1:18090/ \
  --preset examples/ci-demo/preset.toml \
  --out /tmp/vane-report --fail-on high
```

The scan writes `/tmp/vane-report.html`, `.json`, and `.sarif`; `--fail-on
high` exits with code `2` when a finding meets the threshold.

Import an OpenAPI spec and audit unlinked API operations:

```sh
python3 examples/openapi-demo/target.py 18310 &
./target/release/vane scan http://127.0.0.1:18310/ \
  --openapi examples/openapi-demo/openapi.yaml \
  --out /tmp/openapi-report --fail-on high
```

More runnable fixtures (OAST, sessions, stored XSS, smuggling, fuzzing,
rewrite rules, HTTP/2, TLS, proxy chaining, Nuclei templates, MCP, and the DSL)
live under [`examples/`](examples/), each with its own `README.md`.

## Installation

### Prebuilt binaries

Prebuilt archives and checksums are published on the
[Releases](https://github.com/sudor-io/vane/releases) page. The current
`v0.1.0` release provides a Linux x86_64 binary (glibc 2.34+):

```sh
# Download vane-v0.1.0-x86_64-unknown-linux-gnu.tar.gz and SHA256SUMS, then:
sha256sum -c SHA256SUMS
tar -xzf vane-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
./vane-v0.1.0-x86_64-unknown-linux-gnu/vane --version
```

Each archive contains the native release `vane` binary, `README.md`, `LICENSE`,
and `USAGE.txt`.

### Build from source

```sh
# Build a release binary
cargo build --release
# Binary: target/release/vane

# Or install from the workspace
cargo install --path crates/vane-cli

# Container image
docker build -t vane .
```

## Usage

### Scanning

```sh
vane scan https://target.example/ \
  --preset light \
  --out reports/target \
  --fail-on high
```

Available built-in presets: `passive`, `light` (default), `medium`,
`intrusive`, `ci`, and `deep`. List them with `vane presets`; inspect phase
activation with `vane phases <preset>`. Custom TOML preset paths are also
accepted.

### Raw requests, fuzzing, and repeater-style checks

```sh
# Send one raw HTTP request file
vane send request.txt --url https://target.example/

# List insertion points, then fuzz one parameter with payloads and matchers
vane fuzz request.txt --url https://target.example/ --list-positions
vane fuzz request.txt --url https://target.example/ \
  --position q --payload-file payloads.txt \
  --match-status 500 --match-body "SQL syntax"
```

### API seeding

```sh
vane scan https://api.example/ \
  --openapi api/openapi.yaml \
  --out reports/api --fail-on high
```

The importer supports OpenAPI 3.x and Swagger 2.0 in JSON or YAML, resolves
local `$ref`s, joins server/basePath prefixes, and generates concrete method,
header, query, cookie, path, and JSON/form body requests for every declared
operation. Limits and supported media types are documented in
[`docs/22-openapi.md`](docs/22-openapi.md).

### Optional transport and session flags

```sh
# Mutual TLS with a private CA and TLS 1.2–1.3 bounds
vane scan https://internal.example/ \
  --ca-file corp-root.pem \
  --client-cert client.pem --client-key client-key.pem \
  --tls-min 1.2 --tls-max 1.3

# Upstream proxy with Basic auth and no_proxy bypasses
vane scan https://target.example/ \
  --proxy http://user:pass@127.0.0.1:8080 \
  --no-proxy localhost,.internal.example,10.0.0.0/8

# Authenticated session configuration lives in a preset/TOML config
vane scan https://target.example/ --preset auth-preset.toml
```

### Configuration

`ScanConfig` is TOML overlay-based. Presets and configs can set selection,
execution, insertion points, failure budgets, OAST, sessions, TLS, HTTP, proxy,
rewrite rules, API specs, and cookies. Example:

```toml
[selection]
passive = true
light_active = true
medium_active = false
intrusive_active = false

[api]
openapi = "openapi.yaml"

[proxy]
url = "http://127.0.0.1:8080"
no_proxy = ["localhost", "10.0.0.0/8"]

[[rewrite.rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nX-Vane: enabled"
```

See the dedicated docs listed below for full schema details and examples.

### Library usage

Vane is designed to be embedded as a Rust library. The CLI and MCP server are
thin adapters over the same crates.

```rust
use vane_core::ScanConfig;
use tokio_util::sync::CancellationToken;

let target = "http://127.0.0.1:8000/".parse().unwrap();
let config = ScanConfig::default();
let cancel = CancellationToken::new();
let output = vane_audit::run_passive_scan(target, config, cancel, |_progress| {}).await?;
```

### MCP server

```sh
vane mcp --preset light
```

`vane mcp` serves tasks, findings, DSL checks, and shared OAST payloads over
stdio using structured JSON. See [`docs/11-mcp.md`](docs/11-mcp.md).

## Workspace layout

| Crate | Role |
|---|---|
| `vane-core` | Domain model: Request/Response byte algebra, insertion points, `Phase` gating, findings, failure budgets, active-check contracts |
| `vane-api` | OpenAPI 3.x / Swagger 2.0 JSON/YAML import: `$ref` resolution, server/basePath joining, sample parameter/body generation, and concrete seed `Request` builder |
| `vane-http` | Scoped hyper stack over HTTP/HTTPS: redirects, rate limits, per-host slots, timeouts, traffic log, session cookies, proxy routing, TLS/HTTP2, rewrite rules, raw framing probes |
| `vane-crawl` | Frontier + link extraction; URL crawling and depth-0 explicit seed-request crawling |
| `vane-oast` | Self-hosted DNS/HTTP catch-alls, payload minting, poller, correlator |
| `vane-checks` | Passive and active check corpus, reflection engine, OAST/gadget/smuggling checks, issue catalog |
| `vane-audit` | Runner: crawl → passive → active fan-out → stored-XSS revisit → late OAST correlation → consolidation |
| `vane-report` | HTML/JSON/SARIF 2.1.0 renderers |
| `vane-fuzz` | Fuzzer engine: insertion-point positions, four attack types, payload sets/processors, matchers |
| `vane-dsl` | Declarative YAML check interpreter and Nuclei HTTP template compatibility |
| `vane-store` | SQLite persistence: runs, fingerprint-keyed findings, SHA-256 blob store, crawl archive, checkpoints, delta scans |
| `vane-mcp` | MCP stdio adapter (`rmcp` 3.x): task lifecycle, finding queries, DSL validation, shared OAST |
| `vane-cli` | `vane` binary: `scan`, `send`, `fuzz`, `mcp`, `presets`, `phases` |

## Documentation

| Document | Contents |
|---|---|
| [docs/00-overview.md](docs/00-overview.md) | Vision, principles, scope, success criteria |
| [docs/01-feature-map.md](docs/01-feature-map.md) | Feature map and priorities |
| [docs/02-architecture.md](docs/02-architecture.md) | Crates, data model, contracts, pipeline, testing strategy |
| [docs/03-detection-catalog.md](docs/03-detection-catalog.md) | Detection catalog and check-id mapping |
| [docs/04-roadmap.md](docs/04-roadmap.md) | Phased roadmap, exit demos, risk register |
| [docs/05-active-audit.md](docs/05-active-audit.md) | Active audit engine and insertion-point model |
| [docs/06-oast.md](docs/06-oast.md) | OAST listener, payload algebra, blind checks, correlation |
| [docs/07-sessions.md](docs/07-sessions.md) | Authenticated sessions, cookie jar, login/re-auth |
| [docs/08-store.md](docs/08-store.md) | Persistence, delta scans, checkpointed resume |
| [docs/09-ci.md](docs/09-ci.md) | CI mode, SARIF, `--fail-on`, Docker |
| [docs/10-dsl.md](docs/10-dsl.md) | Declarative YAML check DSL |
| [docs/11-mcp.md](docs/11-mcp.md) | MCP stdio server and tool surface |
| [docs/12-presets.md](docs/12-presets.md) | Named preset registry |
| [docs/13-fuzz.md](docs/13-fuzz.md) | Fuzzer engine and CLI |
| [docs/14-gadgets.md](docs/14-gadgets.md) | JNDI/OGNL/SpEL gadget checks |
| [docs/15-smuggling.md](docs/15-smuggling.md) | HTTP smuggling and client-side desync checks |
| [docs/16-check-corpus.md](docs/16-check-corpus.md) | 60-check corpus expansion |
| [docs/17-nuclei.md](docs/17-nuclei.md) | Nuclei HTTP template compatibility |
| [docs/18-https.md](docs/18-https.md) | HTTPS/TLS transport and controls |
| [docs/19-http2.md](docs/19-http2.md) | HTTP/2 transport (ALPN + h2c) |
| [docs/20-proxy.md](docs/20-proxy.md) | HTTP proxy chaining |
| [docs/21-rewrite.md](docs/21-rewrite.md) | Match/replace request/response rewrite rules |
| [docs/22-openapi.md](docs/22-openapi.md) | OpenAPI/Swagger API seeding |

## Testing and quality gates

The repository CI runs:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

The current test suite has **282 passing tests** covering core HTTP and
insertion-point behavior, passive/active checks against local fixtures,
sessions, OAST, storage/resume, TLS/mTLS, HTTP/2, proxy chaining, rewrite rules,
OpenAPI seeding, fuzzing, DSL/Nuclei templates, MCP, and CLI behavior. See
[`docs/04-roadmap.md`](docs/04-roadmap.md) for the phase history and exit
demos.

## Responsible use

Vane is intended for authorized security testing only: systems you own or have
explicit written permission to assess. Only enable intrusive presets, OAST
callback infrastructure, timing probes, or smuggling checks where the rules of
engagement allow them. Vane does not generate exploits or attempt destructive
actions.

## Clean-room and trademark notice

Vane is an independent clean-room project. It is not affiliated with, endorsed
by, or derived from PortSwigger or Burp Suite. References to Burp in design
documentation describe behavioral research and interoperability concepts for
context only; no vendor code or vendor text is included in this repository.

## License

MIT. See [`LICENSE`](LICENSE).
