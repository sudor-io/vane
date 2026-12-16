# HTTP/2 Transport — As-Built (Phase 5i)

`vane-http` now speaks HTTP/2 alongside HTTP/1.1 through the same hyper client
stack. HTTPS targets negotiate the protocol with ALPN (`h2`, `http/1.1`), and
cleartext `http://` targets can opt into HTTP/2 prior knowledge (`h2c`).
HTTP/1.1 remains the fallback for TLS servers that do not offer `h2` and the
default for plain HTTP unless h2c is enabled.

```sh
# Default: HTTPS offers h2 + http/1.1 via ALPN
vane scan https://example.test/

# Force HTTP/1.1 for every scheme (no h2 ALPN, no h2c)
vane scan https://example.test/ --http1

# Cleartext HTTP/2 prior knowledge for http:// targets only
vane scan http://127.0.0.1:18097/ --h2c

# Also available on send and fuzz
vane send request.txt --url https://example.test/ --http1
vane fuzz request.txt --url http://127.0.0.1:18097/ --h2c
```

## 1. Configuration

`ScanConfig.http` (`[http]` in TOML presets/configs) carries the protocol
settings. Defaults preserve working HTTP/1.1 behavior and opt into HTTP/2 for
HTTPS negotiation.

| Config key | CLI flag | Default | Behavior |
|---|---|---|---|
| `http2` | `--http1` (disables both) | `true` | Enable HTTP/2 over TLS via ALPN, with HTTP/1.1 still offered as fallback. |
| `h2c` | `--h2c` | `false` | Send cleartext HTTP/2 prior knowledge to `http://` targets. Requires `http2 = true`. |

- `[http]` overlays merge like the other config sections; existing presets need
  no changes.
- `--http1` clears both `http2` and `h2c`; `--h2c` and `--http1` are mutually
  exclusive CLI flags.
- `h2c = true` with `http2 = false` is rejected before any network work by
  both the CLI and `HttpStack::new` (`StackInitError::HttpConfig:
  http.h2c requires http.http2 = true`). h2c is never enabled by a built-in
  preset.
- MCP/preset scans inherit `[http]` through `ScanConfig`; the library API can
  also construct `HttpStack` directly from a config.

## 2. Wire behavior

- **HTTPS ALPN**: `hyper-rustls` is built with both `http1` and `http2`
  connector support. When `http2 = true`, the TLS ALPN list offers `h2` then
  `http/1.1`; hyper selects HTTP/2 when the server picks `h2` and HTTP/1.1
  otherwise. TLS certificate verification, custom CA roots, mTLS, version
  bounds, insecure lab mode, rate limiting, per-host concurrency, timeouts,
  redirect handling, cookie jar, traffic logging, crawling, checks, OAST, and
  reports all remain on the same shared `HttpStack`.
- **Cleartext h2c**: when `h2c = true`, cleartext `http://` requests use a
  second hyper client configured with `http2_only(true)`, sending HTTP/2 prior
  knowledge directly on the TCP stream. There is no HTTP/1.1 Upgrade dance.
  Through an upstream proxy ([`20-proxy.md`](20-proxy.md)), h2c instead opens
  a `CONNECT` tunnel and sends prior-knowledge HTTP/2 inside it.
- **HTTP/1.1 default**: with `http2 = true, h2c = false` (defaults), the TLS
  client offers `h2` then `http/1.1`, while plain `http://` stays on HTTP/1.1.
  With `--http1` / `http2 = false`, the connector enables HTTP/1.1 only and the
  ALPN list contains only `http/1.1`.
- **Request/response model**: requests continue to route by the raw target
  line through `absolute_uri_from_target`; hyper owns framing headers, cookies
  come from the shared jar, and responses are normalized into Vane's
  `Response` bytes/metadata form for checks, evidence, and reports.

## 3. Raw probes boundary

The raw framing probes used by smuggling/desync checks (`HttpStack::send_raw`)
remain **HTTP/1.1**, both plain and over TLS. They use their own TCP (or
`tokio-rustls` HTTPS) stream and do not pass through the hyper HTTP/2 clients.
HTTP/2 framing desync is not tested by those checks.

## 4. Verification

- `vane-http` unit tests (local `rcgen` PKI + hyper HTTP/2 servers):
  - `https_negotiates_h2_via_alpn_and_can_force_http1` proves the default
    config negotiates `h2` over TLS (server reports request version `HTTP/2.0`),
    while `http.http2 = false` offers only `http/1.1` and the same server
    reports `HTTP/1.1`.
  - `h2c_prior_knowledge_cleartext_http2_works` serves a cleartext HTTP/2-only
    hyper server and proves `http.h2c = true` returns `HTTP/2.0`.
  - `h2c_disabled_keeps_cleartext_on_http1` proves a cleartext HTTP/2-only
    server rejects the default HTTP/1.1 request.
  - `http_config_validation_requires_http2_for_h2c` covers the invalid
    `http2 = false, h2c = true` combination.
- `vane-core` `http_preset_overlays` covers `[http]` TOML parsing and overlay
  behavior, including h2c-only presets merging onto default `http2 = true`.
- `crates/vane-cli/tests/http2_cli.rs` (3 tests) proves `--http1`/`--h2c`
  conflict rejection, `--h2c` rejection when a preset disables `http2`, and
  that `fuzz --list-positions` accepts both flags.
- Full workspace test suite, `cargo fmt --all`, and clippy `-D warnings`.
- Demo: `examples/http2-demo/` (Rust example server in
  `crates/vane-http/examples/http2_server.rs`) provides an HTTPS ALPN
  `h2`/`http/1.1` listener and a cleartext h2c-only listener. `vane send`
  reports `x-served-protocol: HTTP/2.0` by default and `HTTP/1.1` with
  `--http1`; `vane scan --h2c` crawls and audits the h2c fixture, reporting the
  reflected-XSS high finding and exiting 2 under `--fail-on high`.

## 5. Limits / next steps

- HTTP/3 / QUIC is not implemented.
- Cleartext h2c is prior-knowledge only; HTTP/1.1 `Upgrade: h2c` negotiation is
  not sent. Because h2c applies to every `http://` request in a scan, mixed
  targets that only speak HTTP/1.1 on plain HTTP should not enable h2c.
- Raw smuggling/desync framing probes remain HTTP/1.1 only (see
  [`15-smuggling.md`](15-smuggling.md)).
- Server push, extended CONNECT, and per-request protocol metadata in reports
  are not exposed yet; Vane records normalized response bytes/timings.
- Proxy chaining ships in Phase 5j: HTTPS ALPN negotiation and h2c prior
  knowledge both work through `CONNECT` tunnels; see
  [`20-proxy.md`](20-proxy.md).
