# HTTPS / TLS Transport and Controls — As-Built (Phases 5g–5h)

`vane-http` speaks HTTP/1.1 and HTTP/2 over `https://` (HTTP/2 arrives in
Phase 5i — see [`19-http2.md`](19-http2.md)) and HTTP/1.1 or opt-in h2c over
`http://`. HTTPS uses
`hyper-rustls` + `rustls` with the `ring` crypto provider and the bundled
Mozilla root store (`webpki-roots`), so public TLS targets work without
external CA files or a native TLS library. Certificate hostname and chain
verification stay enabled by default. Phase 5h adds configurable trust roots,
mutual TLS, TLS version bounds, an explicit insecure mode for lab targets, and
TLS support in the raw framing probes.

```sh
vane scan https://www.nasa.gov/ --preset passive
vane send request.txt --url https://www.nasa.gov/

# Private CA + mutual TLS
vane scan https://internal.example/ --ca-file corp-root.pem \
  --client-cert client.pem --client-key client-key.pem

# Lab target with a self-signed certificate, capped at TLS 1.2
vane scan https://self-signed.lab/ --insecure --tls-max 1.2
```

## 1. Transport (Phase 5g)

- `HttpStack` builds a `hyper_util::client::legacy::Client` over
  `hyper_rustls::HttpsConnector<HttpConnector>` with HTTP/1.1 enabled (HTTP/2
  added in Phase 5i) and a 10-second TCP connect timeout. `supports()` accepts `http` and `https`;
  other schemes still return `SendError::UnsupportedScheme`.
- Default TLS client configuration: rustls safe default protocol versions
  (TLS 1.2 + TLS 1.3), ring provider, webpki-embedded Mozilla roots, no client
  authentication. The HTTPS connector shares the existing `HttpConnector`, so
  the same connect timeout and per-request policy apply.
- Redirects, rate limiting, per-host concurrency, session cookies (`Secure`
  cookies send on `https://` URLs), traffic logging, crawler fetches, passive
  checks, active probes, OAST, and CLI/MCP scans all use the same `HttpStack`
  and therefore gain HTTPS transparently.

## 2. TLS controls (Phase 5h)

`ScanConfig.tls` (`[tls]` in TOML presets/configs) carries the client TLS
settings. The CLI exposes the same options on `scan`, `send`, and `fuzz`
(flattened `--tls-*` flags); MCP scans inherit `[tls]` from the preset/TOML.

| Config key | CLI flag | Behavior |
|---|---|---|
| `insecure` | `--insecure` | Accept any server certificate and hostname (still TLS + handshake signatures). Logs a warning; ignores root verification. Lab use only. |
| `ca_file` | `--ca-file <PATH>` | Adds every PEM certificate in the file to the Mozilla roots (private/enterprise CA bundles). |
| `client_cert` | `--client-cert <PATH>` | PEM client certificate chain for mutual TLS. Requires `client_key`. |
| `client_key` | `--client-key <PATH>` | PEM client private key (PKCS#8, PKCS#1, or SEC1). Requires `client_cert`. |
| `min_version` | `--tls-min <1.2\|1.3>` | Lowest accepted protocol version (default: 1.2). Also accepts `tls1.2`/`tls12` spellings. |
| `max_version` | `--tls-max <1.2\|1.3>` | Highest accepted protocol version (default: 1.3). |

- `[tls]` overlay merges like the other config sections; existing presets need
  no changes and defaults remain verification-on with Mozilla roots.
- TLS setup happens in `HttpStack::new`, which now returns
  `Result<Self, StackInitError>`. Invalid config is rejected before any
  network work: unknown versions, `min_version > max_version`, a client
  cert/key supplied without its pair, empty PEM files, missing files, and
  invalid CA/client certificate/key material all surface as clear errors naming
  the offending path or setting.
- **Raw framing probes over HTTPS**: `send_raw` (used by the smuggling/desync
  checks) now wraps its TCP connection in `tokio-rustls` for `https://` URLs
  using the same `ClientConfig` (custom CA, client cert, insecure mode,
  version bounds) while keeping the existing politeness slot, timeouts, 64
  KiB cap, and raw response parsing. Plain `http://` probes are unchanged.
- The HTTPS stack logs `tls.insecure = true` at warn level; `--insecure` is
  never enabled by a built-in preset.

## 3. Verification

- `vane-http` unit tests (local TLS 1.3/1.2 fixtures generated with `rcgen`):
  - `supports_http_and_https_but_rejects_other_schemes` checks scheme support.
  - `https_trusts_custom_ca_and_presents_client_cert` wires a CA PEM and
    client cert/key PEM files into `ScanConfig.tls` against an mTLS fixture
    server: the full config returns `200 secure-ok`, default Mozilla roots
    reject the private CA, and CA-only (no client certificate) is rejected by
    the mTLS server.
  - `insecure_tls_accepts_untrusted_and_raw_https_probe_works` proves
    `insecure` accepts a private CA without roots and that `send_raw` over
    `https://` returns a parsed `200` response over TLS.
  - `tls_version_bounds_are_enforced` runs a TLS 1.3-only server: a client
    capped with `max_version = "1.2"` fails the handshake, while
    `min_version = "1.3"` succeeds.
  - `tls_config_validation_reports_clear_errors` covers missing/empty CA
    files, half-specified client auth, inverted bounds, and unknown versions.
- `vane-core` `tls_preset_overlays` covers `[tls]` TOML parsing and overlay.
- `crates/vane-cli/tests/tls_cli.rs` (4 tests) proves `scan`/`send`/`fuzz`
  accept the TLS flags and fail before network work with clear messages for a
  missing CA bundle and invalid version bounds.
- Full workspace test suite, `cargo fmt --all`, and clippy `-D warnings`.
- Live smoke test (conservative passive-only config, 15-page depth-2 cap,
  1 req/s, single host slot): `vane scan https://www.nasa.gov/ --preset
  /tmp/nasa-passive.toml` crawled 15 HTTPS pages with 0 crawl errors and wrote
  HTML/JSON/SARIF reports. A direct `https://www.tesla.com/` probe from the
  same environment received an Akamai `403` (not bypassed), so NASA was used
  for the baseline scan.

## 4. Limits / next steps

- Trust defaults to the bundled Mozilla store; `ca_file` adds private roots and
  `insecure` skips verification. CRL/OCSP policy controls, encrypted client
  keys, and cipher-suite selection are not configurable yet.
- HTTP/2 over TLS (ALPN h2 with HTTP/1.1 fallback) and opt-in cleartext h2c
  shipped in Phase 5i; HTTP/3 is not implemented. See
  [`19-http2.md`](19-http2.md).
- Upstream HTTP proxy chaining shipped in Phase 5j: `https://` targets open a
  `CONNECT` tunnel and then apply the same TLS configuration inside it. See
  [`20-proxy.md`](20-proxy.md).
- Raw framing probes remain HTTP/1.1 over TLS (no h2 framing); an HTTPS raw
  probe performs a fresh TLS handshake before sending, so timing-based
  smuggling heuristics should account for handshake latency when interpreting
  results.
- The upstream rustls `ring` provider is used instead of aws-lc-rs to avoid a
  C/cmake build toolchain; the provider's deprecation note about missing
  post-quantum key exchange does not affect HTTP/1.1 template scanning.
