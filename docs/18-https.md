# HTTPS / TLS Transport — As-Built (Phase 5g)

`vane-http` now speaks HTTP/1.1 over both `http://` and `https://`. HTTPS uses
`hyper-rustls` + `rustls` with the `ring` crypto provider and the bundled
Mozilla root store (`webpki-roots`), so public TLS targets work without
external CA files or a native TLS library. Certificate hostname and chain
verification stay enabled by default.

```sh
vane scan https://www.nasa.gov/ --preset passive
vane send request.txt --url https://www.nasa.gov/
```

## 1. What changed

- `HttpStack` now builds a `hyper_util::client::legacy::Client` over
  `hyper_rustls::HttpsConnector<HttpConnector>` with HTTP/1.1 enabled and a
  10-second TCP connect timeout. `supports()` accepts `http` and `https`;
  other schemes still return `SendError::UnsupportedScheme`.
- TLS client configuration: rustls safe default protocol versions (TLS 1.2 +
  TLS 1.3), ring provider, webpki-embedded Mozilla roots, no client
  authentication. The HTTPS connector shares the existing `HttpConnector`, so
  the same connect timeout and per-request policy apply.
- Redirects, rate limiting, per-host concurrency, session cookies (`Secure`
  cookies now send on `https://` URLs), traffic logging, crawler fetches,
  passive checks, active probes, OAST, and CLI/MCP scans all use the same
  `HttpStack` and therefore gain HTTPS transparently.
- `send_raw` (the smuggling/desync raw-TCP probe) remains plain HTTP/1.1: it
  explicitly rejects `https://` URLs with a clear `UnsupportedScheme` error
  rather than accidentally writing plaintext to port 443.
- `vane scan`/`vane send`/`vane fuzz`/MCP inherit HTTPS with no config schema
  changes. Existing HTTP behavior and all prior tests are unchanged.

## 2. Verification

- `vane-http` unit tests:
  - `supports_http_and_https_but_rejects_other_schemes` checks scheme support.
  - `https_client_trusts_configured_root_and_rejects_unknown` starts a local
    TLS 1.3 server with an rcgen-generated CA + server certificate (SAN
    `127.0.0.1`); the stack configured with that root completes a real HTTPS
    GET and returns `200 secure-ok`, while a default-root stack rejects the
    same self-signed CA as `SendError::Transport`. The same test confirms
    `send_raw` rejects `https://`.
- Full workspace test suite, `cargo fmt --all`, and clippy `-D warnings`.
- Live smoke test (conservative passive-only config, 15-page depth-2 cap,
  1 req/s, single host slot): `vane scan https://www.nasa.gov/ --preset
  /tmp/nasa-passive.toml` crawled 15 HTTPS pages with 0 crawl errors and wrote
  HTML/JSON/SARIF reports. A direct `https://www.tesla.com/` probe from the
  same environment received an Akamai `403` (not bypassed), so NASA was used
  for the baseline scan.

## 3. Limits / next steps

- Root trust is fixed to the bundled Mozilla store; custom CA bundles,
  `--insecure`/skip-verify for lab targets, client certificates, and
  TLS-version/cipher controls are not configurable yet.
- HTTP/1.1 only over TLS (no HTTP/2 or HTTP/3 yet); ALPN stays HTTP/1.1.
- Raw smuggling/desync probes still require plain `http://` targets.
- The upstream rustls `ring` provider is used instead of aws-lc-rs to avoid a
  C/cmake build toolchain; the provider's deprecation note about missing
  post-quantum key exchange does not affect HTTP/1.1 template scanning.
