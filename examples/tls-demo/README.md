# TLS controls demo

`target.py` generates a throwaway private CA, a server certificate for
`127.0.0.1`, and a client certificate with `openssl`, then serves a small
reflected-XSS fixture over HTTPS that **requires mutual TLS** (the client
certificate must be signed by the private CA).

It exercises the Phase 5h TLS options end to end:

- `--ca-file` trusts the private CA alongside the bundled Mozilla roots
- `--client-cert` + `--client-key` present the client certificate (mTLS)
- no TLS flags → the connection is rejected before any page is crawled
- `--insecure` bypasses **server** verification only; the server still
  requires a valid client certificate

## Run

```sh
cargo build --release

# terminal 1 — target (prints the generated cert paths)
python3 examples/tls-demo/target.py 18099

# terminal 2 — replace CERT_DIR with the printed directory
CERT_DIR=/tmp/vane-tls-demo-certs
./target/release/vane scan https://127.0.0.1:18099/ \
  --ca-file "$CERT_DIR/ca.pem" \
  --client-cert "$CERT_DIR/client.pem" \
  --client-key "$CERT_DIR/client-key.pem" \
  --out /tmp/tls-demo --fail-on high
```

Expected: the scan crawls the mTLS-protected site and reports a high
**Cross-site scripting (reflected)** (`2097920`) on `/vuln?q=hello`
parameter `q`; `--fail-on high` exits 2. Running the same scan without the TLS
flags fails before crawling because the private CA is untrusted; `vane send`
with only `--insecure` still fails the TLS handshake because the server
requires the client certificate.

The test equivalents are the `vane-http` TLS tests (custom CA + mTLS, insecure
mode, raw HTTPS probes, version bounds, config validation),
`crates/vane-core/src/config.rs` `tls_preset_overlays`, and
`crates/vane-cli/tests/tls_cli.rs`. See
[`docs/18-https.md`](../../docs/18-https.md).
