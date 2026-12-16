# HTTP/2 transport demo

`crates/vane-http/examples/http2_server.rs` runs a local fixture with two
listeners:

- HTTPS with ALPN `h2` + `http/1.1` (prints the path to a throwaway private CA)
- cleartext HTTP/2 prior-knowledge only (`h2c`), which rejects HTTP/1.1

Both serve the same tiny reflected-XSS fixture (`/vuln?q=hello`).

## Run

```sh
cargo build --release

# terminal 1 — target (HTTPS on 18198, h2c on 18197)
cargo run -q -p vane-http --example http2_server -- 18198 18197 /tmp/vane-http2-demo-certs

# terminal 2 — HTTPS ALPN demo: default negotiates h2, --http1 forces HTTP/1.1
./target/release/vane send examples/http2-demo/request.txt --url https://127.0.0.1:18198/ \
  --ca-file /tmp/vane-http2-demo-certs/ca.pem
./target/release/vane send examples/http2-demo/request.txt --url https://127.0.0.1:18198/ \
  --ca-file /tmp/vane-http2-demo-certs/ca.pem --http1

# Cleartext h2c scan: crawls the h2c-only listener and finds the reflected XSS
./target/release/vane scan http://127.0.0.1:18197/ --h2c \
  --out /tmp/http2-demo --fail-on high
```

Expected:

- default `vane send` response includes `x-served-protocol: HTTP/2.0`;
- `--http1` response includes `x-served-protocol: HTTP/1.1`;
- the h2c scan works only with `--h2c` (without it the HTTP/1.1 request is
  rejected by the h2c-only server), reports the high **Cross-site scripting
  (reflected)** finding on `/vuln?q=hello`, and `--fail-on high` exits 2.

The test equivalents are the `vane-http` HTTP/2 tests, the `vane-core`
`http_preset_overlays` test, and `crates/vane-cli/tests/http2_cli.rs`. See
[`docs/19-http2.md`](../../docs/19-http2.md).
