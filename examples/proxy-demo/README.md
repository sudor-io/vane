# Proxy chaining demo

`crates/vane-http/examples/proxy_server.rs` runs three local listeners:

- an HTTP forward/CONNECT proxy on port `18202` requiring Basic auth
  `demo:demo` (prints each request line and whether proxy auth was present)
- an HTTP origin on port `18200` with a reflected-XSS fixture
- an HTTPS origin on port `18201` using a throwaway private CA (path printed
  at startup, written under `${CERT_DIR}/ca.pem`)

Both origins serve `/` (link to `/vuln?q=hello`) and `/vuln?q=...` (reflected).

## Run

```sh
cargo build --release

# terminal 1 — proxy + HTTP/HTTPS origins
cargo run -q -p vane-http --example proxy_server -- \
  18202 18200 18201 /tmp/vane-proxy-demo-certs

# terminal 2 — HTTP forward proxy (absolute-form + Basic auth)
./target/release/vane send examples/proxy-demo/request.txt \
  --url http://127.0.0.1:18200/ \
  --proxy http://demo:demo@127.0.0.1:18202

# HTTPS through CONNECT tunnel + TLS custom CA, crawl and audit
./target/release/vane scan https://127.0.0.1:18201/ \
  --ca-file /tmp/vane-proxy-demo-certs/ca.pem \
  --proxy http://demo:demo@127.0.0.1:18202 \
  --out /tmp/proxy-demo --fail-on high

# no_proxy bypass (dead proxy is ignored for 127.0.0.1 destinations)
./target/release/vane send examples/proxy-demo/request.txt \
  --url http://127.0.0.1:18200/ \
  --proxy http://127.0.0.1:9 --no-proxy 127.0.0.1
```

Expected:

- the `send` through the proxy returns `200 OK`; the proxy log shows
  `GET http://127.0.0.1:18200/ proxy-auth=ok`;
- the HTTPS scan tunnel log shows `CONNECT 127.0.0.1:18201 proxy-auth=ok`,
  crawls the HTTPS fixture, reports the high **Cross-site scripting
  (reflected)** finding on `/vuln?q=hello`, and `--fail-on high` exits 2;
- omitting credentials or supplying the wrong ones surfaces a transport error
  mentioning `proxy error` and `407`;
- the `--no-proxy 127.0.0.1` send bypasses the dead proxy and returns
  `200 OK`.

See [`docs/20-proxy.md`](../../docs/20-proxy.md) for configuration and
semantics.
