# HTTP Proxy Chaining — As-Built (Phase 5j)

`vane-http` can route all scanner traffic through one upstream HTTP proxy.
Plain `http://` requests use forward-proxy absolute-form requests; `https://`
requests, opt-in h2c, and raw framing probes open an HTTP/1.1 `CONNECT` tunnel
first and then run normal TLS/HTTP inside it. Routing is decided per
destination request, so `no_proxy` bypasses, redirects across hosts, and
session re-authentication all behave consistently.

```sh
# Forward HTTP + CONNECT HTTPS through an HTTP proxy
vane scan https://internal.example/ --proxy http://127.0.0.1:8080

# Proxy credentials in URL userinfo become Proxy-Authorization: Basic ...
vane scan https://internal.example/ \
  --proxy http://user:pass@127.0.0.1:8080

# Bypass the proxy for destinations matching the list (repeatable/comma-separated)
vane scan https://127.0.0.1:8443/ \
  --proxy http://127.0.0.1:8080 \
  --no-proxy localhost,.internal.test,10.0.0.0/8

# Also available on send and fuzz
vane send request.txt --url http://example.test/ --proxy http://127.0.0.1:8080
vane fuzz request.txt --url http://example.test/ \
  --proxy http://127.0.0.1:8080 --no-proxy example.org
```

## 1. Configuration

`ScanConfig.proxy` (`[proxy]` in TOML presets/configs) carries the proxy
settings. Defaults leave proxying disabled, so existing presets need no
changes.

| Config key | CLI flag | Default | Behavior |
|---|---|---|---|
| `url` | `--proxy <URL>` | `None` | Upstream HTTP proxy (`http://[user:pass@]host[:port]`; a scheme-less `host:port` is treated as `http://host:port`). `None` disables proxying. |
| `no_proxy` | `--no-proxy <HOSTS>` | `[]` | Destinations that connect directly: comma-separated domains (with subdomains), leading-dot domains, IP addresses, CIDR networks, or `*` for all. |

- `[proxy]` overlays merge like the other config sections; MCP and
  preset-driven scans inherit `[proxy]` through `ScanConfig`, and the library
  API remains `HttpStack::new(&ScanConfig)`.
- `--no-proxy` is repeatable and each value may be comma-separated; whitespace
  and empty entries are ignored. CLI flags are flattened onto `scan`, `send`,
  and `fuzz` (including `fuzz --list-positions`).
- Validation happens in `HttpStack::new` before any network work and surfaces
  as `StackInitError::ProxyConfig` in the library and an
  `invalid proxy configuration: ...` error on the CLI. Rejected inputs include:
  empty URLs, schemes other than `http://` (for example `socks5://`,
  `https://`), missing host, port `0`, and any path (other than `/`), query,
  or fragment. Validation errors never echo URL userinfo, so credentials do
  not leak into logs or terminal output.
- Proxy credentials are optional URL userinfo; `hyper-util`'s `Matcher`
  normalizes the URL, percent-decodes userinfo, and base64-encodes the
  `Proxy-Authorization: Basic ...` header value.
- **No environment-variable inference**: `HTTP_PROXY`, `HTTPS_PROXY`, and
  `NO_PROXY` are not read automatically; proxying is always explicit.

## 2. Wire behavior

- **Plain `http://` forward proxy**: the stack connects to the proxy and sends
  the request in absolute-form (`GET http://host:port/path HTTP/1.1`), so a
  standard HTTP forward proxy resolves and fetches the destination. Configured
  userinfo is sent as `Proxy-Authorization: Basic ...` on that request; if
  configured credentials exist they replace any incoming
  `Proxy-Authorization` header from the request file. Incoming `Host`,
  `Content-Length`, `Connection`, `Transfer-Encoding`, and `Cookie` headers
  are still owned by the shared stack/cookie jar exactly as in direct sends.
- **HTTPS `CONNECT` tunnel**: the stack opens a TCP connection to the proxy,
  sends `CONNECT host:port HTTP/1.1` (IPv6 destinations bracketed, default
  port 443; `Proxy-Authorization` attached here when configured), validates an
  `HTTP/1.x 200` response, and hands the tunnel stream to the normal HTTPS
  path. TLS verification, custom CA roots, mTLS client certificates, TLS
  version bounds, `insecure` lab mode, and ALPN `h2`/`http/1.1` negotiation all
  apply unchanged inside the tunnel. Any bytes the proxy prefetches past the
  `CONNECT` response headers are preserved for the tunnel reader.
- **Proxy auth never leaks into tunnels**: proxy credentials are sent only in
  the `CONNECT` request, never injected into the HTTP/2 or HTTP/1.1 requests
  sent to the destination inside the tunnel.
- **Opt-in h2c through proxy**: when `http.http2 = true` and `http.h2c = true`,
  cleartext `http://` destinations are also tunneled with `CONNECT`
  (`ProxyConnector { tunnel_http: true }`) and then speak HTTP/2 prior
  knowledge inside the tunnel using a dedicated `http2_only(true)` proxy
  client — the proxy sees a `CONNECT` rather than an absolute-form HTTP/2
  request.
- **Raw framing probes through proxy**: `HttpStack::send_raw` (used by
  smuggling/desync checks) opens a `CONNECT` tunnel for both `http://` and
  `https://` destinations, respecting `no_proxy`. The exact raw request bytes
  are written through the tunnel (wrapped in `tokio-rustls` with the same TLS
  config for `https://`), so framing probes remain HTTP/1.1 end-to-end while
  still sharing politeness slots, timeouts, and the 64 KiB response cap.
- **`no_proxy` matching**: routing uses `hyper-util`'s `Matcher` semantics.
  Bare domains match the domain and its subdomains (`example.org` matches
  `sub.example.org`), leading-dot entries match subdomains (`.internal.test`
  matches `api.internal.test`), IP addresses and CIDR networks match by
  address, and `*` matches everything. Matching is host-based; ports are not
  part of the comparison. Non-matching destinations use the direct clients.
- **Rewrite interaction**: match/replace rewrite rules ([`21-rewrite.md`](21-rewrite.md))
  run inside `HttpStack::send` before proxy routing, so forwarded and tunneled
  traffic both carries the rewritten request and yields the rewritten response.
- **Shared stack behavior**: redirects, per-host concurrency slots, global rate
  limiting, timeouts, cookie jar, login/re-auth, traffic logging, crawler,
  passive/active checks, OAST, and reports stay on the single `HttpStack`.
  Because routing is evaluated per destination URI, a redirect from a proxied
  host to a `no_proxy` host (or vice versa) is routed by the new destination.
  The proxy hop itself is HTTP/1.1 for both forward requests and `CONNECT`.
- **Errors**: `407 Proxy Authentication Required` on forward HTTP requests is
  converted to `SendError::Transport("proxy error: proxy authentication
  required (407)")`. A `CONNECT` `407` yields the same message; other
  non-200 `CONNECT` responses yield `proxy error: CONNECT failed with HTTP
  {code}`; malformed/short `CONNECT` responses, header over 16 KiB, connect
  failures, and timeouts are surfaced with `proxy error:` context. Hyper
  client errors are rendered through the full source chain (`error_chain`) so
  connector causes are not hidden behind `client error (Connect)`. Raw-probe
  proxy timeouts map to `SendError::Timeout`.

## 3. Verification

- `vane-http` unit tests (local tokio proxy fixture capturing method, target,
  `Proxy-Authorization`, and `Host`; rcgen PKI fixtures):
  - `proxy_config_validation_and_no_proxy_matching` covers empty/disabled
    config, scheme-less normalization, trailing slash, `no_proxy` domain /
    subdomain / dot-domain / IP / CIDR / `*` matching, every rejected URL
    shape, and that userinfo never appears in errors.
  - `http_forward_proxy_uses_absolute_form_and_basic_auth` proves absolute-form
    targets and `Proxy-Authorization` reach the proxy while the origin receives
    origin-form requests without the proxy header.
  - `redirects_and_session_login_run_through_forward_proxy` logs in, follows
    redirects, fetches a protected route, and confirms every hop uses
    absolute-form + proxy auth.
  - `https_connect_tunnel_custom_ca_and_mtls_work` runs custom-CA + mTLS HTTPS
    through a `CONNECT` tunnel.
  - `https_connect_keeps_alpn_h2_and_hides_proxy_auth` proves HTTP/2 is
    negotiated inside the tunnel and proxy auth does not reach the destination.
  - `h2c_over_proxy_tunnels_with_connect` proves `h2c` uses `CONNECT` then
    HTTP/2 prior knowledge.
  - `proxy_auth_failures_surface_as_transport_errors` covers forward `407`,
    `CONNECT 407`, and refused proxy connections with chain-preserving
    messages.
  - `no_proxy_bypasses_forward_proxy` proves matching destinations never touch
    the configured proxy.
  - `raw_probes_tunnel_http_and_https_through_connect` proves raw HTTP and raw
    HTTPS (custom CA) probes tunnel via `CONNECT` and preserve exact payload
    bytes.
- `vane-core` `proxy_preset_overlays` covers `[proxy]` TOML parsing and
  overlay defaults.
- `crates/vane-cli/tests/proxy_cli.rs` (5 tests) proves invalid proxy URLs fail
  `send`/`scan` before network work without echoing userinfo, `fuzz
  --list-positions` accepts `--proxy`/`--no-proxy`, `send` routes
  absolute-form + Basic auth through a mock proxy, and `--no-proxy` bypasses a
  dead proxy.
- Full workspace test suite, `cargo fmt --all`, and clippy `-D warnings`.
- Demo: `examples/proxy-demo/` + `crates/vane-http/examples/proxy_server.rs`
  run a Basic-auth (`demo:demo`) forward/CONNECT proxy alongside HTTP and
  HTTPS reflected-XSS origins. Exit demo below.

**Exit demo (verified):** local `examples/proxy-demo/` fixture (`proxy_server.rs`): `vane send`
through the Basic-auth (`demo:demo`) proxy returns `200 OK` and the proxy log
shows `GET http://127.0.0.1:18200/ proxy-auth=ok`; wrong credentials fail with
`proxy error: proxy authentication required (407)`; `--no-proxy 127.0.0.1`
bypasses a dead proxy and still returns `200 OK`; `vane scan
https://127.0.0.1:18201/ --ca-file <ca.pem> --proxy http://demo:demo@127.0.0.1:18202
--fail-on high` logs `CONNECT 127.0.0.1:18201 proxy-auth=ok`, crawls 2 pages
with 0 errors, finds the high reflected-XSS finding on `/vuln?q=hello`, and
exits 2. 259 tests green, fmt+clippy clean, release build ok.

## 4. Limits / next steps

- Only `http://` upstream proxies are supported; `https://` proxy endpoints,
  SOCKS4/SOCKS5, PAC files, and automatic environment-variable proxy discovery
  are not implemented.
- Proxy authentication is limited to Basic credentials embedded in the proxy
  URL (`http://user:pass@host:port`); NTLM/Negotiate and interactive 407
  challenges are not handled.
- A proxy failure (including 407) is reported as a transport error; Vane does
  not silently retry directly around the proxy. Use `no_proxy` to bypass
  destinations.
- HTTP/2 is not spoken on the proxy hop itself; the hop is HTTP/1.1
  forward-form or `CONNECT`, while the destination protocol inside a tunnel
  can be HTTP/2 (ALPN h2 over TLS, or h2c prior knowledge).
- The proxy is scan-global (`[proxy]` in `ScanConfig`); per-host proxy pools
  and proxy failover/chaining are not implemented.
