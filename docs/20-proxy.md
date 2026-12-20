# HTTP Proxy Configuration Guide

Vane can route scan, raw request send, and fuzz traffic through one upstream
HTTP proxy. Proxy routing is applied per destination request, so bypass rules,
redirects across hosts, and authenticated session flows behave consistently.

This guide explains supported proxy modes, authentication, bypass rules, how
HTTP/HTTPS/h2c/raw probes travel through proxies, error handling, and
troubleshooting.

> **Important:** Proxy routing is always explicit. Vane does not read
> `HTTP_PROXY`, `HTTPS_PROXY`, or `NO_PROXY` environment variables. Configure
> the proxy URL and bypass list through a preset or CLI flags.

---

## Supported proxy behavior

| Traffic type | Behavior through proxy |
|---|---|
| Plain `http://` forward proxy | Sends the request to the proxy in absolute-form (`GET http://host:port/path HTTP/1.1`). The proxy resolves and fetches the destination. |
| `https://` through proxy | Opens an HTTP/1.1 `CONNECT host:port` tunnel, validates a successful response, then performs the normal TLS handshake and HTTP/2/HTTP/1.1 negotiation inside the tunnel. |
| Cleartext `h2c` through proxy | When `h2c` is enabled, opens a `CONNECT` tunnel and sends HTTP/2 prior knowledge inside the tunnel. |
| Raw framing probes (`A5`) through proxy | Opens a `CONNECT` tunnel for both `http://` and `https://` destinations and sends exact HTTP/1.1 raw probe bytes through the tunnel (TLS-wrapped for HTTPS). |
| Bypassed destinations (`no_proxy`) | Connect directly without contacting the proxy. |

### Quick start

```sh
# Forward HTTP and tunnel HTTPS through an HTTP proxy
vane scan https://internal.example.test/ --proxy http://127.0.0.1:8080

# Proxy credentials embedded in URL userinfo become Proxy-Authorization: Basic
vane scan https://internal.example.test/ \
  --proxy http://user:pass@127.0.0.1:8080

# Bypass the proxy for selected destinations
vane scan https://127.0.0.1:8443/ \
  --proxy http://127.0.0.1:8080 \
  --no-proxy localhost,.internal.test,10.0.0.0/8

# Also available on send and fuzz
vane send request.txt --url http://example.test/ --proxy http://127.0.0.1:8080
vane fuzz request.txt --url http://example.test/ \
  --proxy http://127.0.0.1:8080 --no-proxy example.org
```

---

## Configuration reference

Configure proxy behavior in the `[proxy]` section of a preset or custom TOML
file.

| Config key | CLI flag | Default | Description |
|---|---|---|---|
| `url` | `--proxy <URL>` | Not set (disabled) | Upstream HTTP proxy in the form `http://[user:pass@]host[:port]`. A scheme-less `host:port` is treated as `http://host:port`. |
| `no_proxy` | `--no-proxy <HOSTS>` | `[]` | Destinations that connect directly. Supports bare domains (including subdomains), leading-dot domains, IP addresses, CIDR networks, and `*` for all. |

### Proxy URL format and validation

Accepted format:

```text
http://[user:pass@]host[:port]
```

- Scheme is optional on the CLI for convenience; `host:port` is interpreted as
  `http://host:port`.
- Only `http://` upstream proxies are supported.
- The URL may omit the port; default HTTP proxy port behavior applies.
- An optional trailing `/` path is accepted.
- Paths other than `/`, query strings, and fragments are rejected.
- Empty URLs, missing host, port `0`, unsupported schemes such as `socks5://` or
  `https://`, and malformed URLs are rejected before any network work.
- Validation errors never echo URL userinfo, so proxy credentials do not leak
  through error messages.

### `no_proxy` syntax

`--no-proxy` is repeatable and each value may be comma-separated. Whitespace
and empty entries are ignored. In TOML, supply an array of strings:

```toml
[proxy]
url = "http://proxy.example.test:8080"
no_proxy = ["localhost", "127.0.0.1", ".internal.test", "10.0.0.0/8"]
```

| Entry | Matches |
|---|---|
| `example.org` | The host `example.org` and its subdomains (for example `api.example.org`). |
| `.internal.test` | Subdomains of `internal.test` (leading-dot domain form). |
| `127.0.0.1` / `::1` | An exact IP address. |
| `10.0.0.0/8` | An IPv4 or IPv6 CIDR network range. |
| `*` | All destinations; effectively disables proxying while allowing proxy settings to remain configured. |

Notes:

- Matching is host-based; destination ports are not part of the comparison.
- Wildcard `*` disables proxying for every destination.
- Routing is evaluated per destination URI, so redirects from a proxied host to
  a bypassed host (or vice versa) use the routing rule for the new destination.

### Preset example

```toml
# proxied-profile.toml
[selection]
passive = true
light_active = true

[proxy]
url = "http://proxy.example.test:8080"
no_proxy = ["localhost", "127.0.0.1", ".internal.test", "10.0.0.0/8"]

[tls]
ca_file = "/etc/vane/certs/corporate-root.pem"
```

Check that the profile parses before scanning:

```sh
vane phases ./proxied-profile.toml
```

`vane phases` only checks that the preset TOML parses and shows the resolved
phases; misspelled keys are ignored silently. The proxy URL scheme and TLS files
are checked when a scan or fuzz run using the preset starts.
---

## Authentication

Proxy authentication uses HTTP Basic credentials embedded in the proxy URL
userinfo:

```text
http://user:pass@proxy.example.test:8080
```

- Userinfo is percent-decoded and sent as `Proxy-Authorization: Basic ...`.
- For usernames or passwords containing reserved URL characters (`@`, `:`, `/`,
  `?`, `#`, `%`, spaces), percent-encode them in the URL userinfo, for example
  `http://user:p%40ss@proxy.example.test:8080`.
- If configured proxy credentials exist, they are used for the proxy hop. For
  forward-proxied plain HTTP they replace any `Proxy-Authorization` header from
  a raw request file. On `CONNECT` tunnels (HTTPS and h2c), a
  `Proxy-Authorization` header in a request file is sent to the origin server
  inside the tunnel; remove it from request files.
- Proxy credentials are sent only on the proxy hop:
  - On plain HTTP forward requests, they are attached to the request sent to the
    proxy and are not sent by the origin server.
  - On HTTPS/h2c/raw tunneling, they are attached only to the `CONNECT` request
    and are never injected into destination requests inside the tunnel.
- Only Basic authentication via URL userinfo is supported. NTLM, Negotiate, and
  interactive `407` challenge flows are not implemented.

> **Security:** Proxy credentials in URLs may appear in shell history, process
> listings, CI configuration, or logs if passed directly on command lines. For
> recurring or automated jobs, store proxy settings in a protected preset file
> or inject them through a secret-management workflow, set restrictive file
> permissions, and avoid printing full commands containing credentials.

---

## How traffic travels through the proxy

### Plain HTTP forward proxy

For an `http://` destination with proxies enabled:

- Vane connects to the configured proxy and sends the request in absolute-form
  (`GET http://host:port/path HTTP/1.1`).
- The proxy resolves and fetches the destination.
- `Proxy-Authorization: Basic ...` is included when proxy credentials are
  configured.
- `Host`, framing headers, and cookies are managed consistently by Vane's
  transport and cookie jar, just as in direct requests.

### HTTPS through `CONNECT`

For an `https://` destination:

1. Vane opens a TCP connection to the proxy.
2. Vane sends `CONNECT host:port HTTP/1.1` (IPv6 destinations are bracketed;
   default port `443` when absent), including `Proxy-Authorization` when
   configured.
3. Vane expects an `HTTP/1.x 200` response. Any other status fails the request
   with a proxy error.
4. Vane hands the tunnel stream to the normal HTTPS connection path. TLS
   certificate verification, custom CA roots, mutual TLS client certificates,
   TLS version bounds, lab insecure mode, and ALPN HTTP/2 or HTTP/1.1
   negotiation all apply unchanged inside the tunnel.
5. Proxy credentials are not forwarded to the destination inside the tunnel.

### h2c through proxy

When HTTP/2 is enabled and `[http] h2c = true`, cleartext `http://` destinations
are also tunneled with `CONNECT`. Inside the tunnel, Vane sends HTTP/2 prior
knowledge using the destination protocol directly; the proxy sees a `CONNECT`
request rather than a forward-proxy HTTP/2 request.

### Raw framing probes through proxy

For intrusive framing checks (`A5`) and any other raw probe path:

- Raw probes open a `CONNECT` tunnel for both `http://` and `https://`
  destinations, respecting `no_proxy`.
- Exact raw HTTP/1.1 probe bytes are written through the tunnel; HTTPS probes
  wrap the tunnel in TLS using the active TLS configuration.
- Framing probes remain HTTP/1.1 end-to-end and share rate-limit/politeness
  slots, timeouts, and response-size limits.
- Raw probe failures such as proxy connection timeout are surfaced as transport
  errors.

### Redirects, sessions, OAST, and rewrites

- **Redirects:** Redirects are walked hop by hop, and each hop is routed by its
  destination URI. A redirect from a proxied host to a `no_proxy` host uses
  direct routing for the new hop.
- **Sessions:** Login and re-authentication run through the same proxy-aware
  transport, so cookies and authenticated requests work through both forward
  proxy and tunnel paths.
- **Rewrite rules:** Request rewrite rules run before proxy routing, so both
  forwarded and tunneled requests carry rewritten bytes. Response rewrite rules
  apply to responses returned through either path.
- **OAST callbacks:** Callbacks are initiated by the target toward the callback
  listener, not by Vane through the proxy. Ensure target network paths to the
  OAST listener are reachable separately from scan egress.

---

## Error behavior

Vane reports proxy failures as transport errors and **does not silently retry
directly around a failed proxy**. Configure `no_proxy` when destinations should
bypass the proxy.

| Condition | Error behavior |
|---|---|
| Forward HTTP proxy returns `407` | Transport error indicating proxy authentication is required (`407`). |
| `CONNECT` returns `407` | Same proxy authentication required (`407`) error. |
| `CONNECT` returns another non-200 status | Proxy error indicating `CONNECT` failed with the HTTP status code. |
| Malformed or short `CONNECT` response | Proxy error with tunnel failure context. |
| `CONNECT` response headers exceed size limit | Proxy error. Keep proxy responses within supported header limits (16 KiB). |
| Proxy connection refused, DNS failure, or timeout | Transport error with proxy context; raw probe proxy timeouts map to timeout errors. |
| Bypassed destination (`no_proxy`) | Connects directly and does not contact proxy. |

Validation errors for invalid proxy URLs or credentials never include URL
userinfo in error output.

---

## Example workflows

### Scan an internal HTTPS application through a proxy

```sh
vane scan https://internal.example.test/ \
  --proxy http://proxy.example.test:8080 \
  --ca-file /etc/vane/certs/corporate-root.pem \
  --out reports/internal-via-proxy
```

- The HTTPS destination is reached through a `CONNECT` tunnel.
- The corporate root CA is used to verify the destination certificate inside
  the tunnel.
- If the proxy requires authentication, include percent-encoded Basic
  credentials in the proxy URL or use a protected preset.

### Bypass a dead or undesired proxy for localhost targets

```sh
vane send examples/proxy-demo/request.txt \
  --url http://127.0.0.1:18200/ \
  --proxy http://127.0.0.1:9 \
  --no-proxy 127.0.0.1
```

The destination matches `no_proxy`, so the request connects directly and
succeeds even though the configured proxy is unreachable. This pattern is useful
for confirming bypass behavior or for split internal/external environments.

### Fuzz through a proxy

```sh
vane fuzz request.txt \
  --url https://app.example.test/ \
  --proxy http://proxy.example.test:8080 \
  --no-proxy localhost,127.0.0.1 \
  --position param_url:q \
  --payload hello \
  --match-status 200
```

All fuzz cases use the same proxy routing and bypass rules.

### Use a preset with proxy settings for MCP scans

Add `[proxy]` to the preset TOML passed to `vane mcp --preset` or supplied to a
tool call. MCP scan tools do not take proxy flags directly; preset settings
control transport routing.

---

## Best practices

- **Prefer explicit configuration.** Do not rely on environment proxy variables;
  set `[proxy]` or `--proxy`/`--no-proxy` intentionally.
- **Protect credentials.** Use protected preset files or injected files for
  proxy credentials, percent-encode special characters in URL userinfo, and
  rotate credentials regularly.
- **Review bypass lists carefully.** `no_proxy` destinations connect directly.
  Do not bypass a security-required egress proxy unless network policy permits
  and the destination is authorized.
- **Use HTTPS inside tunnels.** Plain HTTP through a forward proxy exposes
  request and response content to the proxy hop and network path.
- **Verify proxy ACLs and timeouts.** Ensure the proxy permits `CONNECT` to the
  authorized target hosts and ports and allows enough time for assessment
  traffic.
- **Keep response headers bounded.** Avoid proxy layers that inject very large
  `CONNECT` response headers.
- **Test connectivity first.** Run a simple `vane send` through the proxy before
  launching a full scan, and confirm TLS trust settings inside the tunnel.
- **Plan for no automatic fallback.** A proxy failure fails the request rather
  than silently connecting directly. Use `no_proxy` only for intentional direct
  destinations.
- **Respect target ownership.** Proxy logs may record all assessment traffic;
  coordinate with proxy and target owners for authorized windows.

---

## Troubleshooting proxy connections

| Symptom | Likely cause | Resolution |
|---|---|---|
| `invalid proxy configuration` or other validation error before scan | Empty URL, unsupported scheme (`socks5://`, `https://`), missing host, port `0`, or path/query/fragment in URL. | Use `http://[user:pass@]host[:port]` with optional trailing `/` only. Scheme-less `host:port` is accepted. |
| `proxy error: proxy authentication required (407)` | Missing credentials, wrong username/password, or special characters not percent-encoded in URL userinfo. | Verify proxy credentials and percent-encode reserved URL characters. Confirm the configured preset/CLI value is the one actually used. |
| `proxy error: CONNECT failed with HTTP <code>` | Proxy refused the tunnel for the destination/port, requires authentication and returned non-407 error, or destination policy blocks tunneling. | Check proxy logs/ACL rules, authorize target host/port for `CONNECT`, and verify credentials. |
| Proxy timeout or connection refused | Proxy address/port wrong, proxy unreachable from Vane host, firewall blocks proxy port, or proxy overwhelmed. | Verify proxy host/port and network path, check proxy health/logs, and increase timeouts if needed. |
| `CONNECT` header too large / malformed tunnel response | Proxy sends unusually large or malformed `CONNECT` responses. | Use a standard HTTP proxy that returns compact valid `CONNECT` headers (header limit is 16 KiB). |
| HTTPS/TLS error through proxy | Certificate verification fails inside tunnel (private CA not trusted, wrong hostname, mTLS missing, TLS version mismatch). | Proxy tunnel succeeded, but destination TLS failed. Supply `--ca-file`, client cert/key, or TLS version settings as appropriate. See [HTTPS and TLS Configuration](18-https.md). |
| `--no-proxy` destination still goes through proxy | Entry formatting mismatch or destination hostname doesn't match domain/subdomain/IP/CIDR rules; ports are not part of matching. | Use host-only patterns: exact IP/domain, leading-dot domain for subdomains, CIDR, or `*`. Confirm the actual destination hostname after redirects. |
| Environment proxy variables are ignored | Expected: Vane does not infer proxies from `HTTP_PROXY`, `HTTPS_PROXY`, or `NO_PROXY`. | Pass explicit `--proxy`/`--no-proxy` flags or preset `[proxy]` values. |
| Proxy credentials appear in logs or requests to the origin | Misconfiguration or shell history exposure; Vane sends configured proxy auth only on the proxy hop, but a `Proxy-Authorization` header in a raw request file is forwarded to the origin inside `CONNECT` tunnels. | Remove `Proxy-Authorization` from request files and keep credentials in protected preset files; check proxy and wrapper logs; avoid passing credentials directly on shared command lines. |
| h2c scan through proxy fails | Proxy does not permit `CONNECT` or destination does not support h2c prior knowledge. | Verify proxy `CONNECT` support and destination protocol; refer to [HTTP/2 and h2c Guide](19-http2.md). |
| Raw framing probes fail or behave differently through proxy | Proxy blocks malformed HTTP/1.1 framing, times out tunnels, or requires auth; raw probes tunnel for both HTTP and HTTPS. | Confirm authorization for framing probes through the proxy and check proxy logs. Framing probes remain HTTP/1.1 and do not carry proxy auth into destination traffic. |
| Proxy failure makes scan fail instead of connecting directly | Expected: Vane does not silently bypass a failed proxy. | If direct access for specific destinations is intended and authorized, add them to `no_proxy`. |
| MCP scan ignores proxy flags | MCP tools do not expose proxy CLI flags. | Put `[proxy]` settings in the preset TOML used by `vane mcp` or per-call preset. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current proxy limitations

- **Single proxy only:** Proxy configuration is scan-global; per-host proxy
  pools, chaining multiple proxies, and failover are not supported.
- **HTTP upstream proxies only:** `https://` proxy endpoints, SOCKS4/SOCKS5
  proxies, and PAC files are not supported.
- **Basic authentication only:** Credentials are supplied through URL userinfo.
  NTLM, Negotiate, and interactive proxy authentication challenges are not
  supported.
- **No environment-variable inference:** `HTTP_PROXY`, `HTTPS_PROXY`, and
  `NO_PROXY` are not read automatically.
- **No silent direct fallback:** Proxy failures are reported as transport errors
  rather than retried around the proxy. Use explicit `no_proxy` entries for
  intentional bypass.
- **HTTP/1.1 proxy hop:** Forward requests and `CONNECT` use HTTP/1.1 on the
  proxy hop, even when the destination inside a tunnel uses HTTP/2 or h2c.
- **Header limit:** `CONNECT` response headers are limited to 16 KiB.
- **Raw probes:** HTTP/1.1 framing probes tunnel via `CONNECT` for both HTTP and
  HTTPS destinations and do not send session cookies or use rewrite rules inside
  raw framing bytes.
- **Authentication scope:** The proxy applies to Vane's outbound scan/send/fuzz
  traffic; target-initiated OAST callbacks travel on separate target network
  paths and are not routed through Vane's proxy configuration.

---

## Related documentation

- [HTTPS and TLS Configuration](18-https.md)
- [HTTP/2 and h2c Guide](19-http2.md)
- [Rewrite Rules Guide](21-rewrite.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Troubleshooting Guide](23-troubleshooting.md)
