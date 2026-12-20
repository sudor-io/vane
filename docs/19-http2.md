# HTTP/2 and h2c Configuration Guide

Vane supports HTTP/2 alongside HTTP/1.1 for scanning, raw request sending, and
fuzzing. For HTTPS targets, protocol negotiation uses TLS ALPN with HTTP/2
preferred and HTTP/1.1 as fallback. For plain `http://` targets, you can opt in
to cleartext HTTP/2 prior knowledge (`h2c`).

This guide explains defaults, configuration options, protocol behavior across
features, and troubleshooting.

---

## Protocol behavior at a glance

| Target / mode | Default behavior | With `--http1` | With `--h2c` |
|---|---|---|---|
| **HTTPS (`https://...`)** | Offers HTTP/2 (`h2`) and HTTP/1.1 via ALPN; uses HTTP/2 when the server selects it, otherwise falls back to HTTP/1.1. | Offers HTTP/1.1 only; no HTTP/2 ALPN. | Still negotiates HTTP/2 over TLS via ALPN (h2c applies to cleartext `http://` targets). |
| **Plain HTTP (`http://...`)** | Uses HTTP/1.1. | Uses HTTP/1.1. | Sends HTTP/2 prior knowledge directly (no HTTP/1.1 upgrade dance). |
| **Raw framing probes (`A5` smuggling/desync)** | HTTP/1.1 raw bytes, plain or over TLS. | HTTP/1.1. | HTTP/1.1; HTTP/2 framing is not used for raw framing checks. |
| **Through an HTTP proxy** | Plain HTTP uses forward proxy form; HTTPS tunnels via `CONNECT` then negotiates ALPN inside the tunnel. | HTTP/1.1 inside tunnel/forward path. | Plain HTTP plus h2c tunnels via `CONNECT` and speaks HTTP/2 prior knowledge inside the tunnel. |

---

## Quick start

```sh
# Default: HTTPS offers HTTP/2 via ALPN with HTTP/1.1 fallback
vane scan https://app.example.test/

# Force HTTP/1.1 for every scheme (disables h2 ALPN and h2c)
vane scan https://app.example.test/ --http1

# Cleartext HTTP/2 prior knowledge for http:// targets
vane scan http://127.0.0.1:18097/ --h2c

# Also available on send and fuzz
vane send request.txt --url https://app.example.test/ --http1
vane fuzz request.txt --url http://127.0.0.1:18097/ --h2c \
  --list-positions
```

---

## Configuration reference

HTTP protocol settings live in the `[http]` section of a preset or custom TOML
file.

| Config key | CLI equivalent | Default | Behavior |
|---|---|---|---|
| `http2` | `--http1` disables both `http2` and `h2c` | `true` | Enables HTTP/2 over TLS using ALPN (`h2` preferred, `http/1.1` fallback). When disabled, HTTPS uses HTTP/1.1 only. |
| `h2c` | `--h2c` | `false` | Sends cleartext HTTP/2 prior knowledge to `http://` targets. Requires `http2 = true`. |

### Rules and validation

- `--http1` disables both HTTP/2 over TLS and cleartext h2c.
- `--h2c` and `--http1` are mutually exclusive on the command line.
- `h2c = true` with `http2 = false` is invalid and rejected before any network
  activity with a message indicating `http.h2c requires http.http2 = true`.
- On the CLI, `--h2c` requires the resolved preset to have HTTP/2 enabled. All
  built-in presets leave HTTP/2 enabled by default.
- `--h2c` applies to **all** `http://` requests in the run. Do not enable it for
  scans that mix h2c-capable targets with plain HTTP/1.1-only endpoints.
- Built-in presets do not enable h2c by default.
- MCP and preset-driven scans inherit `[http]` settings from the resolved preset.

### Preset examples

Enable HTTP/2 over TLS while leaving cleartext HTTP/1.1 unchanged (the default
behavior):

```toml
[http]
http2 = true
h2c = false
```

Use HTTP/1.1 only for a legacy environment:

```toml
[http]
http2 = false
h2c = false
```

Enable cleartext HTTP/2 for a known h2c-only internal service:

```toml
[http]
http2 = true
h2c = true
```

Check that the profile parses:

```sh
vane phases ./http-profile.toml
```

`vane phases` only checks that the preset TOML parses and shows the resolved
phases; misspelled keys are ignored silently. The `http2`/`h2c` combination is
checked when a scan or fuzz run using the preset starts.
---

## How HTTP/2 behaves across Vane features

### HTTPS scanning and crawling

When `http2 = true` (default), Vane's HTTPS connections offer `h2` followed by
`http/1.1` through TLS ALPN. The server selects the protocol:

- If the server selects `h2`, requests, responses, redirects, cookies, active
  probes, API seed requests, fuzz requests, OAST-associated exchanges, and
  rewrite processing use HTTP/2 framing.
- If the server does not support HTTP/2 or selects HTTP/1.1, the connection uses
  HTTP/1.1 transparently.
- TLS certificate verification, custom CA roots, mutual TLS, TLS version bounds,
  insecure lab mode, proxy tunneling, rate limiting, per-host concurrency,
  timeouts, session cookies, and rewrite rules apply consistently regardless of
  the negotiated HTTP version.

### Cleartext HTTP/2 prior knowledge (h2c)

When `h2c = true`:

- Vane sends HTTP/2 prior knowledge directly on the TCP connection for
  `http://` URLs. It does not send an HTTP/1.1 `Upgrade: h2c` request.
- h2c servers must support prior-knowledge HTTP/2 connections. A server that
  only supports HTTP/1.1 on plain HTTP will reject or fail to parse the
  connection.
- For HTTPS targets, ALPN continues to govern protocol selection; h2c applies to
  cleartext targets only.

> **Important:** h2c is a per-scan global setting for plain HTTP traffic. If a
> scan needs to discover links on an HTTP/1.1-only plain HTTP host alongside an
> h2c-only service, split them into separate scan profiles/targets or use HTTPS
> for the mixed environment.

### `vane send` and `vane fuzz`

Both commands accept `--http1` and `--h2c`. `vane fuzz` resolves `[http]` from
its selected preset; `vane send` has no `--preset` option and uses the default
HTTP settings plus its command-line flags.

- `vane send` uses the negotiated protocol to send the raw request file and
  prints the response status, headers, and body preview. If the test server
  exposes the served protocol in a response header, you can use it to confirm
  whether HTTP/2 or HTTP/1.1 was selected.
- `vane fuzz` applies the same protocol behavior to every fuzz case. Combining
  `--h2c` with a target that does not support prior-knowledge HTTP/2 will cause
  transport errors in fuzz results.

### Proxy behavior

- **HTTPS through proxy:** Vane opens an HTTP/1.1 `CONNECT` tunnel to the proxy,
  performs TLS inside the tunnel, and negotiates ALPN (`h2` or `http/1.1`) with
  the destination. TLS verification and custom TLS settings apply unchanged.
  Proxy authentication is sent only in the `CONNECT` request.
- **h2c through proxy:** When `h2c = true`, plain `http://` destinations are
  tunneled using `CONNECT` and speak HTTP/2 prior knowledge inside the tunnel.
  The proxy sees a `CONNECT` request rather than a forward-proxy HTTP/2 request.
- The proxy hop itself uses HTTP/1.1 for both forward requests and `CONNECT`.

See the [HTTP Proxy Guide](20-proxy.md).

### Raw framing probes and HTTP/1.1 limits

The intrusive framing checks (`A5`: CL.TE, TE.CL, and client-side desync) use
raw HTTP/1.1 bytes and do not use HTTP/2 framing, even when HTTP/2 is enabled
or the target is HTTPS.

- HTTPS raw framing probes establish a TLS connection using the configured TLS
  settings and send HTTP/1.1 raw requests.
- HTTP/2-specific desynchronization is not tested by `A5` checks.

See [HTTP Smuggling and Desync Testing](15-smuggling.md).

### Rewrite rules and normalized responses

Rewrite rules apply through the shared transport path for both HTTP/1.1 and
HTTP/2 exchanges. Response rewrites operate on Vane's normalized response
representation rather than raw HTTP/2 wire frames. See the
[Rewrite Rules Guide](21-rewrite.md).

---

## Local demonstration

The repository includes `examples/http2-demo/` with a local demonstration
recording an HTTPS ALPN listener (`h2` and `http/1.1`) and a cleartext h2c-only
listener. It shows:

- A default HTTPS request negotiated as HTTP/2.
- `--http1` forcing HTTP/1.1.
- An h2c scan that succeeds only with `--h2c`.
- A reflected-XSS scan over the h2c demo listener.

Refer to the demo README for local setup steps. The demo is optional and local
only.

---

## Best practices

- **Keep HTTP/2 enabled over TLS.** ALPN negotiation lets servers choose HTTP/2
  when available and fall back to HTTP/1.1 automatically.
- **Use `--http1` for troubleshooting or legacy compatibility.** Force HTTP/1.1
  when a proxy, WAF, or legacy server misbehaves under HTTP/2 framing, or when
  you need to compare protocol-specific behavior.
- **Enable h2c only for known h2c services.** Never enable h2c globally on
  targets where most plain HTTP endpoints speak HTTP/1.1 only.
- **Validate proxy support before combining h2c and proxies.** Proxies must
  accept `CONNECT` for the h2c destination, and the destination must support
  prior-knowledge HTTP/2.
- **Remember framing checks are HTTP/1.1.** Do not interpret an absence of
  smuggling findings as evidence that HTTP/2 framing is free from desync issues;
  use protocol-specific HTTP/2 testing tools where authorized.
- **Verify protocol behavior with a single request first.** Use a local endpoint
  or diagnostic response header with `vane send` before running a full scan.
- **Keep TLS settings aligned.** HTTP/2 over TLS relies on the same certificate,
  CA, mTLS, and version configuration documented in the
  [HTTPS and TLS Configuration Guide](18-https.md).

---

## Troubleshooting HTTP/2 and h2c

| Symptom | Likely cause | Resolution |
|---|---|---|
| Error that `--http1` and `--h2c` cannot be combined | Mutually exclusive CLI flags. | Choose `--http1` for HTTP/1.1-only behavior or `--h2c` for cleartext HTTP/2 behavior. |
| `http.h2c requires http.http2 = true` | Preset sets `http2 = false` while enabling h2c, or `--h2c` was combined with a custom preset that disabled `http2`. | Set `http2 = true` in the preset or remove `--h2c`. |
| Plain HTTP requests fail when using `--h2c` | Target supports HTTP/1.1 only or does not implement HTTP/2 prior knowledge; h2c uses prior knowledge with no HTTP/1.1 upgrade fallback. | Remove `--h2c` for HTTP/1.1-only plain targets, or switch to HTTPS with ALPN for mixed environments. |
| Connection fails without `--h2c` on an h2c-only server | Server rejects HTTP/1.1 and expects HTTP/2 prior knowledge. | Add `--h2c` for that target. |
| An h2c-enabled scan discovers fewer pages than expected | Some plain HTTP endpoints only support HTTP/1.1 and fail under h2c. | Split mixed targets into separate scans/profiles or restrict h2c to the h2c-only service. |
| HTTPS uses HTTP/1.1 even though HTTP/2 is enabled | Server does not advertise `h2` via ALPN, a TLS-terminating proxy/load balancer downgrades ALPN, or `--http1`/preset disabled HTTP/2. | Confirm server/ALPN configuration and remove `--http1`. ALPN fallback to HTTP/1.1 is normal when the server does not offer h2. |
| Rewrites/cookies/sessions appear different over HTTP/2 | HTTP/2 header normalization can affect header casing and raw framing expectations; rewrite rules operate on normalized responses, and HTTP/2 does not preserve HTTP/1.1 wire framing exactly. | Use case-insensitive header patterns, review examples in [Rewrite Rules Guide](21-rewrite.md), and test behavior with `--http1` for comparison. |
| Proxy scan fails with h2c | Proxy refuses `CONNECT` for the destination, doesn't support tunneling, or requires proxy authentication. | Check proxy support and `--proxy` credentials. See [HTTP Proxy Guide](20-proxy.md). |
| Framing checks (`A5`) do not test HTTP/2 behavior | Raw framing probes are HTTP/1.1-only by design. | Expected limitation. Use dedicated authorized HTTP/2 protocol testing if required. |
| `vane send` response has headers that differ by case over different protocols | Response header normalization and protocol handling differ between HTTP/1.1 and HTTP/2 representations. | Treat HTTP headers case-insensitively and compare behavior rather than raw header casing. |
| TLS/certificate error during HTTP/2 scan | Missing CA/client certificate or TLS version mismatch. | See [HTTPS and TLS Configuration](18-https.md). |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current HTTP/2 and h2c limitations

- **No HTTP/3/QUIC:** Only HTTP/1.1 and HTTP/2 are supported.
- **Prior-knowledge h2c only:** No HTTP/1.1 `Upgrade: h2c` negotiation is sent.
  h2c applies globally to plain HTTP requests within a run.
- **Raw framing probes remain HTTP/1.1:** Intrusive smuggling/desync checks do
  not test HTTP/2 framing.
- **Server push and extended CONNECT:** HTTP/2 server push, extended CONNECT,
  and similar advanced protocol features are not exposed to checks or reports.
- **Protocol metadata in reports:** Reports do not currently expose per-request
  negotiated HTTP protocol metadata; use server/endpoint diagnostics or
  diagnostic headers to verify protocol selection.
- **Proxy hop version:** The proxy hop itself is HTTP/1.1 even when destination
  traffic inside a `CONNECT` tunnel uses HTTP/2.
- **Response rewrite representation:** Response rewrite rules operate on
  normalized response messages rather than raw HTTP/2 frames.
- **No TLS early data/0-RTT controls:** HTTP/2 settings are transport-layer
  negotiation controls and do not expose TLS 0-RTT or protocol-specific tuning.

---

## Related documentation

- [HTTPS and TLS Configuration](18-https.md)
- [HTTP Proxy Guide](20-proxy.md)
- [HTTP Smuggling and Desync Testing](15-smuggling.md)
- [Rewrite Rules Guide](21-rewrite.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Troubleshooting Guide](23-troubleshooting.md)
