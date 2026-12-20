# HTTPS and TLS Configuration Guide

Vane supports HTTPS targets with verified TLS by default and provides
configuration options for internal certificate authorities, mutual TLS, TLS
protocol version bounds, and controlled lab environments with self-signed
certificates.

This guide explains the default TLS behavior, how to configure certificate
trust and client authentication, how TLS options apply across scan, send, fuzz,
proxy, HTTP/2, and raw framing probes, and how to diagnose TLS connection errors.

> **Security:** Certificate verification is enabled by default. Use `--insecure`
> only in isolated lab environments where certificate validation is intentionally
> bypassed for testing. Never disable certificate verification against
> production systems or networks you do not control.

---

## Default HTTPS behavior

- Vane verifies the server certificate chain and hostname for `https://` URLs
  using a bundled Mozilla root certificate store.
- Public HTTPS targets with valid certificates work without additional TLS
  configuration.
- The supported TLS protocol versions are **TLS 1.2** and **TLS 1.3**. By
  default, both are allowed (minimum `1.2`, maximum `1.3`).
- HTTPS connections negotiate HTTP/2 via ALPN and fall back to HTTP/1.1 when the
  server does not offer HTTP/2. You can force HTTP/1.1 with `--http1`.
- The same TLS controls apply to scanning, raw request sending, fuzzing, proxy
  `CONNECT` tunnels, MCP/preset scans, and HTTPS raw framing probes.

### Supported schemes

Vane supports `http://` and `https://` target URLs. Other URL schemes are
rejected as unsupported.

---

## Quick start

```sh
# Standard verified HTTPS scan
vane scan https://app.example.test/ --preset passive

# Send a raw request to an HTTPS target
vane send request.txt --url https://app.example.test/

# Private CA and mutual TLS
vane scan https://internal.example.test/ \
  --ca-file corp-root.pem \
  --client-cert client.pem \
  --client-key client-key.pem

# Lab target with a self-signed certificate, capped at TLS 1.2
vane scan https://self-signed.lab.example/ \
  --insecure \
  --tls-max 1.2
```

TLS flags are available on `vane scan`, `vane send`, and `vane fuzz`. For MCP
and preset-driven scans, configure the `[tls]` section in the selected preset
TOML file.

---

## Configuration reference

TLS settings live in the `[tls]` section of a preset or custom TOML file. The
equivalent CLI flags are shown for convenience.

| Config key | CLI flag | Default | Behavior |
|---|---|---|---|
| `insecure` | `--insecure` | `false` | Disables server certificate chain and hostname verification. Still uses TLS for transport and handshake. Intended only for self-signed lab targets. |
| `ca_file` | `--ca-file <PATH>` | Not set | Adds every PEM certificate in the file to the trusted roots alongside the bundled Mozilla roots. Use for private or enterprise certificate authorities. |
| `client_cert` | `--client-cert <PATH>` | Not set | PEM client certificate chain for mutual TLS. Requires `client_key`. |
| `client_key` | `--client-key <PATH>` | Not set | PEM client private key (PKCS#8, PKCS#1, or SEC1). Requires `client_cert`. |
| `min_version` | `--tls-min <1.2\|1.3>` | Not set (effective `1.2`) | Lowest TLS protocol version accepted. |
| `max_version` | `--tls-max <1.2\|1.3>` | Not set (effective `1.3`) | Highest TLS protocol version accepted. |

### Version value syntax

- Use `1.2` or `1.3` in TOML and CLI documentation examples.
- On the CLI, spellings such as `tls1.2` or `tls12` are also accepted for
  convenience, but plain `1.2` and `1.3` are least ambiguous.
- If both minimum and maximum are set, the minimum must be less than or equal to
  the maximum.

### Preset example

```toml
# internal-tls.toml
[selection]
passive = true
light_active = true

[tls]
ca_file = "/etc/vane/certs/corporate-root.pem"
client_cert = "/etc/vane/certs/assessment-client.pem"
client_key = "/etc/vane/certs/assessment-client-key.pem"
min_version = "1.2"
max_version = "1.3"
```

```sh
vane phases ./internal-tls.toml
vane scan https://internal.example.test/ \
  --preset ./internal-tls.toml \
  --out reports/internal-tls
```

`vane phases` only checks that the preset TOML parses and shows the resolved
phases; misspelled keys are ignored silently. Certificate, key, and CA files are
checked when a scan or fuzz run using the preset starts.
> **Tip:** File paths in presets are resolved by the Vane process. Use absolute
> paths in CI jobs, shared presets, and containers.

---

## Common TLS tasks

### Connect to a public HTTPS target

No TLS flags are required:

```sh
vane scan https://app.example.test/ --out reports/public-site
```

Vane verifies the certificate chain and hostname using its bundled root store
and offers HTTP/2 with HTTP/1.1 fallback.

### Trust a private certificate authority

When the target uses certificates issued by an internal or enterprise CA,
supply a PEM file containing the trusted root or intermediate certificates:

```sh
vane scan https://internal.example.test/ \
  --ca-file /etc/ssl/certs/internal-root-ca.pem \
  --out reports/internal
```

`ca_file` adds the supplied certificates to the Mozilla roots rather than
replacing them, so public HTTPS resources contacted during the same scan (for
example a public sign-in redirector) remain trusted.

Notes:

- The file must contain one or more PEM-encoded CA certificates.
- An empty or missing CA file fails validation before any network work.
- The target server should send its full certificate chain where possible. If a
  server does not send required intermediate certificates, clients may fail
  verification unless you also include the intermediate in the CA file.

### Connect to a mutual TLS (mTLS) target

For applications that require client certificates in addition to verifying the
server:

```sh
vane scan https://mtls.example.test/ \
  --ca-file /etc/ssl/certs/internal-root-ca.pem \
  --client-cert /etc/vane/certs/client-chain.pem \
  --client-key /etc/vane/certs/client-key.pem \
  --out reports/mtls
```

- `--client-cert` supplies a PEM certificate chain.
- `--client-key` supplies the matching PEM private key. Supported key encodings
  include PKCS#8, PKCS#1, and SEC1.
- Both flags must be provided together. Supplying only one fails validation
  before network work.
- The server must trust the client certificate authority.
- `--insecure` disables **server** verification only. If the server requires a
  client certificate, you must still supply a valid `--client-cert` and
  `--client-key` pair.

> **Security:** Private keys grant authentication to the target environment.
> Store them with restrictive permissions, avoid embedding them in container
> images or source control, and rotate them according to your organization's
> credential policy.

### Restrict or allow specific TLS versions

For environments with specific protocol requirements:

```sh
# Require TLS 1.3
vane scan https://app.example.test/ --tls-min 1.3 --out reports/tls13

# Allow only TLS 1.2
vane scan https://legacy.example.test/ --tls-max 1.2 --out reports/tls12
```

If the server does not support any version in the configured range, the TLS
handshake fails and the scan reports a connection error.

### Test a self-signed lab target

```sh
vane scan https://self-signed.lab.example/ \
  --insecure \
  --tls-max 1.2 \
  --out reports/lab
```

`--insecure` skips certificate chain and hostname verification, but Vane still
uses a TLS handshake and encrypts the connection. It is logged as an insecure
TLS configuration (the warning is visible only when logging is enabled at
warning level or higher, for example `RUST_LOG=warn`) and is never enabled by a
built-in preset.

> **Warning:** Do not use `--insecure` for production or shared-network targets.
> A self-signed target combined with `--insecure` is appropriate only in an
> isolated lab where credential interception and traffic manipulation are not a
> concern.

### Verify a private-CA or mTLS target with `vane send`

```sh
vane send request.txt \
  --url https://internal.example.test/ \
  --ca-file corp-root.pem \
  --client-cert client.pem \
  --client-key client-key.pem
```

`vane send` uses the same TLS configuration and prints the status, headers, and
body preview, which is useful for confirming trust chain or client-certificate
setup before running a full scan.

### Use TLS settings with fuzzing

```sh
vane fuzz request.txt \
  --url https://internal.example.test/ \
  --ca-file corp-root.pem \
  --client-cert client.pem \
  --client-key client-key.pem \
  --position param_url:q \
  --payload hello \
  --match-status 200
```

TLS validation failures stop the fuzz run before any payloads are sent.

---

## How TLS applies across Vane features

### Scanning and crawling

All scan traffic—initial crawl, login requests, redirects, passive checks,
active probes, API seed requests, re-authentication, OAST-triggering probes, and
rewrite-processed exchanges—uses the resolved TLS configuration.

### Proxy connections

When an upstream proxy is configured, HTTPS requests are tunneled using an
HTTP/1.1 `CONNECT` request and then the normal TLS handshake occurs inside the
tunnel. Inside the tunnel:

- Certificate verification, custom CA roots, client certificates, TLS version
  bounds, and lab insecure mode apply unchanged.
- ALPN HTTP/2 negotiation and HTTP/1.1 fallback apply inside the tunnel.
- Proxy authentication credentials are sent only in the `CONNECT` request and
  are not forwarded to the destination inside the tunnel.

See the [HTTP Proxy Guide](20-proxy.md).

### HTTP/2 over TLS

When HTTP/2 is enabled (the default), HTTPS connections offer `h2` and
`http/1.1` via ALPN. TLS verification and all custom TLS settings apply to
HTTP/2 connections identically. Use `--http1` to disable HTTP/2 negotiation and
force HTTP/1.1. See the [HTTP/2 and h2c Guide](19-http2.md).

### HTTPS raw framing probes

Intrusive framing checks (`A5` smuggling and client-side desync) send raw
HTTP/1.1 bytes over HTTPS using the same TLS configuration. Each HTTPS raw probe
establishes a fresh TLS connection before sending its bytes.

- Raw framing probes remain HTTP/1.1; HTTP/2 framing is not tested.
- Custom CA files, client certificates, TLS version bounds, and insecure mode
  apply.
- Fresh TLS handshake latency is part of probe timing; review timing evidence in
  that context.

### MCP and preset-driven scans

MCP tool calls and CLI scans using `--preset` inherit `[tls]` from the resolved
preset. There are no per-tool TLS flags on MCP scan tools; configure TLS in the
preset TOML used for the server or passed to the tool call.

---

## Certificate and key validation

Vane validates TLS configuration before sending network traffic. The following
conditions produce clear errors naming the setting or file:

- Missing CA file, unreadable CA file, or empty CA file.
- Invalid CA certificate content.
- Only `client_cert` supplied without `client_key`, or vice versa.
- Missing, unreadable, empty, or invalid client certificate or private key.
- Unsupported TLS version string.
- Minimum TLS version greater than maximum TLS version.

Validation errors occur before crawling, connecting to a proxy, or sending
payloads, and do not write scan reports.

---

## Best practices

- **Keep verification enabled.** Use `--ca-file` to add private roots rather
  than disabling verification. Reserve `--insecure` for isolated labs.
- **Use complete certificate chains.** Include intermediate certificates in
  server configuration or the supplied CA bundle when servers do not send the
  full chain.
- **Protect private keys.** Restrict file permissions on client key files, use
  secret mounts in CI/containers, and never commit keys to source control.
- **Use least-privilege client certificates.** Issue dedicated mTLS certificates
  for assessment workflows with appropriate validity periods and renewal
  processes.
- **Set protocol bounds deliberately.** Default TLS 1.2 + TLS 1.3 support is
  appropriate for most environments. Restrict versions only when target policy
  or lab requirements demand it.
- **Check proxy and ALPN interactions.** If HTTPS works directly but fails
  through a proxy, review `CONNECT` behavior and TLS options on the proxy side.
- **Verify with `vane send` first.** For new private-CA or mTLS targets, send a
  single request to confirm certificate/chain setup before launching a full
  crawl.
- **Treat insecure mode as an exception.** Document any lab or test environment
  where `--insecure` is used and remove the setting before testing production
  systems.

---

## Troubleshooting TLS and HTTPS

| Symptom | Likely cause | Resolution |
|---|---|---|
| Certificate error: unknown issuer / unable to verify certificate chain | Server uses a private CA not present in the default trust store, server chain is incomplete, or `ca_file` points to the wrong CA. | Supply the correct CA bundle with `--ca-file` or `[tls] ca_file`. Ensure the file contains the issuing root/intermediate PEM certificate and server sends the full chain where possible. |
| Hostname verification error | Certificate SAN does not match the hostname or IP used in the URL, or the target was reached through an alias/redirect to a different name. | Use the certificate's valid DNS hostname in the URL. Do not disable verification for production systems; resolve DNS/SNI configuration with the target owner. |
| `--insecure` works but normal verification fails | Expected behavior: insecure mode skips chain/hostname verification. | Treat as a configuration signal and configure the correct CA/hostname instead of relying on insecure mode. |
| mTLS handshake fails | Missing client certificate/key pair, key does not match certificate, server does not trust client CA, client certificate expired, or key format unsupported/encrypted. | Supply both `--client-cert` and `--client-key`. Confirm the certificate chain, key match, expiry, and that the server trusts the issuing CA. Use supported PEM key encodings (PKCS#8, PKCS#1, SEC1). |
| Config error about `client_cert`/`client_key` before scan starts | Only one of the pair supplied, or missing/empty/invalid file. | Provide both flags/files together and verify PEM content and permissions. |
| TLS version handshake failure | Server only supports a version excluded by `min_version`/`max_version`, or version bounds are inverted or invalid. | Use `--tls-min 1.2 --tls-max 1.3` for broad compatibility, or match the target's supported version. Ensure minimum is not greater than maximum. |
| Timeout during TLS handshake | Network path, firewall, proxy, or TLS inspection delay; client certificate prompts not supported; target slow. | Verify TCP reachability, proxy `CONNECT` behavior, and target health. Increase request timeout if appropriate. |
| HTTPS works with `vane send` but not in `vane scan` | Preset contains different `[tls]` settings, session login lands on a different host, or scan uses a proxy/HTTP version flag not passed to `send`. | Compare the preset `[tls]` section and CLI flags across commands. Remember preset settings apply to scan unless overridden on CLI. |
| HTTPS target through proxy fails | Proxy requires auth, blocks `CONNECT`, enforces its own trust, or tunnel timeout occurs. | Check proxy credentials/URL and proxy logs. See [HTTP Proxy Guide](20-proxy.md). TLS verification still happens inside the tunnel using Vane TLS settings. |
| Raw HTTPS framing probes behave differently from HTTP | Each probe performs a fresh TLS handshake and uses HTTP/1.1 raw framing; TLS latency affects timing. | Account for handshake latency in timing interpretation and verify target supports HTTP/1.1 over TLS. |
| Scan reports unencrypted communications finding on a site you believe is HTTPS | Start URL or redirects use `http://`, or some resources are fetched over plain HTTP. | Verify the scan start URL scheme and redirect chain. Use HTTPS URLs and avoid HTTP redirects to HTTPS where the initial request is audited as cleartext. |
| Multiple TLS/cipher/OCSP controls requested | Not configurable in this release. | Use network/system-level TLS policy tools alongside Vane; see limitations below. |
| Client private key is encrypted/password-protected | Vane expects directly usable PEM private keys and does not prompt for key passphrases. | Decrypt/provision the key through your secret-management workflow in a protected file for the scan process. |
| MCP scan fails TLS against internal CA | Preset configured for server startup/per-call does not include the needed `[tls]` settings, or paths are not readable by the server process. | Put CA/client paths in the preset TOML passed to `vane mcp` or the tool call, using paths readable by the Vane server process. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current TLS limitations

- **Protocol versions:** TLS 1.2 and TLS 1.3 are supported. Older protocols
  (TLS 1.0/1.1, SSLv3) are not supported.
- **Trust model:** Default trust uses bundled Mozilla roots; `ca_file` adds
  private roots, and `insecure` disables server verification. CRL/OCSP
  revocation policy controls are not configurable.
- **Cipher suites:** Custom cipher-suite selection is not exposed.
- **Client keys:** PEM client certificates and private keys in PKCS#8, PKCS#1,
  or SEC1 form are supported. Interactive passphrase prompts and encrypted-key
  unlocking are not built in; PKCS#12 bundles must be converted to PEM files.
- **HTTP version:** HTTP/3/QUIC is not supported. HTTPS supports HTTP/2 via ALPN
  with HTTP/1.1 fallback, and raw framing probes remain HTTP/1.1.
- **Raw framing probes:** HTTPS raw probes perform a fresh TLS handshake and do
  not test HTTP/2 framing.
- **Certificate pinning:** Vane verifies certificate chains against trusted
  roots and hostnames; custom certificate-pinning policies are not configurable.

---

## Related documentation

- [HTTP/2 and h2c Guide](19-http2.md)
- [HTTP Proxy Guide](20-proxy.md)
- [HTTP Smuggling and Desync Testing](15-smuggling.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Troubleshooting Guide](23-troubleshooting.md)
