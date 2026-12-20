# Out-of-Band Testing Guide

Out-of-band application security testing (OAST) is used to detect
vulnerabilities that cannot be confirmed from the immediate HTTP response.
Examples include server-side request forgery, blind XML external entity
processing, blind command injection, Log4Shell-style JNDI lookups, expression
injection, and template or runtime code execution.

Vane includes a self-hosted DNS and HTTP callback listener for these classes.
This guide explains how OAST works in Vane, how to configure the listener for
local and remote targets, how to review callback evidence, and how to diagnose
missing callbacks.

---

## How OAST works in Vane

When an active check requires out-of-band confirmation and OAST is enabled:

1. **Vane prepares the listener.** If no listener is running for the scan, Vane
   binds the configured DNS and HTTP addresses and reports the listener
   addresses in progress output.
2. **Vane generates a unique callback address.** Each payload receives a unique
   identifier. Depending on the configured addressing mode, the identifier is
   carried in the HTTP URL path or in a generated hostname under the configured
   zone.
3. **Vane sends probes containing the callback address.** Depending on the
   check type, the callback may be triggered through DNS resolution, an HTTP
   request, an XML entity, a JNDI lookup, a template expression, or a runtime
   command.
4. **Vane records interactions.** DNS queries for a registered payload ID and
   HTTP requests that carry a registered ID are recorded with protocol, remote
   address, detail, and timestamp.
5. **Vane correlates callbacks to findings.** In-flight checks wait briefly for
   callbacks. After the active stage completes, Vane checks for late callbacks
   that arrived after an individual wait window and still associates them with
   the original URL, parameter, and issue metadata.
6. **Vane includes callback evidence in reports.** Findings carry the callback
   protocol, remote address, and request/detail text in HTML, JSON, and MCP
   output.

### Example interaction flow

```text
Check for SSRF / XXE / command execution / JNDI / expression evaluation
                         |
                         |  unique callback id + target location
                         v
                   Target application
                         |
            DNS lookup or HTTP request to OAST listener
                         |
                         v
          Vane OAST listener records interaction
                         |
        in-flight wait or late callback correlation
                         v
             Finding + evidence in reports
```

> **Note:** Vane's OAST listener is self-hosted and does not require an external
> callback service. It supports DNS and HTTP callbacks. LDAP, RMI, and SMTP
> catch-all servers are not included; JNDI-style checks are confirmed through
> DNS or HTTP interactions.

---

## Quick start

### Built-in profiles with OAST

| Preset | OAST enabled by default | Notes |
|---|:---:|---|
| `passive` | No | Passive checks only. |
| `light` | No | Light active profile; OAST-required checks remain inactive. |
| `ci` | No | Bounded fast CI profile; OAST disabled. |
| `medium` | Yes | Adds `A3` blind checks and `A4` timing checks. |
| `intrusive` | Yes | Full tier including `A5` framing checks. |
| `deep` | Yes | Full tier with larger crawl limits and deeper nested input testing. |

Run an OAST-enabled medium scan:

```sh
vane scan https://app.example.test/ \
  --preset medium \
  --out reports/medium
```

Verify that the selected profile enables OAST and the expected phases:

```sh
vane phases medium
```

Progress output reports the listener when it starts, for example:

```text
· OAST listener: dns=127.0.0.1:38211 http=127.0.0.1:41882
```

The exact ports depend on the bind configuration. With an ephemeral port (`:0`),
Vane selects available ports automatically.

### Custom OAST-enabled profile

Use a custom TOML preset when you want light active checks plus OAST, fixed
listener ports, a custom zone, or a different wait window.

```toml
# oast-profile.toml
[selection]
passive = true
light_active = true
medium_active = false
intrusive_active = false

[oast]
enabled = true
zone = "oast.vane.test"
wait_ms = 1500
dns_bind = "127.0.0.1:15353"
http_bind = "127.0.0.1:18080"

[execution]
max_requests_per_second = 25.0
```

```sh
vane scan http://127.0.0.1:18081/ \
  --preset ./oast-profile.toml \
  --out reports/oast
```

### Nuclei `interactsh` templates

When you scan with a Nuclei template that references `interactsh` placeholders,
the CLI automatically enables the OAST listener if it was disabled in the
chosen preset and prints a message such as:

```text
· OAST listener enabled for Nuclei interactsh placeholders
```

See [Nuclei Template Compatibility](17-nuclei.md) for template syntax and OAST
matching details.

---

## Listener configuration reference

Configure the listener in the `[oast]` section of a preset or custom TOML file.

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Enables the listener when a selected check requires callbacks. Setting `enabled = false` keeps OAST-dependent checks inactive. |
| `zone` | `"oast.vane.test"` | Base domain suffix used for generated callback hostnames (`<id>.<zone>`). Trailing dots are trimmed. |
| `advertised_host` | Not set | Switches to hostname routing. Only the port is used: callback URLs become `http://<id>.<zone>:<port>/`, where `<port>` is the port given here or, if none, the bound HTTP port. The host part is ignored, so `<id>.<zone>` must resolve to the Vane host. When omitted, loopback URL-path routing is used. |
| `wait_ms` | `1200` | Milliseconds an in-flight check waits for callbacks. Increase for slow networks or targets; late callbacks after the wait are still correlated before consolidation. |
| `dns_bind` | `"127.0.0.1:0"` | Local UDP address and port for DNS callbacks (UDP only). Port `0` chooses an ephemeral port. Use `0.0.0.0:<port>` when the target or a container port mapping must reach it. |
| `http_bind` | `"127.0.0.1:0"` | Local TCP address and port for HTTP callbacks. Port `0` chooses an ephemeral port. Use `0.0.0.0:<port>` when the target or a container port mapping must reach it. |

### Loopback mode versus advertised-host mode

| Mode | Configuration | Generated callback values | Intended use |
|---|---|---|---|
| **Loopback / path routing** | Leave `advertised_host` unset or empty. | HTTP URL: `http://<bound-host>:<http-port>/<payload-id>`; DNS domain: `<payload-id>.<zone>`. | Local demos, local demo targets, and environments where the target can reach the Vane host on loopback. |
| **Advertised host / hostname routing** | Set `advertised_host = "198.51.100.10:8080"` or a hostname. | HTTP URL: `http://<payload-id>.<zone>:<port>/`; authority: `<payload-id>.<zone>:<port>`. If no port is supplied, the bound HTTP listener port is used. | Remote targets that can resolve the callback zone and route HTTP back to the Vane host. |

> **Important:** A loopback callback address only works when the target can
> reach the Vane process's loopback interface—typically a local demo target on
> the same machine. For any remote or containerized target, configure
> `advertised_host` and ensure the teardown network can route both DNS queries
> and HTTP callbacks to the listener.

---

## Configuring OAST for remote targets

Follow this checklist when assessing a target that is not running on the same
machine as Vane.

### 1. Choose a callback domain and address

- Use a dedicated domain or subdomain for callback hostnames, for example
  `oast.example.net`.
- Set `[oast] zone` to that domain.
- Decide which public address and port the target will reach. The listener
  speaks HTTP on `http_bind`; a port such as `8080` or `80` is common.

### 2. Bind the listeners on reachable interfaces

By default Vane binds both listeners to `127.0.0.1`. For remote callbacks,
bind to the interface or wildcard address reachable from your network:

```toml
[oast]
enabled = true
zone = "oast.example.net"
advertised_host = "203.0.113.25:8080"
dns_bind = "0.0.0.0:5353"
http_bind = "0.0.0.0:8080"
wait_ms = 2000
```

- Use ports above `1024` unless the process has permission to bind privileged
  ports.
- If you use a non-standard DNS port from remote resolvers, ensure the target's
  network can query that port or place a standard DNS forwarder in front of the
  listener.
- With fixed ports, ensure only one scan uses them at a time, or leave port `0`
  and map ports externally.

### 3. Configure DNS for the callback zone

The target obtains `<payload-id>.<zone>` hostnames from Vane's probes. Choose
how those names are handled:

- **HTTP callbacks:** create a wildcard record so the names resolve to the Vane
  host, for example `*.oast.example.net.  IN  A  203.0.113.25` (add `AAAA` for
  IPv6). DNS queries are then answered by your DNS provider, so Vane records
  only the HTTP callbacks.
- **DNS callbacks:** delegate the zone to the Vane host (an `NS` record pointing
  to it) and bind `dns_bind` to UDP port `53`. Vane records each query but does
  not answer with an address, so HTTP callbacks to the same names will not
  resolve in this setup.

If you test through an internal resolver, verify resolution from the target
network, not only from your workstation.

### 4. Configure `advertised_host`

Set `advertised_host` to switch to hostname routing and choose the HTTP
callback port:

```toml
[oast]
advertised_host = "203.0.113.25:8080"
```

Vane builds callback URLs as `http://<payload-id>.<zone>:8080/`. Only the port
is taken from `advertised_host`; the host part is not used. Make sure the
generated hostnames resolve to the host running the listener.

### 5. Allow network traffic

Verify that the following traffic is permitted:

| Path | Traffic |
|---|---|
| Target to Vane host | DNS queries for `*.<zone>` (UDP, delegated zone only). |
| Target to Vane host | HTTP requests to the configured HTTP callback port. |
| Vane host | No outbound callback traffic is required; the target initiates callbacks. |
| Target egress | The application's runtime must be permitted to perform outbound DNS lookups and HTTP requests to the callback destination. Some applications restrict egress; a lack of callback may reflect network policy rather than absence of vulnerability. |

### 6. Validate with a controlled request

Before relying on callback detections in an assessment, confirm reachability
from the target environment. You can generate callback payload values using the
MCP `mint_oast_payload` tool, or run a scan against a local demo target such as
`examples/oast-demo/` to verify the listener itself.

> **Security:** The listener is a lightweight callback recorder, not a hardened
> public-facing service. Expose only the required DNS and HTTP ports, restrict
> access at the network layer where possible, and shut down scans and listeners
> when testing finishes. Do not send credentials, secrets, or sensitive internal
> data in callback payload paths or labels.

---

## OAST-enabled checks and findings

The following check families use OAST callbacks:

| Finding type | Rule ID | Minimum tier/phase | Confirmation method |
|---|---:|---|---|
| External service interaction (HTTP) | `3146256` | Light (`A2`) with OAST; medium by default | HTTP callback from the target to a generated URL. |
| XML external entity injection | `1049600` | Light (`A2`) with OAST; medium by default | Callback triggered by external entity resolution when an XML request body is available. |
| OS command injection | `1048832` | Medium (`A3`) | HTTP callback caused by injected command execution. |
| External service interaction (DNS) | `3146240` | Medium (`A3`) | DNS or HTTP callback caused by an evaluated JNDI/Log4Shell-style lookup. |
| Expression language injection | `1052448` | Medium (`A3`) | DNS or HTTP callback caused by OGNL or SpEL object-graph evaluation. |
| Server-side template injection | `1052800` | Medium (`A3`) | HTTP callback caused by template-engine command execution. |
| Server-side includes injection | `9000312` | Medium (`A3`) | HTTP callback caused by SSI directive execution. |
| PHP code injection | `1051648` | Medium (`A3`) | HTTP callback from executed PHP payload behavior. |
| Server-side JavaScript code injection | `1051904` | Medium (`A3`) | HTTP callback from executed server-side JavaScript. |
| Perl code injection | `1052160` | Medium (`A3`) | HTTP callback from executed Perl code. |
| Ruby code injection | `1052416` | Medium (`A3`) | HTTP callback from executed Ruby code. |
| Python code injection | `1052432` | Medium (`A3`) | HTTP callback from executed Python code. |

### What makes an OAST finding high confidence

OAST-backed findings are reported with `certain` confidence because the target
produced a callback carrying a unique identifier that Vane generated for that
specific probe. This differs from reflection or signature-only findings, which
may require interpretation.

The callback proves that the target processed the payload and attempted an
outbound interaction. It does not by itself prove the full exploitability or
business impact of the issue. Evaluate scope, privileges, network position, and
affected data as part of your normal triage.

### Evidence included in reports

- **HTML report:** findings include an "Out-of-band evidence" block listing
  protocol, remote address, and request detail, along with request/response
  evidence exchanges.
- **JSON report:** each finding includes `oast_count` and an `oast` array.
  Each callback row provides `payload_id`, `protocol`, `remote`, and `detail`.
- **CLI summary:** findings with callbacks appear under
  `out-of-band confirmations` with a list of callback protocols.
- **MCP findings:** finding rows include `oast_count` and callback details.

### Late callbacks and consolidation

If a target performs the callback slowly, the interaction may arrive after the
per-check wait window. Vane checks for unreported interactions after the active
stage and converts them into findings anchored to the original URL and
parameter. If an in-flight result and a late callback refer to the same issue,
URL, and parameter, they consolidate into one finding with combined evidence.

---

## Using OAST through MCP

The MCP server provides a shared callback listener and tools for manual
workflows:

| Tool | Purpose |
|---|---|
| `mint_oast_payload` | Generates one or more unique OAST callback payloads. Arguments: `count` (1–32, default `1`) and optional `label` (default `"mcp"`). Returns the listener `zone`, `dns_addr`, `http_addr`, and each payload's `id`, `domain`, `url`, and `authority`. |
| `list_oast_interactions` | Reports whether the shared listener is active and returns all observed callbacks with `payload_id`, `protocol`, `remote`, and `detail`. |

The shared MCP listener starts lazily on the first `mint_oast_payload` call and
uses the `[oast]` settings from the server's default preset (`vane mcp
--preset <id-or-path>`). Scans started through `start_scan` or `run_dsl_checks`
use their own per-scan listener; those callback results appear on the scan's
findings, not in `list_oast_interactions`.

```sh
vane mcp --preset medium
```

See the [MCP Server Guide](11-mcp.md) for client setup, task workflows, and
security considerations.

---

## Example: local OAST workflow

The repository includes a local OAST demonstration target with planted SSRF,
command-injection, and JNDI-style callback behaviors.

From the repository root:

```sh
# Terminal 1: start the local demo target
python3 examples/oast-demo/target.py 18081

# Terminal 2: run an OAST-enabled scan
vane scan http://127.0.0.1:18081/ \
  --preset examples/oast-demo/preset.toml \
  --out /tmp/oast-report
```

The demo preset enables OAST on fixed loopback ports. Expected output includes
listener addresses, three out-of-band confirmations for command injection,
DNS-based external service interaction, and HTTP-based external service
interaction, and report files under `/tmp/oast-report.*`.

> **Note:** The crawler issues GET requests, so the local demo does not exercise
> blind XXE (which requires an XML request body). Use API seeding, `vane send`,
> or an application workflow that submits XML when validating XXE behavior.

---

## Best practices for OAST assessments

- **Enable OAST intentionally.** OAST increases scan depth and wait time. Use
  `medium` only when callback-backed checks are appropriate for the target and
  your authorization permits outbound interactions.
- **Keep callback zones isolated.** Use a dedicated domain or subdomain and DNS
  wildcard for assessment callbacks. Log and monitor listener traffic where
  appropriate.
- **Use reachable network names.** Confirm that the target can resolve
  `<id>.<zone>` and connect to the HTTP callback port before scanning.
- **Size wait windows to the environment.** Local targets typically respond
  quickly; remote or egress-filtered targets may need a larger `wait_ms`.
- **Do not rely on callbacks alone for impact.** Treat callback evidence as
  confirmation of execution/interaction and complete normal manual impact
  analysis.
- **Keep listener ports conflict-free.** Fixed ports simplify demos and
  firewall rules but prevent concurrent scans from binding the same ports. Use
  ephemeral ports or separate hosts/ports for parallel jobs.
- **Close exposures when finished.** Stop scans and remove temporary firewall
  or DNS forwarding rules that are no longer required.

---

## Troubleshooting OAST

| Symptom | Likely cause | Resolution |
|---|---|---|
| No listener is started and no OAST checks run | The preset has `[oast] enabled = false` (for example `passive`, `light`, or `ci`), or no selected check requires OAST. | Run `vane phases <preset>` to check OAST status. Use `medium`, `intrusive`, or `deep`, or create a custom preset with `enabled = true`. |
| Listener fails to bind | Address already in use, insufficient permissions for a low port, or invalid bind address. | Use ports above `1024` or `:0` for ephemeral ports, and ensure no other process or scan is bound to fixed ports. |
| Target cannot reach callback URLs | Callback URL uses loopback (`127.0.0.1`), listener is bound to loopback, DNS wildcard is missing, or firewall/NAT blocks callback traffic. | Set `advertised_host`, bind to a reachable interface (`0.0.0.0:<port>`), publish wildcard DNS for the zone, and allow inbound DNS/HTTP from the target network. |
| DNS callbacks work but HTTP callbacks do not | HTTP egress is restricted, wrong port in `advertised_host`, or wildcard hostname resolves to an unreachable address. | Confirm target egress rules, verify the advertised port matches the reachable listener mapping, and resolve a generated hostname from the target network. |
| No callback for a suspected blind issue | The target is not vulnerable, the input point is not eligible, OAST is off, or the application's outbound DNS/HTTP is blocked. | Confirm the active profile and check phase, verify a controlled callback is possible from the target environment, and test the input manually with a known callback URL where authorized. |
| Callback arrives after a check finishes | Network latency or target processing exceeded `wait_ms`. | Vane normally correlates late callbacks before consolidation; increase `wait_ms` to reduce timing variance and check reports again. Callbacks arriving after the scan process exits cannot be captured. |
| Unexpected or unrelated callback entries appear | DNS/HTTP noise or unrelated host queries reaching the listener. | Vane records registered payload IDs for findings; unrelated noise does not produce findings. Use a dedicated zone and unique payload IDs to keep attribution clear. |
| Listener is active but `list_oast_interactions` is empty | Using MCP: no callback has reached the shared listener yet, or callbacks belong to a separate scan task's own listener. | Verify the payload URL/host is reachable, trigger the callback from the target, and inspect the scan task findings for per-scan callback results. |
| `interactsh` template scan has no callbacks | Target cannot reach the listener, OAST template matcher conditions are not satisfied, or template was skipped due to validation issues. | Review progress output for listener startup and template skip messages. Confirm `[oast]` addressing and template validity; see [Nuclei Template Compatibility](17-nuclei.md). |

For additional diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current OAST limitations

- **Protocols:** DNS and HTTP callbacks only. LDAP, RMI, and SMTP catch-all
  listeners are not included.
- **External callback services:** Vane uses its self-hosted listener; an
  external `interactsh` client adapter is not built in. Nuclei `interactsh`
  placeholders are supported through Vane's listener.
- **Public deployment hardening:** The listener is designed for assessment
  callbacks, not as a general-purpose internet service. Restrict exposure and
  use isolated callback infrastructure.
- **Callbacks after process exit:** Correlation happens during the scan and
  before report generation. Callbacks arriving after the scan has fully exited
  are not retroactively added.
- **Impact assessment:** Callback evidence confirms interaction or evaluation;
  exploitability and business impact still require manual assessment.

---

## Related documentation

- [Detection Catalog](03-detection-catalog.md)
- [Java Expression and JNDI Testing](14-gadgets.md)
- [Check Coverage and Tuning Guide](16-check-corpus.md)
- [MCP Server Guide](11-mcp.md)
- [Troubleshooting Guide](23-troubleshooting.md)
