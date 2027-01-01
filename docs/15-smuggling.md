# HTTP Smuggling and Client-Side Desync Testing

HTTP request smuggling and client-side desync vulnerabilities arise when
front-end and back-end HTTP components interpret message boundaries differently.
An intermediary may forward excess bytes as the start of another request, or a
connection may remain desynchronized after a specially crafted request.

Vane includes intrusive framing integrity checks for these classes:

- HTTP request smuggling timing behavior for **CL.TE** framing.
- HTTP request smuggling timing behavior for **TE.CL** framing.
- Both of these with **disguised `Transfer-Encoding`** headers (TE.TE).
- **CL.0**: servers that take the body of a request for the next request.
- **HTTP/2 downgrades** (H2.TE and H2.CL): front ends that rewrite HTTP/2
  requests as HTTP/1.1 without checking their length headers.
- **Client-side desync** behavior based on early responses to a crafted POST
  request.

This guide explains how to enable these checks safely, how to interpret their
findings, and how to follow up manually.

> **Warning — intrusive testing only:** These checks send deliberately
> ambiguous or malformed HTTP framing and are enabled only by `intrusive` and
> `deep` profiles (or custom profiles that set `intrusive_active = true`). They
> can trigger WAF/IPS alerts, distort load-balancer state, or disrupt shared
> infrastructure if misused. Run them only against systems you are explicitly
> authorized to test, preferably in a controlled staging environment with a
> defined testing window.

---

## What Vane tests

All framing checks run under phase **`A5`** at **Host scope**: Vane runs
one probe set per discovered scheme, host, and port instead of repeating probes
for every crawled page.

| Finding | Rule ID | Phase | Confidence | What the check evaluates |
|---|---:|---|---|---|
| **HTTP request smuggling (CL.TE)** | `9000200` | `A5` | `firm` | Whether a request with conflicting `Content-Length` and chunked framing causes parser disagreement consistent with CL.TE, indicated by a stalled probe while a well-formed control request to the same target receives a response. |
| **HTTP request smuggling (TE.CL)** | `9000201` | `A5` | `firm` | Whether conflicting chunked framing produces timing behavior consistent with TE.CL parser disagreement, compared against a control request that receives a response. |
| **Client-side desync** | `9000202` | `A5` | `firm` | Whether a crafted POST body is interpreted as an additional request on the same connection, producing more than one final HTTP response. |
| **HTTP request smuggling (disguised Transfer-Encoding)** | `9000203` | `A5` | `firm` | The CL.TE and TE.CL probes with headers such as `Transfer-Encoding: xchunked`, a space before the colon, or a second header line. |
| **HTTP request smuggling (CL.0)** | `9000204` | `A5` | `firm` | Whether a request line hidden in a body changes the answer to the next request on the same connection. |
| **HTTP request smuggling (HTTP/2 downgrade)** | `9000205` | `A5` | `firm` | Whether HTTP/2 requests with an unfinished chunked body or a too large `Content-Length` stall, while consistent ones are answered. |

### Detection approach at a high level

Every probe carries the headers of `[http.headers]` that identify the scan, but
no credentials; see [sessions](07-sessions.md).

- **Timing checks (CL.TE and TE.CL):** Vane sends a probe with conflicting
  framing headers and measures whether the connection stalls without a complete
  response. To reduce false positives from unreachable or slow targets, a
  finding is reported only when a normal, well-formed control POST to the same
  target receives a response (any status) within the same timeout window.
- **CL.0:** Vane sends a POST and a normal GET on one connection. The body of the
  POST holds the start of a request for an address that does not exist. If the
  GET is answered the way that address is, and normally when the body is
  harmless, the server did not read the body. The page, `/`, `/favicon.ico`,
  and `/robots.txt` are tried.
- **HTTP/2 downgrade:** tested when the server offers HTTP/2 over TLS. The probe
  must stall and the consistent request must be answered, twice.
- **Client-side desync:** Vane sends a POST whose body is structured to look
  like a following request. If the server consumes the body correctly, one
  response is returned. If the server answers early and leaves the body in the
  connection for a back-end parser, two final responses are observed and the
  check reports a desync finding.

Vane's framing checks are **detection probes**. They identify parser
disagreement and do not attempt to smuggle a second user's request, poison a
shared connection, or exploit the condition.

---

## Availability and enabling

### Built-in presets

| Preset | `A5` framing checks |
|---|:---:|
| `passive` | No |
| `light` | No |
| `ci` | No |
| `medium` | No |
| `intrusive` | Yes |
| `deep` | Yes |

Verify the enabled phases for a selected profile:

```sh
vane phases intrusive
vane phases deep
```

Both profiles list `A5` in the output. `light`, `medium`, and `ci` do not.

### Custom preset for proactive scanning

If you want `A5` checks with conservative pacing, create a custom TOML profile:

```toml
# framing-integrity.toml
[selection]
passive = true
light_active = true
medium_active = true
intrusive_active = true

[execution]
parallelism = 2
max_requests_per_second = 5.0
per_host_concurrency = 2
request_timeout = { secs = 20, nanos = 0 }
crawl_max_depth = 3
crawl_max_pages = 50
crawl_time_limit = { secs = 300, nanos = 0 }

[oast]
enabled = false
```

Validate the profile:

```sh
vane phases ./framing-integrity.toml
```

Run it against an authorized target:

```sh
vane scan https://staging.example.test/ \
  --preset ./framing-integrity.toml \
  --out reports/framing-integrity
```

> **Important:** `A5` checks are also enabled by the `intrusive` and `deep`
> presets and disabled in the `light` default. Confirm preset selection before
> every scan against a new environment.

---

## Quick start with the local demo

The repository includes a local raw TCP target and preset that emulate CL.TE,
TE.CL, and client-side desync behaviors. The target is isolated and safe for
demonstration.

From the repository root:

```sh
# Terminal 1: start the local demo target
python3 examples/smuggling-demo/target.py 18096

# Terminal 2: run the intrusive scan
vane scan http://127.0.0.1:18096/ \
  --preset examples/smuggling-demo/preset.toml \
  --out /tmp/smuggling-report
```

Expected results:

- Three high-severity findings:
  - **HTTP request smuggling (CL.TE)** (`9000200`)
  - **HTTP request smuggling (TE.CL)** (`9000201`)
  - **Client-side desync** (`9000202`)
  - **HTTP request smuggling (disguised Transfer-Encoding)** (`9000203`)
  - **HTTP request smuggling (CL.0)** (`9000204`)
  - **HTTP request smuggling (HTTP/2 downgrade)** (`9000205`)
- Each finding reports `firm` confidence with raw probe evidence.
- The timing findings include the control request exchange.
- The scan takes a few seconds longer than a light scan because the stalled
  timing probes wait out their probe timeout (about four times the baseline
  response time, between 1 and 5 seconds, or 2 seconds when no baseline time is
  available).
- A `light` or `medium` scan of the same target runs no `A5` probes and reports
  none of these findings.

---

## How framing checks interact with transport settings

### HTTP/1.1 framing only

The framing checks operate over HTTP/1.1 semantics. HTTP/2 framing
desynchronization is not tested by these checks.

### HTTPS targets

Raw framing probes support HTTPS targets. They establish a TLS connection using
the active TLS configuration—meaning custom CA files, client certificates, TLS
version bounds, and lab-only insecure mode apply to framing probes as well.

> **Note:** Each HTTPS framing probe performs a fresh TLS handshake before
> sending the raw request. Timing interpretation accounts for the probe timeout
> window, but high-latency networks and TLS handshakes should be considered when
> reviewing timing findings.

### Proxy routing

When a proxy is configured, raw framing probes are routed through the proxy:

- Plain HTTP and HTTPS framing probes open an HTTP/1.1 `CONNECT` tunnel through
  the proxy and send their exact HTTP/1.1 bytes inside the tunnel.
- The destination traffic inside an HTTPS tunnel uses TLS according to the
  configured TLS settings.
- Proxy errors such as authentication failures or tunnel failures surface as
  probe errors and may prevent framing findings.

### Session cookies, rewrite rules, and logging

Framing probes are designed to preserve exact request bytes and therefore have
important operating differences from normal scan traffic:

- They **do not send session cookies** from the configured session jar; they are
  host-level framing probes, not authenticated page requests.
- They **bypass request/response rewrite rules** so malformed framing bytes are
  not normalized or altered by user rules.
- They run through the same rate-limit and per-host politeness controls as other
  scan traffic, but they are **not recorded in the normal traffic log**. Their
  raw evidence is captured directly on the resulting finding when reported.
- They target the first observed page path for the host's scheme/authority.
  They do not attempt every discovered endpoint, HTTP method, or form action.

---

## Interpreting findings

### Confidence and severity

All three framing findings are rated **`high`** severity and **`firm`**
confidence.

- **Timing-based findings (CL.TE/TE.CL):** A stalled ambiguous probe combined
  with a control request that received a response is strong evidence of framing disagreement,
  but timing behavior can also be influenced by WAFs, reverse proxies, tarpits,
  or rate-limiting layers. Findings are intentionally not marked as `certain`.
- **Client-side desync:** Observing more than one final non-informational
  response to a single POST is concrete parser disagreement evidence. Confirm the
  response sequence in the evidence before determining impact.

### Reviewing evidence

Open the HTML report and inspect each framing finding's evidence exchanges:

- **Base exchange:** The crawled page request/response used as the host baseline.
- **Raw probe exchange:** The exact probe bytes sent and the raw response bytes
  observed. For timing checks, the probe exchange may show a timeout with no
  complete response. For desync, the combined response bytes show both final
  responses.
- **Control exchange:** For timing findings, the well-formed control request
  and its response status help distinguish real parser desync behavior from a
  target that simply hangs on all malformed traffic.

The JSON report records the finding metadata and evidence counts; full raw
evidence bytes are available in the HTML report and stored run archives when a
store is used.

### Determining impact

A confirmed framing issue does not automatically mean a specific attack path is
possible. Consider:

- Whether the application is reachable through the same front-end/back-end
  chain from untrusted clients.
- Whether connections are reused across users or requests in a way that could
  expose another user's request or response.
- Whether the vulnerable path requires authentication, special headers, or a
  specific backend routing rule.
- Whether compensating controls such as request normalization, connection
  isolation, or HTTP/2 end-to-end deployment exist.

---

## Manual follow-up and remediation guidance

After an `A5` finding:

1. **Reproduce in a controlled window.** Use an isolated staging instance or
   approved test environment. Avoid sending malformed traffic repeatedly against
   shared production systems.
2. **Inspect the raw evidence.** Compare the probe bytes and timing/control
   results with the report.
3. **Test targeted paths if needed.** Because automatic framing probes run once
   per host against the first observed page path, a host may have
   path-specific behavior. Use `vane send` with carefully prepared raw HTTP/1.1
   requests or coordinated manual testing tools in an authorized environment.
4. **Validate with infrastructure owners.** Review front-end proxy, load
   balancer, CDN, and backend server configurations for conflicting framing
   handling.
5. **Remediate at the architecture level:**
   - Reject requests that contain both `Transfer-Encoding` and
     `Content-Length`, or normalize framing consistently at the edge.
   - Deploy consistent HTTP parsing and patched server/proxy versions across the
     chain.
   - Prefer HTTP/2 or end-to-end encrypted, authenticated connections between
     tiers where supported.
   - Disable backend connection reuse after malformed or ambiguous requests.
   - Ensure WAF/rate-limit layers do not mask or produce misleading timing
     behavior.

### Using `vane send` for controlled follow-up

You can replay a specific raw request file through Vane's transport stack:

```sh
vane send follow-up-request.txt \
  --url https://staging.example.test/ \
  --ca-file ./internal-ca.pem
```

`vane send` prints status, headers, and a response body preview. For timing or
connection-level behavior, use a local network capture or dedicated manual
testing process alongside the request so you can observe connection reuse and
response ordering accurately.

---

## Best practices for framing tests

- **Obtain explicit authorization.** Framing checks send malformed HTTP; ensure
  the rules of engagement permit them and identify the target owners and
  escalation contacts.
- **Use isolated environments.** Prefer staging or dedicated lab systems that
  mirror the production proxy/backend topology without risking customer traffic.
- **Keep probes conservative.** Lower `max_requests_per_second` and
  `per_host_concurrency` in custom profiles when running `A5` checks.
- **Avoid concurrent scans against the same target.** Concurrent traffic can make
  timing interpretation noisier and complicate control comparisons.
- **Review control results.** If the control request gets no response within
  the probe timeout, Vane does not report a timing finding; verify target health before rerunning.
- **Account for intermediary behavior.** WAFs, tarpits, rate limits, and load
  balancers can stall malformed requests independently of backend desync.
- **Document evidence and limitations.** Report framing findings as parser
  disagreement evidence requiring validation, not as proof of a completed
  cross-user attack.
- **Clean up test state.** If a test connection becomes wedged or triggers
  alerts, stop the scan, notify target owners, and allow connection pools to
  drain or reset according to agreed procedures.

---

## Troubleshooting framing checks

| Symptom | Likely cause | Resolution |
|---|---|---|
| No framing findings on a known vulnerable target | Selected profile does not enable `intrusive_active` (`A5`); scan hit a different host/port path; target requires authentication and probes are unauthenticated; or initial page failed to load so no host baseline exists. | Use `intrusive`/`deep` or a custom profile with `intrusive_active = true`. Confirm with `vane phases <preset>` and check scan progress for discovered pages. Test with the local `examples/smuggling-demo/` target to confirm setup. |
| `light` or `medium` scans produce no A5 findings | Expected: `A5` is disabled unless intrusive active is enabled. | Promote only the intended target workflow to an authorized intrusive profile. |
| Scan takes several seconds longer | Timing probes wait out their timeout window against stalled peers; this is expected. | Allow time for the probe timeout; adjust target load or job timeout rather than aborting early. |
| No timing finding, but target seems slow or hangs on malformed probes | Control request may also have received no response, causing the finding not to be reported; target might be unreachable or generally unresponsive to malformed requests. | Confirm target health and that the target responds within the probe timeout, which is derived from the baseline response time (1–5 seconds) rather than `request_timeout`. Review control behavior manually in a controlled environment. |
| Timing findings appear inconsistent across runs | Load balancing across multiple backends, WAF/tarpit behavior, network latency, concurrent traffic, or shifting rate limits. | Repeat in a controlled window with low concurrency, capture evidence, and validate with infrastructure owners. |
| WAF/IPS alerts or target errors appear during scan | Intrusive malformed framing triggered protective controls. | Stop scanning, notify target owners, and review authorization/protective controls before any further testing. |
| HTTPS framing findings differ from plain HTTP | TLS handshakes add latency; target/proxy topology might differ between ports; certificate verification may fail. | Confirm TLS options (`--ca-file`, `--client-cert`, `--client-key`, `--tls-min`, etc.). Remember fresh TLS handshake latency is part of each HTTPS raw probe. |
| Framing probes fail with proxy errors | Proxy authentication, CONNECT refusal, tunnel timeout, or proxy blocking malformed traffic. | Verify `--proxy`/`--no-proxy` and proxy logs. Proxy failures surface as transport errors rather than framing findings. |
| Rewrite rules do not appear in framing evidence | Raw framing probes deliberately bypass rewrite rules to preserve exact bytes. | Expected behavior. Test rewrite behavior with normal scan traffic or `vane send`. |
| Session cookies are absent from framing probes | Framing probes are host-level and do not apply configured session cookies. | Expected behavior. If a host-level framing condition requires authentication, discuss a manual authenticated follow-up with target owners. |
| Desync finding reports only one response or unexpected statuses | Target may not exhibit early response/desync behavior, or an intermediary closes/normalizes the connection. | Review raw response bytes in evidence; confirm no intermediary is swallowing duplicate responses. Manual validation may be required. |
| `vane send` behaves differently from framing evidence | `vane send` uses normal framing rules and redirect/rewrite behavior; framing probes are raw HTTP/1.1 with exact bytes. | Use consistent raw request files and transport options; for connection-level timing, pair with packet/connection observation in a controlled lab. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current framing-check limitations

- **Timing heuristics:** CL.TE and TE.CL detection relies on timing behavior
  compared against a control. WAFs, tarpits, or rate-limiting infrastructure can
  produce false positives or false negatives. Findings are reported as `firm`,
  not `certain`.
- **Single probe location per host:** Probes target the first observed page
  path for each host authority; path-specific or method-specific smuggling
  behavior may require manual follow-up.
- **HTTP/1.1 only:** Raw framing checks use HTTP/1.1 semantics and do not test
  HTTP/2 desynchronization.
- **No exploitation mode:** Vane does not attempt cross-user request smuggling,
  cache poisoning, connection poisoning, or payload execution. It reports parser
  disagreement and desync responses only.
- **Transport differences:** Raw probes bypass rewrite rules, do not carry
  session cookies, are not included in the normal traffic log, and perform a
  fresh TLS handshake for HTTPS targets.
- **No per-path configuration:** Probe targets are not customized per endpoint
  through preset keys, and the probe timeout is derived from the baseline
  response time and cannot be configured; use manual follow-up tooling for
  specialized paths.
- **Intrusive availability only:** These checks are intentionally excluded from
  default and light/medium profiles to reduce accidental impact and false
  positives.

---

## Related documentation

- [Detection Catalog](03-detection-catalog.md)
- [Check Coverage and Tuning Guide](16-check-corpus.md)
- [HTTPS and TLS Configuration](18-https.md)
- [HTTP/2 and h2c Guide](19-http2.md)
- [HTTP Proxy Guide](20-proxy.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Troubleshooting Guide](23-troubleshooting.md)
