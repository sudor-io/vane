# HTTP Smuggling & Client-Side Desync — As-Built (Phase 4j)

Phase 4j adds the A5 framing-integrity checks — `smuggling.clte`,
`smuggling.tecl`, and `desync.client` — plus the raw-probe socket primitive
they require and Host-scope execution in the runner.

> **Intrusive warning:** these probes send deliberately conflicting
> `Content-Length` / `Transfer-Encoding` framing and response-early bodies. They
> run only at the intrusive tier (A5) and should only be used against systems
> you are authorized to test. They are detection probes: they report parser
> disagreement and never attempt to poison a shared connection or smuggle a
> second user's request.

## 1. Raw probe primitive

Audit checks normally speak through `AuditHttp::send(Request)`, where hyper
owns all framing. Smuggling checks must control every request byte, so Phase 4j
adds a scoped raw probe method to the same contract:

```rust
pub struct RawProbeOutcome {
    pub statuses: Vec<u16>,                 // complete HTTP responses in order
    pub raw: Vec<u8>,                       // exact bytes received (evidence)
    pub first_byte_elapsed: Option<Duration>,
    pub elapsed: Duration,
    pub timed_out: bool,                    // deadline hit before any complete response
}

pub trait AuditHttp: Send + Sync {
    fn send_raw<'a>(
        &'a self,
        url: Url,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<RawProbeOutcome>> + Send + 'a>> {
        // default: reject raw probes (in-memory test doubles need no boilerplate)
    }
}
```

`vane-http` implements this on `HttpStack::send_raw`:

- Plain HTTP/1.1 on the wire; for `https://` URLs `send_raw` wraps the TCP
  stream in `tokio-rustls` using the stack's `TlsConfig` (Mozilla/custom CA
  roots, mTLS client certs, version bounds, or insecure mode). Other schemes
  are rejected. Raw HTTPS probes pay a fresh handshake before sending.
- Acquires the same global rate-limit interval and per-host concurrency slot as
  normal sends via `politeness_wait` / `release_host`; the slot is always
  released, including on errors. Raw probes are not recorded in the hyper
  traffic log and do not apply session cookies (framing probes are host-level,
  not authenticated work).
- Connects to `host:port` with `timeout`, writes the raw payload with the same
  bound, then reads responses with a 64 KiB safety cap.
- Parses complete HTTP/1.x responses incrementally (`Content-Length`, chunked
  bodies including trailers, no-body 1xx/204/304, close-delimited fallback) so
  it can record multiple responses from one connection. After the first
  complete response it waits up to 100 ms of idle grace to capture any
  smuggled/pipelined follow-up response, then stops.
- `timed_out` is true only when the read deadline expired before **any**
  complete response was parsed; a peer EOF with no bytes is not a timeout.

`StackAuditHttp` delegates `send_raw` to the underlying stack, so checks still
never open sockets themselves.

## 2. Host-scope execution

The runner previously had a `CheckScope::Host` arm that did nothing. Phase 4j
implements it: for each page with an observed response, the runner builds a
`scheme://host:port` authority key and runs all selected Host-scope checks once
on the first page seen for that authority (`ActiveCheckContext` receives
`insertion_point: None` and an empty `insertion_points` slice). Coverage
accounting (`per_phase` checks-run / findings-raised) applies as usual.

This keeps A5 framing probes to **one probe set per host**, no matter how many
pages the crawl discovers. The e2e fixture crawls two pages and asserts exactly
three malformed probes (one per A5 check) ran on the host.

## 3. Checks

All three checks are `Phase::A5`, `CheckScope::Host`, default
`uses_oast() == false`, and report `Confidence::Firm` findings with
`parameter: None` and raw evidence exchanges.

| Check | `id()` | Issue def | Detection |
|---|---|---|---|
| CL.TE | `smuggling.clte` | `9000200` | timing probe + control |
| TE.CL | `smuggling.tecl` | `9000201` | timing probe + control |
| client-side desync | `desync.client` | `9000202` | two complete responses to one POST |

### Timing probes (`smuggling.clte`, `smuggling.tecl`)

The probe timeout is derived from the crawled page's response latency:
`clamp(baseline * 4, 1s, 5s)` (2 s when no baseline is recorded).

**CL.TE** sends a POST to the first observed page's path (`origin-form` target +
`Host` authority) with:

```
Content-Length: 4
Transfer-Encoding: chunked
Connection: keep-alive

1\r\nA\r\n0\r\n\r\n
```

A front-end that frames by `Content-Length` forwards 4 bytes and a back-end
that frames by chunked encoding waits for more body, so the request wedges. A
normal single parser receives all 11 body bytes, finishes the chunked message
(or reads the declared 4 bytes), and responds promptly.

**TE.CL** uses `Content-Length: 6`, the same chunked header, and body
`0\r\n\r\nG`: a chunked front-end considers the request complete at the
terminal chunk while a `Content-Length: 6` back-end expects another byte,
leaving the chain waiting.

A timing probe is only reported when:

1. `send_raw` returns `timed_out && statuses.is_empty()` (no complete response
   before the deadline), **and**
2. a well-formed control request to the same URL —
   `POST <origin> HTTP/1.1` with `Content-Length: 0` and `Connection: close` —
   completes with a status inside the same timeout.

The second condition rejects unreachable/slow targets or generic stalls. The
finding detail records the control status and timings, and evidence contains
the base exchange, the stalled raw probe (no response), and the successful
control exchange.

### Client-side desync (`desync.client`)

Sends a single POST whose `Content-Length` body is itself a complete request:

```
POST <origin> HTTP/1.1
Host: <authority>
Content-Type: application/x-www-form-urlencoded
Content-Length: <len(embedded)>
Connection: keep-alive

GET /vane-desync-probe HTTP/1.1
Host: <authority>
Connection: close

```

A conforming server consumes the body per `Content-Length` and returns one
response. A server that answers early and leaves the body on the persistent
connection parses the body as a second request and returns two complete
responses. `send_raw` captures both in one read sequence; the check filters out
1xx informational statuses and reports `Firm` when at least two final responses
were observed. Detail includes the status list; evidence contains the base
exchange plus the raw probe exchange with the combined response bytes.

The Host-scope raw probe path is built from the first crawled page URL by
`origin_form` (path + query) and `authority` (`host[:port]`).

## 4. Issue definitions

`issue-defs/smuggling.toml` adds three clean-room definitions (embedded via
`TomlCatalog`):

| ID | Slug | Name | Severity | CWE | Phase |
|---|---|---|---|---|---|
| `9000200` | `http-request-smuggling-clte` | HTTP request smuggling (CL.TE) | high | CWE-444 | A5 |
| `9000201` | `http-request-smuggling-tecl` | HTTP request smuggling (TE.CL) | high | CWE-444 | A5 |
| `9000202` | `client-side-desync` | Client-side desync | high | CWE-444 | A5 |

The catalog now ships 55 definitions (`issue-defs/{headers,cookies,creds,cors,
active,oast,smuggling}.toml`): 54 referenced by built-in checks and 1 generic
`dsl.generated` (no catalog-only placeholders remain after Phase 5e).

## 5. Gating and configuration

- `Phase::A5` is enabled only by `intrusive_active` (`intrusive`/`deep`
  presets, or a custom preset with that flag). Light and medium scans send no
  raw probes.
- No config or preset schema changes are needed; the timeout is automatically
  scaled from the crawled response latency. Raw probes still respect the
  preset's global rate limit and per-host slots.
- OAST is not used; findings are synchronous with raw evidence.

## 6. CLI, demo, and verification

```sh
vane scan $TARGET --preset examples/smuggling-demo/preset.toml --out /tmp/smuggling
```

`examples/smuggling-demo/` runs a raw TCP Python target that stalls CL.TE and
TE.CL probes and emits two responses for the desync probe. The intrusive scan
reports three high findings: CL.TE (`9000200`), TE.CL (`9000201`), and
Client-side desync (`9000202`), each `Firm` with raw evidence (timing findings
also include their successful control). The scan takes a couple of seconds
because each stalled timing probe waits out its timeout. A light/medium scan
reports none of these.

- `vane-http` unit tests: raw response parser framing cases (Content-Length,
  chunked, incomplete, multiple responses) and `send_raw` over a live socket
  capturing two responses then timing out against a stalled peer.
- `vane-checks` unit tests: check metadata (ids, A5, Host scope, issue ids,
  no OAST), raw request builders (CL/TE headers, body lengths, embedded desync
  request, control), timeout scaling bounds, origin/authority helpers.
- `crates/vane-audit/tests/e2e_smuggling.rs`: vulnerable raw fixture reports
  all three findings once for a two-page host; light tier sends zero probes;
  an intrusive scan of a healthy fixture sends three probes and produces zero
  findings.
- Live demo: `examples/smuggling-demo/`.

## 7. Limits (roadmap)

- Timing detection is heuristic: a WAF/tarpit that silently drops malformed
  framing can stall probes even when no back-end desync exists. The successful
  control request reduces false positives but does not eliminate them; findings
  are `Firm`, not `Certain`.
- Probes only target the first observed page's path per host and do not test
  every endpoint or HTTP method; a host with path-specific desync may require
  manual follow-up with `vane send`/`vane fuzz`.
- The raw primitive is HTTP/1.1 only (the shared hyper stack supports HTTP/2
  since Phase 5i, but raw framing probes bypass it), bypasses Phase 5k rewrite
  rules so payload bytes stay exact, does not send session cookies, and is not
  part of the hyper traffic log. HTTPS probes are supported through a
  TLS-wrapped raw stream using the stack's TLS configuration.
- No exploitation mode (no cross-user smuggling confirmation); detection stops
  at observing parser disagreement/desync responses.
- Docs site and first external users remain the Phase 5 remainder.
