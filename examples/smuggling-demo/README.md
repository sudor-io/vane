# Smuggling / client-side desync demo

A raw TCP HTTP target emulating three A5 framing bugs:

- **CL.TE** — a POST with `Content-Length: 4` + chunked body wedges without a
  response; a control POST succeeds.
- **TE.CL** — a POST with `Content-Length: 6` + early-ending chunked body
  wedges; a control POST succeeds.
- **Client-side desync** — a POST whose `Content-Length` body is itself a GET
  request receives two complete responses on one connection.

## Run

```sh
# terminal 1 — target
python3 examples/smuggling-demo/target.py 18096

# terminal 2 — scan (intrusive tier enables A5 probes)
cargo build --release
./target/release/vane scan http://127.0.0.1:18096/ \
  --preset examples/smuggling-demo/preset.toml --out /tmp/smuggling-report
```

Expected: three high findings — **HTTP request smuggling (CL.TE)** (`9000200`),
**HTTP request smuggling (TE.CL)** (`9000201`), and **Client-side desync**
(`9000202`) — each `Firm` confidence with raw probe evidence; the timing checks
also include their successful control request. The scan takes a couple of
seconds because each stalled timing probe waits out its timeout. A light- or
medium-tier scan runs no A5 probes and reports none of these.

> A5 probes send deliberately ambiguous/malformed HTTP framing to the target.
> Only run intrusive scans against systems you are authorized to test.

The test equivalent is `crates/vane-audit/tests/e2e_smuggling.rs`.
