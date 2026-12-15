# Insertion-depth demo

Two endpoints whose injection points are invisible to a flat scan:

- `/proxy?next=%2Fsearch%3Fq%3Dhello` decodes `next` and renders the `q`
  inside the forwarded URL. The sink is `/proxy`'s **nested** parameter
  `next.q`.
- `/profile?tenant=guest` reads `tenant` **only from a Cookie header** and
  ignores the query string. The sink is reached by **swapping** the parameter
  into the cookie location (`tenant@param_cookie`).

Both transforms are off in the light default and on in `presets/tiers/`.
Nested derivation decodes a value, maps the decoded offsets back to raw bytes,
and derives child points for JSON objects, forwarded URLs, and form-encoded
strings, up to `nested_depth` levels (default 2). Location swapping offers each
query/body/cookie parameter at the other two locations; when the request has no
body or no `Cookie` line, the runner introduces the missing form body or header
so the swapped value is actually parsed.

## Run

```sh
# terminal 1 — target
python3 examples/insertion-depth-demo/target.py 18087

# terminal 2 — scan
cargo build --release
./target/release/vane scan http://127.0.0.1:18087/ \
  --preset examples/insertion-depth-demo/preset.toml --out /tmp/insertion-depth-report
```

Expected: two high-severity **Cross-site scripting (reflected)** findings
(`2097920`), one on `/proxy` parameter `next.q` and one on `/profile` parameter
`tenant@param_cookie`. Running the scan without `[insertion_points]` produces
neither.

The test equivalent is `crates/vane-audit/tests/e2e_insertion_depth.rs`.
