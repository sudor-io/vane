# Stored-XSS demo

A tiny target with three ways of handling a submitted `comment`:

- `/save?comment=` **persists raw** and `/` renders it without escaping — the
  planted stored XSS.
- `/safe?comment=` **persists escaped** (`&lt;script&gt;…`), so the stored
  value is inert text.
- `/echo?text=` **reflects** without storing; that is reflected XSS, not stored.

The stored-XSS check does not decide anything on its own: it injects
marker-bearing payloads into each request parameter and registers them. After
the active stage the runner **revisits every crawled page once**, re-fetches
it, and looks for any registered marker in an executable position (`<script>`
or an inline `on*=` handler). A hit is reported against the **injection URL**
with both the injection exchange and the detonation exchange as evidence.

## Run

```sh
# terminal 1 — target
python3 examples/stored-xss-demo/target.py 18086

# terminal 2 — scan (medium tier enables the S2 second-order phase)
cargo build --release
./target/release/vane scan http://127.0.0.1:18086/ \
  --preset examples/stored-xss-demo/preset.toml --out /tmp/stored-xss-report
```

Expected: one high-severity **Cross-site scripting (stored)** finding
(`2097936`) on `/save`, parameter `comment`, with two evidence exchanges
(injection and detonation). `/safe` and `/echo` produce no stored finding. With
the default *light* preset the S2 phase is off, so no stored finding appears.

The test equivalent is `crates/vane-audit/tests/e2e_stored_xss.rs`.
