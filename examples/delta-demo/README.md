# Delta-scan demo

A tiny target whose reflected-XSS surface changes between two runs:

- `/stable?q=` reflects raw in both modes — **persisting**
- `/flaky?q=` reflects raw when started `vulnerable`, escapes when started
  `fixed` — **resolved** after the change
- `/fresh?q=` escapes when `vulnerable`, reflects raw when `fixed` — **new**
  after the change

`vane scan --store <db>` records each run in SQLite (findings keyed by
fingerprint, evidence exchanges in a content-addressed SHA-256 blob store) and
prints the delta against the target's previous finished run.

## Run

```sh
# terminal 1 — first run: vulnerable mode
python3 examples/delta-demo/target.py 18088 vulnerable

# terminal 2 — scan into a fresh store
cargo build --release
rm -f /tmp/vane-delta.db
./target/release/vane scan http://127.0.0.1:18088/ \
  --preset examples/delta-demo/preset.toml --store /tmp/vane-delta.db \
  --out /tmp/delta-run1
```

Expected run 1: high **Cross-site scripting (reflected)** (`2097920`) on
`/stable` and `/flaky`; the delta line says this is the first recorded run for
the target.

Restart the target in fixed mode and scan again into the same store:

```sh
# terminal 1 (restart) — fixed mode
python3 examples/delta-demo/target.py 18088 fixed

# terminal 2 — second scan, same store
./target/release/vane scan http://127.0.0.1:18088/ \
  --preset examples/delta-demo/preset.toml --store /tmp/vane-delta.db \
  --out /tmp/delta-run2
```

Expected run 2 delta: `1 new, 6 persisting, 1 resolved` — XSS is new on
`/fresh`, persisting on `/stable`, and resolved on `/flaky` (the passive
findings persist too, which is why the persisting count is larger).

The test equivalent is `crates/vane-audit/tests/e2e_store.rs`.
