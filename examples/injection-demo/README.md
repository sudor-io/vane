# Injection demo

A tiny target that renders `name` as a server-side template on `/render`
(evaluating `{{a*b}}`, `<%= a*b %>`, `${a*b}`, `*{a*b}`, `#{a*b}`,
`[[${a*b}]]`, Velocity `#set`). `/reflect` echoes input without evaluating it.

## Run

```sh
# terminal 1 — target
python3 examples/injection-demo/target.py 18083

# terminal 2 — scan
cargo build --release
./target/release/vane scan http://127.0.0.1:18083/ \
  --preset examples/injection-demo/preset.toml --out /tmp/injection-report
```

Expected: a high-severity **Server-side template injection** (`1052800`) and
**Expression language injection** (`1052448`) on `/render`, each with the probe
exchange attached. `/reflect` gets no injection finding — reflection is not
evaluation.

The test equivalent is `crates/vane-audit/tests/e2e_injection.rs`.
