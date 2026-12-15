# Declarative-check (DSL) demo

`checks/checks.yaml` holds three declarative checks loaded with `--checks`;
no Rust changes are needed:

1. **`dsl.sqli-signature`** — injects `'` into URL parameters and matches a
   `200` response containing `VANE_SQL_SIGNATURE`.
2. **`dsl.marker-echo`** — injects a unique `{marker}` canary (skipping `q` and
   `endpoint`) and matches its presence in the escaped `/echo` page; it uses
   `9000001`'s generic catalog entry with inline metadata overrides (name,
   severity, CWE, remediation).
3. **`dsl.ssrf-callback`** — injects `{oast}` (a minted callback URL) into
   `endpoint` and reports only when the target actually calls back.

## Run

```sh
# terminal 1 — target
python3 examples/dsl-demo/target.py 18091

# terminal 2 — scan with the declarative checks
cargo build --release
./target/release/vane scan http://127.0.0.1:18091/ \
  --preset examples/dsl-demo/preset.toml \
  --checks examples/dsl-demo/checks \
  --out /tmp/dsl-report --fail-on high
```

Expected: `· loaded 3 declarative check(s)`, then high **SQL injection**
(`1049088`) on `/sqli` parameter `q`, medium **Reflected marker
(declarative)** (`9000001`) on `/echo` parameter `token`, and high **External
service interaction (HTTP)** (`3146256`) on `/proxy` parameter `endpoint` with
the OAST interaction attached. `--fail-on high` exits 2 because of the high
findings; the reports (`.html`, `.json`, `.sarif`) are written first.

The test equivalent is `crates/vane-audit/tests/e2e_dsl.rs`.
