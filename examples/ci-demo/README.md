# CI-mode demo

A tiny target with one reflected-XSS parameter (`/vuln?q=`). The scan writes
three artifacts — `<out>.html`, `<out>.json`, and `<out>.sarif` (SARIF 2.1.0
with rules per issue-definition id and `vaneFinding/v1` partial fingerprints).
`--fail-on <severity>` makes the process exit with code **2** when any finding
is at or above the threshold, after the reports are written so CI can upload
them first.

## Run

```sh
# terminal 1 — target
python3 examples/ci-demo/target.py 18090

# terminal 2 — scan with a severity gate
cargo build --release
./target/release/vane scan http://127.0.0.1:18090/ \
  --preset examples/ci-demo/preset.toml \
  --out /tmp/ci-report --fail-on high
echo "exit=$?"   # 2 (policy failure) — reports still written
```

Expected output includes the two reports paths and `policy: failing — 1
finding(s) at or above 'high'`. Without `--fail-on` the same scan exits 0.
The SARIF file is `/tmp/ci-report.sarif` and contains a result with
`ruleId: "2097920"` and `level: "error"`.

## GitHub Actions snippet

```yaml
- run: |
    vane scan "$TARGET" --fail-on high --out vane-report
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: vane-report.sarif
```

The test equivalent is `crates/vane-cli/tests/ci_mode.rs`.
