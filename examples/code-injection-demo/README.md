# Code-injection demo

Five endpoints (`/php`, `/node`, `/perl`, `/ruby`, `/python`) treat `code` as
source in their runtime and execute a `curl` found in it. Each endpoint only
acts on its own language's payload shape, so the scan reports one finding per
runtime.

## Run

```sh
# terminal 1 — target
python3 examples/code-injection-demo/target.py 18085

# terminal 2 — scan (A3 probes + OAST)
cargo build --release
./target/release/vane scan http://127.0.0.1:18085/ \
  --preset examples/code-injection-demo/preset.toml --out /tmp/code-injection-report
```

Expected: five high-severity findings — PHP (`1051648`), server-side
JavaScript (`1051904`), Perl (`1052160`), Ruby (`1052416`), Python
(`1052432`) — each carrying its OAST HTTP callback as evidence. With the light
preset none appear, because A3 needs the medium tier or higher.

The test equivalent is `crates/vane-audit/tests/e2e_code_injection.rs`.
