# Fuzzer demo

`vane fuzz` reuses the engine's insertion-point derivation and scoped HTTP
stack to run Burp-Intruder-style attacks over payload sets with Nuclei-inspired
response matchers. `request.txt` is a raw request; `payloads.txt` is one
payload per line (blank lines skipped); `preset.toml` raises the local request
rate.

## Run

```sh
# terminal 1 — target
python3 examples/fuzz-demo/target.py 18094

# terminal 2 — list derived positions, then fuzz `q` with matchers
cargo build --release
./target/release/vane fuzz examples/fuzz-demo/request.txt \
  --url http://127.0.0.1:18094/ --list-positions
./target/release/vane fuzz examples/fuzz-demo/request.txt \
  --url http://127.0.0.1:18094/ --preset examples/fuzz-demo/preset.toml \
  --position q --payload-file examples/fuzz-demo/payloads.txt \
  --match-status 500 --match-body VANE_SQL_ERROR
```

Expected: `--list-positions` prints three positions — `param_url:q`,
`header:User-Agent`, and `url_path_filename:(filename)`. The table fuzzes
three payloads (`hello`,
`'`, `admin`): `hello` and `admin` return `200` / no match, while `'` returns
`500` with `VANE_SQL_ERROR`, marked `*`, and the summary prints
`fuzz: 1/3 matched (attack=sniper, positions=1)`.

Add `--json` to emit the full `FuzzOutput` (positions, per-request assignments,
status, body size, elapsed ms, matched flag, error, session) as JSON instead of
the table. Other attacks are selected with `--attack battering-ram|pitchfork|cluster-bomb`;
payload processors with `--processor url-encode|base64|hex|uppercase|lowercase|prefix=...|suffix=...|replace=FROM=>TO`.

The test equivalents are `crates/vane-fuzz` unit tests,
`crates/vane-fuzz/tests/e2e_fuzz.rs`, and
`crates/vane-cli/tests/fuzz_cli.rs`.
