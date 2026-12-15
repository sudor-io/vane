# Preset registry demo

`presets/registry.toml` lists built-in named presets (metadata, UUIDs,
featured/default flags, display order, tags, config files) and is embedded into
the binary. `vane presets` lists it, and any `--preset` flag resolves a built-in
id first, then falls back to a TOML path.

Built-ins shipped: `passive`, `light` (default), `medium`, `intrusive`, `ci`
(bounded fast light scan for pipelines), and `deep` (full ladder, thorough,
larger crawl caps, nested depth 3).

## Run

```sh
cargo build --release

# list built-in presets (table or machine-readable JSON)
./target/release/vane presets
./target/release/vane presets --json

# introspect a named preset (also works with a TOML path)
./target/release/vane phases ci
./target/release/vane phases deep

# terminal 1 — target
python3 examples/preset-demo/target.py 18093

# terminal 2 — passive finds no active XSS; ci finds it
./target/release/vane scan http://127.0.0.1:18093/ \
  --preset passive --out /tmp/preset-passive
./target/release/vane scan http://127.0.0.1:18093/ \
  --preset ci --out /tmp/preset-ci

# custom preset supplied as a path
./target/release/vane scan http://127.0.0.1:18093/ \
  --preset examples/preset-demo/custom.toml --out /tmp/preset-custom
```

Expected: `vane presets` shows the six rows with `default,featured` on
`light`; `vane phases ci` prints `preset: ci`, phases through `A2`, and
`oast: enabled=false`; `vane phases deep` includes `A5`. The passive scan's
JSON report has no reflected-XSS (`2097920`) finding, while the `ci` and custom
path scans report high **Cross-site scripting (reflected)** (`2097920`) on
`/vuln?q=hello` parameter `q`.

The test equivalents are `crates/vane-core/src/preset.rs` unit tests and
`crates/vane-cli/tests/presets_cli.rs`.
