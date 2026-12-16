# Nuclei HTTP template compatibility demo

`templates/` holds three ProjectDiscovery-style Nuclei HTTP templates loaded
with `--nuclei-templates`; Vane's own YAML DSL (`--checks`) is unchanged and
can run alongside them:

1. **`sqli-signature.yaml`** — top-level `variables` (`marker`), `payloads` +
   `attack: batteringram`, `{{BaseURL}}` path interpolation, and
   `matchers-condition: and` (status 200 + body word `{{marker}}`). High
   finding with `CWE-89` supplied by `info.classification.cwe-id`.
2. **`extract-token.yaml`** — sequential multi-block template: a regex
   extractor (`name: csrf`, `group: 1`) captures a token from `/token`, then
   the second block replays it as `{{csrf}}` against `/verify`.
3. **`oast-callback.yaml`** — `{{interactsh-url}}` mints a Vane OAST callback;
   a `dsl` matcher (`contains(interactsh_protocol, 'http')`) matches only when
   the target fetches the URL, attaching the interaction to the finding.

## Run

```sh
# terminal 1 — target
python3 examples/nuclei-demo/target.py 18098

# terminal 2 — scan with the Nuclei template directory
cargo build --release
./target/release/vane scan http://127.0.0.1:18098/ \
  --preset examples/nuclei-demo/preset.toml \
  --nuclei-templates examples/nuclei-demo/templates \
  --out /tmp/nuclei-report --fail-on high
```

Expected: `· loaded 3 Nuclei template(s)`, then high **SQL error signature
(Nuclei demo)** and high **Proxy fetched interactsh URL (Nuclei demo)** (with
the OAST interaction attached), plus medium **Extracted CSRF token accepted
(Nuclei demo)**. `--fail-on high` exits 2; the reports (`.html`, `.json`,
`.sarif`) are written first.

Nuclei findings use deterministic synthetic issue ids in the reserved
`0x4E000000` namespace so each template keeps its own identity; see
[`docs/17-nuclei.md`](../../docs/17-nuclei.md) for the supported subset and
details. The test equivalent is `crates/vane-audit/tests/e2e_nuclei.rs` and
`crates/vane-cli/tests/nuclei_cli.rs`.
