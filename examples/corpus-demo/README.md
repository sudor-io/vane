# Check-corpus expansion demo

The Phase 5e fixture plants several issues from the 40→60 corpus expansion and
is scanned at the light tier (A1/A2):

| Path | Planted findings |
|---|---|
| `/` | malformed CSP (`2098438`), missing nosniff (`9000300`), frameable response (`9000301`), cookie without SameSite (`9000302`), `__Secure-` cookie without Secure (`9000303`) |
| `/mismatch` | HTML body served as `text/plain` (`8389632`) |
| `/cors` | reflects `https://vane-cors-probe.invalid` with credentials (`2098689`) |
| `/jwt` | token signed with weak secret `secret` (`2099459`) |
| `/search` | boolean SQL injection in `id` (`1049088`) |
| `/app.js` | readable `/app.js.bak` backup (`9000308`) |
| `/graphql` | introspection (`9000310`) and field suggestions (`9000311`) |
| `/upload` | `OPTIONS` advertises `PUT` (`9000307`) |
| `/.env` | public environment file (`9000309`) |

## Run

```sh
# terminal 1 — target
python3 examples/corpus-demo/target.py 18097

# terminal 2 — scan
cargo build --release
./target/release/vane scan http://127.0.0.1:18097/ \
  --preset examples/corpus-demo/preset.toml --out /tmp/corpus-report
```

Expected: the report contains the passive hygiene findings on `/`, the
mislabeled content-type finding on `/mismatch`, plus active findings for CORS
origin reflection, weak JWT HMAC, boolean SQLi, backup/source disclosure,
GraphQL introspection/suggestions, and HTTP PUT enabled. A medium/intrusive
scan additionally runs the A3/A4 additions (`ssti.oast`, `ssi.oast`,
`jwt.unverified`, `sqli.time`) and the rest of the corpus.

The test equivalents are the unit tests in
`crates/vane-checks/src/{passive_extra,active_extra,blind_checks}.rs`,
`crates/vane-audit/tests/e2e_corpus.rs`, and the catalog count test in
`crates/vane-checks/src/catalog.rs`.
