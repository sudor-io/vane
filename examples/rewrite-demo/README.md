# Match/replace rewrite rules demo

`target.py` serves a small site with a request-header gate: `/portal` only
links to the planted reflected-XSS page `/vuln?q=hello` when the request
carries `X-Rewrite-Demo: enabled`. Every response also carries
`X-Demo-Response: raw` and a `RAW_BODY_MARKER` comment so response rules are
visible.

`rules.toml` exercises both directions:

- request `headers`: appends `X-Rewrite-Demo: enabled` after the `Host` line
  (capture expansion `$1`);
- response `headers`: rewrites `x-demo-response: raw` to `rewritten`;
- response `body`: literal replacement of `RAW_BODY_MARKER` (content-length is
  updated automatically).

## Run

```sh
cargo build --release

# terminal 1 — demo target
python3 examples/rewrite-demo/target.py 18300

# terminal 2 — send without rules: gate closed, raw header/body
./target/release/vane send examples/rewrite-demo/request.txt \
  --url http://127.0.0.1:18300/

# send with rules: gate open, rewritten header/body, updated content-length
./target/release/vane send examples/rewrite-demo/request.txt \
  --url http://127.0.0.1:18300/ \
  --rewrite examples/rewrite-demo/rules.toml

# scan with rules: the injected header unlocks /portal and the reflected XSS
./target/release/vane scan http://127.0.0.1:18300/ \
  --rewrite examples/rewrite-demo/rules.toml \
  --out /tmp/rewrite-demo --fail-on high
```

Expected:

- without `--rewrite`, `vane send` shows `x-demo-response: raw`,
  `gate: closed`, and `RAW_BODY_MARKER`;
- with `--rewrite`, it shows `x-demo-response: rewritten`, `gate: open`, and
  `REWRITTEN_BODY_MARKER` with a matching updated `content-length`;
- the `vane scan` crawls `/`, `/portal`, and `/vuln?q=hello` (3 pages, 0
  crawl errors), reports the high **Cross-site scripting (reflected)** finding
  on `/vuln?q=hello`, and exits 2 under `--fail-on high`. Without
  `--rewrite`, `/portal` is 403 so `/vuln?q=hello` is never discovered.

The test equivalents are the `vane-http` rewrite tests, the `vane-core`
`rewrite_preset_overlays` test, and `crates/vane-cli/tests/rewrite_cli.rs`.
See [`docs/21-rewrite.md`](../../docs/21-rewrite.md).
