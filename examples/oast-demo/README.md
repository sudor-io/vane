# OAST demo target

A tiny Python target with three planted blind bugs, plus a preset that points
the vane OAST listener at fixed loopback ports so this target can answer DNS
callbacks.

| Endpoint | Planted bug |
|---|---|
| `/ssrf?url=` | server fetches an attacker-supplied URL |
| `/cmd?c=` | pipes input into a shell (`curl …` runs) |
| `/log?msg=` | "logger" resolves a JNDI hostname via DNS |

## Run

```sh
# terminal 1 — vulnerable target
python3 examples/oast-demo/target.py 18081

# terminal 2 — scan it
cargo build --release
./target/release/vane scan http://127.0.0.1:18081/ \
  --preset examples/oast-demo/preset.toml \
  --out /tmp/oast-report
```

Expected output includes three out-of-band confirmations:

```
· OAST listener: dns=127.0.0.1:15353 http=127.0.0.1:18080
out-of-band confirmations: 3
  [high] OS command injection — http://127.0.0.1:18081/cmd?c=ping (callbacks: http, http)
  [high] External service interaction (DNS) — …/log?msg=hello (callbacks: dns)
  [high] External service interaction (HTTP) — …/ssrf?url=… (callbacks: http)
```

The HTML report renders the interactions under each finding; the JSON report
carries them in `oast` / `oast_count`.

Blind XXE is not part of this demo because the crawler only issues GETs (no
XML body to parse). It is covered by `crates/vane-audit/tests/e2e_oast.rs`,
which drives a POST directly against a fixture XML parser.
