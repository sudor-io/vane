# Gadget-chain (JNDI / OGNL / SpEL) demo

Three planted expression sinks, each evaluating only its own family and
calling back to the fixed-port OAST listener:

- `/ognl?expr=` — Struts2-style OGNL gadget expressions
- `/spel?expr=` — Spring EL object-graph gadget expressions
- `/log?msg=` — Log4j-style JNDI lookups (`ldap`, `ldaps`, `rmi`, `dns`, and
  obfuscated variants)

## Run

```sh
# terminal 1 — target
python3 examples/gadget-demo/target.py 18095

# terminal 2 — scan (medium tier enables A3 probes + OAST)
cargo build --release
./target/release/vane scan http://127.0.0.1:18095/ \
  --preset examples/gadget-demo/preset.toml --out /tmp/gadget-report
```

Expected out-of-band confirmations:

- `/ognl` parameter `expr` — high **Expression language injection**
  (`1052448`) with OGNL gadget callbacks (DNS/HTTP).
- `/spel` parameter `expr` — high **Expression language injection**
  (`1052448`) with SpEL gadget callbacks (DNS/HTTP).
- `/log` parameter `msg` — high **External service interaction (DNS)**
  (`3146240`) from an evaluated JNDI lookup.

A light-preset scan runs no A3 probes and reports none of these OAST findings.

The test equivalents are `crates/vane-checks/src/blind_checks.rs` unit tests,
`crates/vane-audit/tests/e2e_gadgets.rs`, and `docs/14-gadgets.md`.
