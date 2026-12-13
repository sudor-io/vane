# Authenticated-session demo

A tiny target with:

- `GET /login` — login form
- `POST /login` — accepts `ada` / `selene`, sets `sid=ok` and redirects
- `GET /` — links `/account?q=hello` **only when authenticated**
- `GET /account?q=` — reflects `q` unescaped (planted reflected XSS)

## Run

```sh
# terminal 1 — target
python3 examples/session-demo/target.py 18082

# terminal 2 — authenticated scan
cargo build --release
./target/release/vane scan http://127.0.0.1:18082/ \
  --preset examples/session-demo/auth.toml --out /tmp/auth-report

# same scan without a session
./target/release/vane scan http://127.0.0.1:18082/ \
  --preset examples/session-demo/anon.toml --out /tmp/anon-report
```

The authenticated scan prints `session: login succeeded …` and reports a
reflected XSS on `/account`. The anonymous scan never discovers `/account`
because the public homepage does not link it.

The test equivalent is `crates/vane-audit/tests/e2e_session.rs`, which also
exercises re-authentication after server-side session expiry.
