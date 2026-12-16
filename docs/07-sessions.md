# Authenticated Sessions — As-Built (Phase 4a)

Most real targets hide the interesting surface behind a login. This documents
the session layer as it exists in code: how a scan logs in once, keeps cookies
in the HTTP stack, and recovers from session expiry without letting checks
touch credentials.

Data flow, one line:

```
[stack] login request (form POST/GET) → Set-Cookie stored in jar →
crawl/passive/active sends get Cookie → 401 or redirect-to-login →
one shared re-login → retry original request
```

## 1. Configuration (`ScanConfig::session`)

```toml
[session]
enabled = true
login_url = "http://127.0.0.1:18082/login"
login_method = "POST"                 # or GET
username_field = "username"
password_field = "password"
username = "ada"
password = "selene"
success_indicator = "Welcome, ada"    # optional body proof
success_status = 200                  # optional status proof
reauth = true

[session.extra_fields]                # CSRF token, tenant, remember-me…
csrf = "static-token"

[session.cookies]                     # pre-seeded cookies (name → value)
sid = "existing-session"
```

Semantics:

- `enabled` alone does nothing without `login_url`.
- Success = (`success_status` matches, when set) **and** (`success_indicator`
  appears in the body, when set). With neither set, any status `< 400` wins.
- `reauth` defaults to true. It only applies when a login is configured.
- `extra_fields` and `cookies` are static values; dynamic CSRF scraping is
  roadmap (see §7).

`SessionConfig` overlays like every other config block: a preset is a diff,
absent keys fall through.

## 2. Cookie jar (`vane-http/src/cookie.rs`)

The jar is owned by `HttpStack`, not by checks or the crawler.

| Capability | Behaviour |
|---|---|
| Scope | host-only or `Domain=` (subdomain suffix match), `Path=` prefix match |
| `Secure` | only sent over `https` |
| Deletion | `Max-Age=0` (or negative) removes the matching cookie |
| Merge | caller `Cookie` header + globals + jar; jar wins on name collision |
| Config globals | `[session] cookies` apply to every host |
| Expiry | non-zero `Max-Age`/`Expires` ignored: cookies live for the scan |

Name/value pairs are private; diagnostics expose cookie **names** only
(`HttpStack::cookie_names()`), so credentials and session ids never reach
reports or logs.

## 3. Send path (`HttpStack`)

`send` now does three things the caller never sees:

1. **Inject**: `CookieJar::apply(url, existing_header)` builds the outgoing
   `Cookie` header. The header is set by the stack, so even a check that
   splices a raw request cannot drop the session.
2. **Capture**: every response's `Set-Cookie` headers are stored against the
   request URL — including 302 hops and the login response itself.
3. **Recover**: if a response is `401`/`403`, or any followed hop redirected to
   the configured login URL, the stack performs one re-login and retries the
   original request once. `login_epoch` ensures concurrent senders share a
   single login: a caller whose request failed at epoch N retries immediately
   if another task already moved the epoch.

Redirect walking is unchanged (`Never` / `AuditOnlyFirst` / `Follow`); the
login request always follows so the final authenticated page can be checked
against `success_indicator`.

## 4. Runner integration (`vane-audit`)

`run_passive_scan` / `run_scan_with_oast` call `stack.login()` before the
crawl when `[session] enabled`. Progress reports the outcome:

```
· session: login succeeded (status 200, 1 cookie(s))
```

A failed login is **not** silently ignored: the scan continues unauthenticated
and says so, because aborting would hide public findings:

```
· session: login did not authenticate (status 401)
· session: continuing unauthenticated; protected areas will be missed
```

The result also lands in `ScanOutput.session` (`SessionInfo { authenticated,
login_status, cookie_count, message }`) and the CLI prints it.

## 5. What this unlocks

- The crawler discovers protected links that only authenticated pages link.
- Passive checks audit authenticated responses (cookies now usually carry
  `HttpOnly`, giving real signal instead of the anonymous login page).
- Active probes carry the session, so authenticated endpoints are testable —
  and the OAST/blind checks work behind login automatically.
- Expiry mid-scan does not silently truncate coverage: 401s trigger re-login
  and retry once.

## 6. Verification

- `vane-http` unit tests: host/path/domain scoping, `Secure`, `Max-Age=0`
  deletion, config globals merged with an existing header, RFC default-path.
- `vane-http` fixture tests: login stores the session cookie and unlocks
  `/protected`; server-side expiry causes exactly one re-login and a
  successful retry; wrong credentials are reported as unauthenticated.
- `vane-audit/tests/e2e_session.rs`: session-enabled scan reaches
  `/account?q=hello` and reports reflected XSS; the same fixture without a
  session never discovers the page.
- `examples/session-demo/`: runnable target plus `auth.toml` / `anon.toml`.

## 7. Deliberately not built yet

- **Dynamic CSRF token scraping**: today `extra_fields` is static. Next step
  is a login page pre-fetch + form field extraction/selector.
- **Logout detection by page shape**: only 401/403 and redirect-to-login are
  treated as expiry. A target that renders a "signed out" 200 page needs a
  configurable `logout_indicator`.
- **JSON login bodies and multi-step flows (MFA/TOTP)**: form encoding only.
- **Secret hygiene in the report**: credentials are never written to findings,
  but there is no separate redaction pass over the traffic log yet.
- **HTTPS**: supported since Phase 5g (and configurable CAs, mTLS, version
  bounds, and insecure lab mode since Phase 5h via `[tls]`/CLI TLS flags);
  `Secure` cookies are sent on `https://` requests and withheld on plain
  `http://`.
