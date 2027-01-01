# Authenticated Scanning Guide

Many applications expose their most important functionality only after a user
signs in. Authenticated scanning allows Vane to sign in with a test account
before discovery, keep the resulting session cookies for crawling and active
testing, and recover when a session expires during a scan.

This guide explains session configuration, login behavior, cookie handling,
security practices, and troubleshooting.

> **Authorization:** Only use credentials for accounts you are authorized to
> use for security testing. Prefer a dedicated test account in a non-production
> or staging environment, and confirm that automated login and active probing
> are permitted by your rules of engagement.

---

## How authenticated scanning works

When a session is enabled, Vane follows this workflow:

```text
Vane starts scan
      |
      v
Read [session] configuration from preset
      |
      v
Send login request (POST form body or GET query string)
      |
      v
Evaluate login success status and/or body indicator
      |
      +---- login failed ----> Continue unauthenticated and report status
      |
      +---- login succeeded -> Store session cookies in the scan cookie jar
                                      |
                                      v
                           Crawl authenticated pages
                           Run passive checks on authenticated traffic
                           Apply session cookies to active probes and fuzzing
                                      |
                                      v
                    If a response returns 401/403 or redirects to login URL,
                    re-authenticate once (when reauth = true) and retry
```

Login outcome is surfaced in the scan summary and task progress so you can
verify whether the assessment actually ran with an authenticated session.

---

## Quick start

### 1. Create a session-enabled preset

Session settings live in the `[session]` section of a TOML preset. The
following example signs in to a staging application with a form `POST`:

```toml
# authenticated-profile.toml
[selection]
passive = true
light_active = true
medium_active = false
intrusive_active = false

[execution]
max_requests_per_second = 20.0
crawl_max_depth = 4
crawl_max_pages = 100

[session]
enabled = true
login_url = "https://staging.example.test/login"
login_method = "POST"
username_field = "username"
password_field = "password"
username = "assessment-user"
password = "use-a-protected-secret-file"
success_indicator = "Welcome"
reauth = true
```

> **Security:** Avoid committing real credentials to source control. Keep
> presets containing test credentials in a protected file, inject them from a
> secret-management step when generating the file, and restrict file
> permissions on the Vane host.

### 2. Inspect the profile

```sh
vane phases ./authenticated-profile.toml
```

The output summary includes a session line showing whether a session is enabled
and which login URL is configured.

### 3. Run the scan

```sh
vane scan https://staging.example.test/ \
  --preset ./authenticated-profile.toml \
  --out reports/staging-auth \
  --fail-on high
```

Check the scan output for the session summary. A successful run reports a
message similar to:

```text
session: login succeeded (status 200, 1 cookie(s))
```

A failed login does not silently disappear. Vane continues scanning
anonymously and reports that authentication was not established:

```text
session: login did not authenticate (status 401)
session: continuing unauthenticated; protected areas will be missed
```

The CLI scan summary prints the login outcome (`login succeeded` or did not
authenticate, with status and cookie count when available). MCP scan tasks
surface session progress messages through `get_task`.

### 4. Verify authenticated coverage

- Compare crawl page counts and finding lists with and without the session
  preset. Protected links and pages should appear only in the authenticated run.
- Review the HTML report or scan summary URLs to confirm the account reached
  protected routes.
- If the account is expected to see only a subset of the application, confirm
  that subset is represented in the site map and scan output.

---

## Session configuration reference

Configure session behavior in `[session]`:

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | Boolean | `false` | Enables login handling. Requires a valid absolute `login_url` to perform a login. Not needed for `[session.cookies]`. |
| `login_url` | String | Not set | Absolute URL of the login endpoint, such as `https://app.example.test/login`. Required for an active login flow. A relative or invalid value is ignored as if it were not set. |
| `login_method` | String | `"POST"` | `"POST"` sends credentials as an `application/x-www-form-urlencoded` form body; `"GET"` sends credentials as query parameters. |
| `username_field` | String | `"username"` | Form field name for the account username. |
| `password_field` | String | `"password"` | Form field name for the account password. |
| `username` | String | Not set | Username value for the test account. |
| `password` | String | Not set | Password value for the test account. |
| `extra_fields` | Table of strings | Empty | Additional static form fields sent with the login request, such as CSRF tokens, tenant identifiers, remember-me flags, or locale values. |
| `cookies` | Table of strings | Empty | Pre-seeded cookies (`name = "value"`) added to the cookie jar before the first request. Applied globally to outgoing requests, even when `enabled = false`. |
| `success_status` | Integer | Not set | Expected HTTP status code for a successful login. |
| `success_indicator` | String | Not set | Body substring that proves authentication succeeded. Checked against the final login response body. |
| `reauth` | Boolean | `true` | Re-authenticate once and retry a request when the session looks expired: a `401`, a redirect to the login URL, or a response containing `logged_out_indicator`. A `403` counts only when `check_url` confirms the session is gone, so blocked or forbidden probes never trigger a login. |
| `reauth_min_interval_secs` | Integer | `10` | Minimum seconds between automatic re-logins, preventing login storms against a target that keeps rejecting the session. |
| `logged_out_indicator` | String | None | Body substring that only appears when logged out (for example the login form title). |
| `check_url` | String | None | Authenticated page fetched to confirm a suspected logout before re-authenticating. Uses `success_indicator` when set. Also allows [parallel sessions](#parallel-sessions). |
| `fetch_login_form` | Boolean | `true` | Fetch the login page first, carry its hidden fields (CSRF tokens, view state) and cookies into the login request, and post to the form's own `action`. |
| `login_body_format` | String | `"form"` | `"form"` for URL-encoded bodies or `"json"` for JSON login APIs. |
| `token_json_path` | String | None | Dot path of a token in a JSON login response (`access_token`, `data.token`). The token is sent on every request in `token_header`. |
| `token_header` / `token_prefix` | String | `Authorization` / `"Bearer "` | Header and prefix used for a captured token. |
| `totp_secret` | String | Not set | Shared secret of an authenticator app (base32). `{totp}` in a field value becomes the current code. |
| `totp_digits` / `totp_period_secs` | Integer | `6` / `30` | Length and lifetime of the codes. |
| `steps` | List of tables | Empty | Further requests that complete the login. See [Logins with several steps](#logins-with-several-steps). |

> **Note:** Setting `enabled = true` without a valid absolute `login_url` does
> not perform a form login. The scan prints `session: no login configured` and
> `session: continuing unauthenticated`, even if `[session.cookies]` are being
> sent. If your workflow starts from an existing session cookie, leave
> `enabled = false` and set only `[session.cookies]`.

---

## Configuration examples

### Login with additional form fields

Some applications require a static CSRF token, tenant selector, or remember-me
field during login:

```toml
[session]
enabled = true
login_url = "https://app.example.test/sign-in"
login_method = "POST"
username_field = "email"
password_field = "password"
username = "tester@example.test"
password = "use-a-protected-secret-file"
success_status = 200
success_indicator = "Account overview"
reauth = true

[session.extra_fields]
csrf = "static-token-provided-for-test-account"
tenant = "security-testing"
remember = "true"
```

> **Note:** per-session CSRF tokens on the login form no longer need to be
> copied into `extra_fields`: with `fetch_login_form = true` (the default)
> hidden fields are read from the live login page.
>
> `extra_fields` values may contain `{username}`, `{password}`, and `{totp}`.
> Vane does not solve CAPTCHAs, and does not receive codes by SMS or e-mail; use
> a pre-seeded cookie for such accounts.

### Logins with several steps

`[[session.steps]]` lists the requests that follow the user name and password,
in order. Without a `url`, a step submits the form on the page the previous
request led to, including its hidden fields:

```toml
[session]
enabled = true
login_url = "https://app.example.test/login"
username = "tester"
password = "use-a-protected-secret-file"
success_indicator = "Dashboard"
# Shown next to the QR code when the authenticator app is set up.
totp_secret = "GEZDGNBVGY3TQOJQ"

[[session.steps]]
fields = { code = "{totp}" }

[[session.steps]]
url = "/tenants/42/select"
expect = "Dashboard"
```

| Step key | Default | Description |
|---|---|---|
| `url` | Form of the previous page | Address, absolute or relative to `login_url`. |
| `method` | `POST`, or `GET` for a `url` without `fields` | Request method. |
| `fields` | Empty | Field values. `{username}`, `{password}`, `{totp}`, and `{token}` (the token of `token_json_path`) are filled in. |
| `body_format` | `"form"` | `"form"` or `"json"`. |
| `expect` | Not set | Text the response must contain. Otherwise the login has failed. |

Each one-time code is used once. Logging in again within the same 30 seconds
waits for the next code, so a login with codes audits with one session.

### Form tokens during the scan

Forms often carry a hidden token that is valid for one session or a single
submission. The active audit recognises such fields, reads a current value from
the page with the form, and puts it in place of the one seen during the crawl.
This needs no configuration. Forms whose token is valid once are tested one
request at a time per session, which takes longer.

### Testing access control with two accounts

Give Vane a second account with the same or fewer rights:

```toml
[access_control]
username = "second-tester"
password = "use-a-protected-secret-file"
```

or, for sessions without a login form, its cookies or headers:

```toml
[access_control.cookies]
sid = "session-cookie-of-the-second-account"
```

The site is crawled again as the second account. Pages only the first account
was led to are then requested as the second one. *Broken access control* is
reported when the second account receives the page's own content, although no
page it can see leads there and the page is refused without a login. The
finding is firm when the content names the first account (`session.username`),
and otherwise tentative: check whether the second account is meant to read it.

By default only `GET` requests are sent, and nothing is submitted as the second
account.

To test changes as well, set `test_changes = true` under `[access_control]`.
For forms and API calls of the first account that write text, Vane then

1. sends the request as the first account with a random word in one field,
2. looks for a page only the first account is led to that shows the word,
3. sends the request as the second account with another word, and
4. reports the problem if the page now shows the second word instead.

Afterwards the first account sends the original request again. The finding says
whether that worked. Requests that delete something, that contain a password,
or that log in or register are left out. Use this with test accounts only:
records are really changed for a moment, and mails or other effects of saving
them do happen.

### Pre-seeded cookies

Use pre-seeded cookies when form login is not practical—for example, an
environment behind SSO, a test account whose login requires MFA, or a workflow
where a separate setup step obtains a valid session cookie.

```toml
[session]
enabled = false

[session.cookies]
sid = "replace-with-a-valid-session-cookie"
```

When `[session.cookies]` values are configured, Vane applies them to outgoing
requests from the scan stack, whether or not `enabled` is set. Leave
`enabled = false` for cookie-only sessions; setting it to `true` without a
`login_url` only produces misleading `no login configured` and
`continuing unauthenticated` messages. Any `Set-Cookie` values received during the scan
are also stored according to their domain, path, and security attributes.

### Disabling automatic re-authentication

```toml
[session]
enabled = true
login_url = "https://app.example.test/login"
username = "tester"
password = "use-a-protected-secret-file"
success_indicator = "Dashboard"
reauth = false
```

Set `reauth = false` if re-login attempts could trigger account lockout
protections or disrupt stateful workflows. With re-authentication disabled, an
expired session remains unauthenticated for subsequent requests.

### GET-based login

For legacy applications that accept credentials in the login query string:

```toml
[session]
enabled = true
login_method = "GET"
login_url = "https://legacy.example.test/login"
username_field = "user"
password_field = "pass"
username = "tester"
password = "use-a-protected-secret-file"
success_indicator = "Signed in"
```

> **Note:** Passing credentials in a GET URL is visible to servers, proxies, and
> logs. Prefer `POST` whenever the application supports it, and use a dedicated
> test account.

---

## Login behavior and success evaluation

### How credentials are sent

- With `login_method = "POST"`, Vane sends an HTTP form submission with
  `Content-Type: application/x-www-form-urlencoded`, containing the configured
  username field, password field, and any `extra_fields`.
- With `login_method = "GET"`, Vane appends the same fields to the login URL as
  query parameters.
- The login request uses the same transport configuration as the scan: TLS
  options, HTTP/2 or h2c settings, proxy routing, and rewrite rules. If your
  login endpoint is behind a private CA or proxy, configure those options in the
  same preset or on the command line.

### How success is determined

Vane evaluates the final login response after following redirects:

| `success_status` | `success_indicator` | Result when |
|---|---|---|
| Set | Set | Both the status matches **and** the indicator appears in the body. |
| Set | Not set | The response status matches. |
| Not set | Set | The indicator appears in the body (and the request did not fail at transport level). |
| Not set | Not set | Any response status below `400` is considered successful. |

For reliable authentication detection, configure at least one strong signal:

- Use `success_status = 200` when the login process redirects to a final
  authenticated page that returns `200`.
- Use `success_indicator` with text that appears only on the authenticated
  page—not on the login form or a generic error page.
- Avoid indicators that appear on both public and private pages, such as a
  generic site title or header logo.

### Behavior when login fails

If login cannot be completed or the success criteria are not met:

- Vane does **not** abort the scan.
- It continues assessing publicly reachable content.
- The session status reports that authentication was not established, and the
  session outcome indicates that protected areas may be missed.
- Findings from the scan apply to the anonymous scope that was actually
  discovered.

This behavior ensures public findings are not lost merely because credentials
were invalid or an authentication flow changed. Treat a failed login result as a
configuration issue to fix before drawing conclusions about authenticated
coverage.

---

## Cookie handling

Vane owns a per-scan cookie jar that is shared by crawling, login, passive
checks, active probes, and fuzzing.

### Cookie scope and attributes

| Attribute / behavior | How Vane handles it |
|---|---|
| **Host-only vs `Domain`** | Cookies without a `Domain` attribute are scoped to the exact host. Cookies with `Domain=` match the domain and its subdomains according to cookie domain matching. |
| **`Path`** | Cookies are sent when the request path falls under the cookie path prefix. |
| **`Secure`** | `Secure` cookies are sent only on `https://` requests and withheld on plain `http://` requests. |
| **Deletion** | A `Set-Cookie` with `Max-Age=0` (or negative) removes the matching cookie from the jar. |
| **Expiry during a scan** | Scan sessions are treated as short-lived: non-zero `Max-Age`/`Expires` values do not actively evict cookies mid-scan. A deleted cookie (`Max-Age=0`) is still removed. |
| **Merging with request cookies** | When a request already carries a `Cookie` header, existing cookies are preserved and the session jar overrides values with the same cookie name. |
| **Configured global cookies** | `[session.cookies]` entries have no domain scope and are sent to every host contacted during the scan. Use this only when all targets are in scope and the cookie is safe to send to all contacted hosts. |

### Capturing cookies from responses

Every `Set-Cookie` response received through the scan transport contributes to
the jar, including cookies set during login redirects and intermediate hops.

### Re-authentication

When `reauth = true` (the default) and a login is configured:

- Responses with status `401 Unauthorized` or `403 Forbidden` are treated as
  possible session expiry signals.
- A followed redirect whose destination matches the configured login URL is
  also treated as a session-expiry signal.
- Vane performs one re-login and retries the original request once. If another
  task already completed a re-login while a request was in flight, concurrent
  work can avoid duplicating the login request.
- The scan's transport controls remain in effect during re-authentication.

> **Important:** Applications that indicate logout by rendering a `200` page
> with a "signed out" message, or that redirect to a non-login SSO endpoint, will
> not automatically trigger re-authentication. Monitor authenticated coverage
> and use a fresh session if the application has unusual expiry behavior.

---

## Security practices for authenticated assessments

- **Use a dedicated test account.** Avoid personal accounts, administrator
  accounts with unnecessary privileges, and accounts that can access real
  customer data unless explicitly required and authorized.
- **Protect credentials.** Store presets containing passwords or session cookies
  with restrictive filesystem permissions. In CI, generate the preset or mount
  it from a secret store for the duration of the job. Do not commit credentials
  to Git.
- **Protect reports and evidence.** Vane reports include request/response
  evidence and may contain session cookies, tokens, personal data, or sensitive
  response content. Store, transmit, and delete reports according to your
  organization's data handling policy; redact before sharing externally.
- **Limit session scope.** Use test accounts with the minimum permissions needed
  to reach the application areas in scope. Avoid sending pre-seeded global
  cookies to unrelated hosts.
- **Watch for account lockout and rate limits.** Lower request rates and
  concurrency for login-heavy targets, avoid repeated re-login loops, and use
  `reauth = false` when lockout risk is high.
- **Avoid destructive workflows.** Exclude logout, delete, payment, and
  irreversible action parameters from active testing using
  `insertion_points.skip_parameters`.
- **Use HTTPS.** Credentials sent over plain HTTP can be observed on the
  network. Use HTTPS for login endpoints and mark session cookies `Secure` and
  `HttpOnly` on the application side.
- **Verify with a fresh session.** If an authenticated scan produces unexpected
  results, compare with a fresh session and a known-good login to confirm that
  authentication and navigation behaved as expected.

---

## Troubleshooting authenticated scans

| Symptom | Likely cause | Resolution |
|---|---|---|
| `session: login did not authenticate (status ...)` or login failed | Wrong `login_url`, incorrect field names, wrong credentials, login endpoint expects JSON, or success criteria not matched. | Verify the login form action and field names, confirm method (`POST` vs `GET`), and inspect the response through a manual request. Use `success_status`/`success_indicator` values from a known successful login response. |
| Scan reports unauthenticated continuation | `enabled = true` but no valid absolute `login_url`, or success indicator/status did not match. | Set an absolute `login_url` and credentials; confirm success criteria. For cookie-only sessions, set `enabled = false`; the cookies are still sent. Check for redirect to a different host or path than expected. |
| Login succeeds manually but Vane remains anonymous | Vane is connecting to a different environment, proxy, host, or HTTP version; or the application sets cookies with attributes that prevent sending (for example `Secure` cookie over `http://`, or mismatched domain/path). | Compare transport flags (`--proxy`, `--ca-file`, `--http1`, `--h2c`) with the environment. Use HTTPS for `Secure` cookies. Confirm redirects and final hostnames. |
| Protected pages are discovered, then requests become unauthenticated mid-scan | Session expiry, CSRF protection, account lockout, or logout triggered by a probe. | Keep `reauth = true` if allowed, reduce scan rate, exclude logout/state-changing parameters, and use a dedicated account with stable session behavior. For applications that return `200` login pages instead of `401`/`403`, refresh the session or split scans. |
| Login fails because of a dynamic CSRF token or MFA prompt | Vane sends static form fields only and does not scrape rotating tokens or automate MFA. | Use a pre-seeded session cookie from an authorized setup step, or configure an endpoint/workflow that does not require dynamic tokens. |
| Redirect loop or re-login storm | Login URL or `success_indicator` caused repeated re-authentication; target rejects the session immediately. | Set `reauth = false` temporarily, verify credentials and cookie attributes, and confirm the login endpoint does not require an additional step. Lower request rate. |
| `[session.cookies]` cookie not sent | Domain/path/header behavior or cookie value format invalid. | Global configured cookies are sent to every host; verify the target receives the cookie name/value as expected and that no request/header rewrite strips or overrides it. |
| Reports show requests without cookies | Session not established, cookies withheld (for example `Secure` over HTTP), or custom probe path does not use the scan session. | Confirm login status and use HTTPS when required. Keep in mind some host-level or raw probes may not carry session cookies; review probe evidence and documented check behavior. |
| Account lockout or unexpected session termination | Repeated login retries, active testing of auth endpoints, or shared test account usage. | Reduce request rate, set `reauth = false`, exclude auth-sensitive parameters, coordinate use of the test account, and reset the account through approved procedures. |
| `enabled = true` has no effect and no login is performed | `login_url` is missing, relative, or not a valid URL. | Add an absolute `login_url` and credentials/fields, or leave `enabled = false` and use `[session.cookies]` for pre-seeded authentication. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current session limitations

- **Form-based login only:** Supports `application/x-www-form-urlencoded` POST
  logins and GET query-string logins. JSON login bodies, GraphQL login
  mutations, and multi-step login wizards are not built in.
- **Static extra fields:** Additional form fields such as CSRF tokens are
  configured values; dynamic form scraping is not performed.
- **MFA/SSO/OAuth flows:** Browser-driven login, one-time passcodes, and
  interactive SSO flows are not automated. Pre-seeded cookies can be used when
  your authorization and security policy permit session reuse.
- **Expiry detection:** Re-authentication triggers on `401`/`403` status or a
  redirect to the configured login URL. Applications that return `200` pages for
  logged-out state need manual session management or a shorter scan scope.
- **Cookie lifetime:** Expiry timestamps do not evict cookies during a running
  scan; explicit cookie deletion (`Max-Age=0`) does remove them.
- **Credential redaction:** Configured usernames/passwords and cookie values are
  not printed in scan progress summaries, but reports contain captured request
  evidence and may include session material. Handle reports as sensitive
  artifacts.
- **Single session per scan:** A scan uses one login configuration. Role-matrix
  or multi-user differential testing requires separate scan runs with separate
  presets or profiles.

---

## Related documentation

- [Architecture and Configuration Guide](02-architecture.md)
- [Active Scanning Guide](05-active-audit.md)
- [CI/CD and SARIF Reporting](09-ci.md)
- [Troubleshooting Guide](23-troubleshooting.md)

### Token-based API login with static headers

```toml
[http.headers]
X-Api-Key = "lab-key"

[session]
enabled = true
login_url = "https://api.example.test/auth/login"
login_body_format = "json"
username = "scanner"
password = "change-me"
token_json_path = "data.access_token"
logged_out_indicator = "token expired"
```

The JSON login response's `data.access_token` is sent as
`Authorization: Bearer <token>` on every request; `X-Api-Key` is added to
every request that does not set it already.

Configured credentials (static headers, captured tokens, and `[session.cookies]`)
are only sent to the scan target and to the configured login and check URLs.
They are never sent to another host, including after a redirect.

Some requests are written byte by byte and must not be signed in: framing
probes, requests with a changed `Host` header, and visits without a session.
They carry the static headers that say who is scanning, such as `User-Agent` or
`X-Scan-Owner`, but none that may be a credential. Those are headers whose name
contains a word such as `auth`, `cookie`, `key`, `secret`, `session`, or
`token`, and values that start with `Basic`, `Bearer`, or `Digest`. Choose a
name without these words for a header that identifies the scan.

### Parallel sessions

Many servers, including PHP with its default session storage, process one
request per session at a time. With a single login, one slow page then blocks
the whole scan. When `check_url` is set, Vane logs in up to 10 times and
spreads the active audit over those sessions. If the application ends the
first session when a second one begins, Vane notices through `check_url` and
continues with one. Unauthenticated scans use separate cookie sessions too.
