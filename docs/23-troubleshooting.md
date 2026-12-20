# Troubleshooting Guide

This guide helps you diagnose and resolve common issues across Vane
installation, configuration, target discovery, authenticated scanning,
transport controls, active testing, OAST callbacks, custom checks, reporting,
CI/CD, stores, and the MCP server.

Use the task-specific guides for detailed explanations of individual features;
this page provides a structured diagnostic workflow, quick-reference tables, and
cross-links to the most relevant sections.

---

## Start with a systematic check

When a command behaves unexpectedly, work from the outside in instead of
changing many settings at once.

### 1. Confirm the executable and version

```sh
which vane
vane --version
vane --help
```

- Ensure the `vane` command you are calling is the binary you intend to use.
- If using a source checkout, replace `vane` with `./target/release/vane` in
  documentation commands.
- In containers or CI, confirm the binary is on `PATH` inside the container or
  invoked with the correct absolute path.

### 2. Separate standard output and standard error

- **Standard output** contains command results: scan summaries, finding lists,
  table/JSON output, and report paths. In `vane mcp` mode, stdout contains only
  MCP JSON-RPC traffic.
- **Standard error** contains progress messages, warnings, errors, startup logs,
  and terminal banner output.
- When capturing logs in scripts or issue reports, capture both streams:

```sh
vane scan "$TARGET" --preset ci --out reports/scan >scan.stdout 2>scan.stderr
echo "exit=$?"
```

### 3. Validate configuration before scanning

```sh
vane presets
vane phases <preset-id-or-path>
```

This catches unknown presets, TOML syntax/type errors, and invalid values before
network work begins.

### 4. Check the exit code

| Exit code | Meaning |
|---:|---|
| `0` | Command completed successfully; if `--fail-on` was used, no finding met the threshold. |
| `1` | Validation, configuration, network, file, store, or runtime error prevented successful completion. |
| `2` | Policy failure: the scan completed and reports were written, but one or more findings met or exceeded `--fail-on`. Also returned for command-line usage errors such as an unknown flag or `--http1` with `--h2c`. |

To tell a policy failure from a usage error, check whether reports exist and
whether the output contains a `policy: failing` message.

### 5. Reduce to a minimal reproduction

- Test the target with `vane send` using one raw request before running a full
  scan.
- Test a single preset or purpose-built custom TOML file rather than combining
  many overrides.
- Lower `crawl_max_pages`, `max_per_request`, and payload counts to make output
  easier to inspect.
- For custom YAML checks, validate them with the MCP `validate_dsl_checks` tool
  if available, or load only that check file in a scan.

### 6. Review reports and evidence

- Open the HTML report and expand evidence exchanges for findings you did not
  expect or cannot reproduce.
- Use JSON reports for automation and counts; use HTML reports for full
  request/response evidence bodies and remediation text.
- Remember reports can contain sensitive request and response data; redact
  before sharing externally.

---

## Terminal output and banner behavior

| Symptom | Cause | Resolution |
|---|---|---|
| Banner does not appear in CI logs or redirected output | The banner is only printed when standard error is a terminal. Non-TTY stderr intentionally suppresses it to keep logs clean. | Expected behavior. Use `--no-banner` explicitly if desired. |
| Banner is monochrome in a terminal | `NO_COLOR` is set, `TERM=dumb`, `--color never` is active, or the terminal does not support ANSI true colour. | Unset `NO_COLOR`, use a true-color-capable terminal, or pass `--color always` only when the destination understands ANSI escapes. |
| ANSI escape codes appear in captured logs | Output is being forced with `--color always`, or captured from a terminal-attached process. | Use `--color never` and/or `--no-banner`, or set `NO_COLOR=1`. |
| Banner appears on standard output or corrupts JSON | Standard banner output is written to standard error, not standard output. MCP mode reserves stdout for JSON-RPC. | Redirect or capture stdout separately from stderr. Do not wrap `vane mcp` in a script that writes to stdout. |
| Progress lines look different from documentation examples | Progress messages depend on enabled features and scan path; wording may include session, OAST, Nuclei skip messages, resume messages, or store messages. | Treat progress lines as informational. Rely on exit codes, summary lines, and report files for automation. |

---

## Installation, startup, and environment issues

| Symptom | Likely cause | Resolution |
|---|---|---|
| `vane: command not found` | Binary directory not on `PATH`, or you are using a source checkout without the local binary path. | Add the install directory to `PATH`, invoke the absolute path, or run `./target/release/vane` after building from source. |
| Prebuilt binary fails to start with a glibc/loader error | Linux prebuilt binary requires glibc 2.34 or later; host is older or platform is not Linux x86_64. | Use a supported Linux x86_64 system, run inside a compatible container, or build from source with Rust 1.88+. |
| Build from source fails | Rust toolchain older than 1.88 or missing build dependencies. | Install a Rust toolchain meeting the declared Rust 1.88+ requirement and retry the build. Confirm the correct project directory. |
| Docker command cannot find image or exits immediately | Image not built with expected tag, entrypoint arguments incorrect, or container starts `vane` without a subcommand. | Build with `docker build -t vane .`, run `docker run --rm vane --help` to verify, and pass the desired subcommand arguments after the image name. |
| `permission denied` writing reports or store | Output directory or store parent directory missing/unwritable, or container mount not writable by the container user. | Create output directories in advance, check filesystem permissions, and mount writable report/store volumes. Use paths inside the container that correspond to mounted directories. |
| `no space left` / write failure during long scan | Evidence, store history, crawl archives, or reports consumed disk space. | Free space or point `--out` and `--store` to a larger volume. Apply retention policies for old reports and stores. |
| Configuration file paths fail in CI but work locally | Relative paths resolved against the process working directory; CI working directory differs or files are not mounted in the container. | Use absolute paths anchored to the repository checkout or container mount for presets, rewrite files, OpenAPI specs, custom checks, templates, certificates, and keys. |
| Invalid `--preset` / TOML parse error at startup | Unknown built-in preset ID, typo, wrong value type, invalid duration syntax, or missing file. | Run `vane phases <preset>` to validate. Durations must use inline tables such as `{ secs = 20, nanos = 0 }`, not strings like `"20s"`. |

---

## Preset and configuration problems

For full configuration semantics, see the
[Architecture and Configuration Guide](02-architecture.md) and
[Presets and Configuration Profiles](12-presets.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| `unknown preset` error | Typo or a custom path that does not end in `.toml`, contain a path separator, or exist as a file. | Use a built-in ID (`passive`, `light`, `medium`, `intrusive`, `ci`, `deep`) or pass an existing TOML path. Built-in IDs are case-insensitive. |
| Custom preset settings appear ignored or unexpectedly default | Omitted keys in a custom preset take built-in defaults; custom presets do not inherit from a named built-in preset. | Explicitly set every key you want changed. Run `vane phases <your-file.toml>` to confirm the resolved selection, OAST, session, and phases. |
| `selection:` tuple in `vane phases` is confusing | Tuple order is `(passive, light_active, medium_active, intrusive_active)`. | Compare each boolean with your intended tier flags. |
| OAST unexpectedly disabled | The selected preset has `[oast] enabled = false` (built-in `light`, `ci`, `passive`) or custom preset omitted it. | Use `medium`/`intrusive`/`deep` or set `[oast] enabled = true` in a custom profile. |
| Session settings have no effect | `[session] enabled = true` without a valid `login_url` (the scan then runs unauthenticated), invalid credentials, or wrong preset selected. | Set `login_url` and fields/credentials, or use `[session.cookies]` for pre-seeded sessions. Check scan session summary. |
| CLI override not changing a setting | That configuration key has no corresponding CLI flag. | Put the setting in a preset TOML file and pass it with `--preset`. CLI flags cover only documented options such as TLS, HTTP, proxy, rewrite, OpenAPI, checks, Nuclei templates, store, output, and policy. |
| Values accepted in preset but scan behavior unclear | `execution.speed`, `execution.accuracy`, `execution.skip_ineffective_checks`, and `insertion_points.quick_kinds` are accepted but have no effect in the current release. | Use the explicit keys documented in the configuration reference to tune scan behavior. |
| Preset file contains real credentials | Credentials committed or stored in a shared location. | Remove credentials from version control, rotate them, and move credential-bearing presets to protected files or secret-injected runtime files. |

---

## Target discovery and crawling problems

| Symptom | Likely cause | Resolution |
|---|---|---|
| `parsing start URL` or unsupported scheme error | Target URL malformed or scheme is not `http`/`https`. | Provide a complete `http://` or `https://` URL. |
| Scan finds zero or very few pages | Start URL unreachable, DNS/network failure, TLS verification failure, authentication required, links not crawlable, same-origin restriction, or crawl limits reached. | Test reachability with `vane send` or `curl` from the Vane host. Verify TLS options and session status. Raise `crawl_max_depth`/`crawl_max_pages`/`crawl_time_limit` if limits stopped discovery. Links outside the start origin are intentionally not followed. |
| Application is a JavaScript SPA and no pages/inputs are found | Vane does not execute a headless browser or dynamically render client-side routes/forms. | Provide server-rendered entry links, seed API requests through `--openapi`, supply direct URLs/requests to `vane send`/`vane fuzz`, or supplement with manual/browser-assisted testing. |
| API endpoints are not discovered | Endpoints are unlinked and no OpenAPI/Swagger spec was supplied, or spec failed validation. | Pass `--openapi <spec>` or configure `[api] openapi` in the preset. Verify `api: imported N operation(s)` progress line. |
| Crawl stops early or misses pages with warnings/errors | Target returned errors, timeouts, rate limits, redirects beyond limits, or crawl caps were hit. | Review standard error and scan summary; raise limits if appropriate; lower request rate/concurrency; verify proxy/TLS/session settings. Some errors may indicate protected or unstable target areas. |
| Requests return `403`, `429`, or WAF block pages | Target or intermediary rate-limits or blocks automated traffic; missing headers/cookies; authorization scope issue. | Reduce `max_requests_per_second` and `per_host_concurrency`, confirm authorized testing window, verify session/auth headers (including rewrite rules), and coordinate with target owners. |
| Page forms are not automatically submitted | Vane does not perform general form auto-submission during crawling; form fields become input positions when requests are discovered/issued. | Use OpenAPI seeding for POST/form operations, custom check/fuzz workflows, or `vane send` for explicit form submissions where authorized. |
| Requests time out | Target slow/unreachable, low `request_timeout`, proxy/network issues, or TLS handshake delay. | Increase `execution.request_timeout` (duration table), check network path and proxy, lower concurrency, and verify target health. |
| Scan takes much longer than expected | Large crawl/spec, active medium/deep profile, OAST waits, timing probes, large payload/check counts, or low rate limits. | Use `ci` or `passive` for quick runs, reduce crawl limits, restrict insertion kinds/max points, lower unnecessary OAST waits, or split large API specs/runs. |

---

## Authenticated scanning problems

For configuration details and cookie rules, see the
[Authenticated Scanning Guide](07-sessions.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Login did not authenticate or scan continues unauthenticated | `login_url` missing/wrong, incorrect field names, wrong credentials, login endpoint expects JSON/multi-step flow, or `success_status`/`success_indicator` mismatch. | Confirm the actual form action, method (`POST`/`GET`), field names, and final authenticated response. Configure a status and/or body indicator that appears only after successful login. |
| Login appears to succeed but protected pages are still absent | Protected content not linked from public pages, application requires additional headers/tenant state, or redirect chain lands elsewhere. | Verify authenticated user's visible links/pages; seed protected routes through OpenAPI or direct requests; configure `extra_fields`/rewrite rules; inspect post-login responses. |
| Rotating CSRF token or MFA blocks login | Vane sends static `extra_fields` and does not scrape rotating login forms or automate MFA/SSO flows. | Use a pre-seeded session cookie from an approved setup step (`[session.cookies]`) or configure an environment/login path that supports static test-account login. |
| Session expires mid-scan and requests become unauthenticated | Target returns `401`/`403` or redirects to login URL; `reauth` disabled or application returns HTTP 200 login page instead. | Keep `reauth = true` if allowed, lower scan rate/duration, avoid lockout/state changes, and use a fresh session. Applications using 200 login pages need fresh sessions or shorter scope. |
| Account lockout or repeated login attempts | `reauth` retries, multiple scans using the same account, or active probes against auth endpoints. | Set `reauth = false`, reduce request rate, exclude auth-sensitive parameters with `skip_parameters`, coordinate test-account usage, and reset through approved account procedures. |
| Cookies not sent as expected | Cookie not set by login, `Secure` cookie over `http://`, domain/path mismatch, cookie expired/deleted, or pre-seeded cookie configuration issue. | Use HTTPS for `Secure` cookies, verify login `Set-Cookie` responses and target host/path, and confirm `[session.cookies]` syntax. Review evidence exchanges and session summary. |
| Reports contain session cookies or sensitive response data | Assessment reports include captured request/response evidence by design. | Treat reports as sensitive; redact before sharing and follow data handling/retention policies. |

---

## TLS, HTTP/2, and proxy problems

### TLS and HTTPS quick reference

Detailed guidance: [HTTPS and TLS Configuration Guide](18-https.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Certificate verification error (unknown issuer, self-signed, chain failure) | Private CA not trusted, incomplete chain, or lab self-signed certificate. | Supply `--ca-file <pem>` or preset `[tls] ca_file`. Use `--insecure` only for isolated lab targets. |
| Hostname verification failure | URL hostname/IP does not match certificate SAN. | Use the certificate's valid hostname in the URL; do not bypass verification for production systems. |
| mTLS handshake failure | Missing client cert/key pair, mismatched key, untrusted client CA, expired cert, or passphrase-protected key. | Provide both `--client-cert` and `--client-key`; verify match/expiry/CA; use supported PEM key formats; decrypt keys via protected workflow if needed. |
| TLS version handshake failure | Server supports a version outside configured bounds, or invalid/broken bounds. | Use `--tls-min`/`--tls-max` (or `[tls]` keys) with valid `1.2`/`1.3` values and minimum ≤ maximum. |
| Configuration rejected before network | Missing/empty CA, only one client auth file, invalid version, or invalid certificate/key content. | Fix paths/content and ensure paired files. Error names the offending setting or path. |
| CRL/OCSP/cipher/PKCS#12 support requested | Those controls/formats are not built in. | Use PEM keys/certs (PKCS#8/PKCS#1/SEC1), rely on system/network policy for revocation/ciphers, and convert PKCS#12 to PEM outside Vane. |

### HTTP/2 and h2c quick reference

Detailed guidance: [HTTP/2 and h2c Guide](19-http2.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| `--http1` and `--h2c` conflict error | Mutually exclusive flags (exit code `2`, usage error). | Choose one; `--http1` forces HTTP/1.1, `--h2c` enables cleartext HTTP/2 prior knowledge. |
| `http.h2c requires http.http2 = true` | h2c enabled while HTTP/2 disabled in resolved config. | Set `http2 = true` or remove h2c/`--h2c`. |
| Plain HTTP target fails under `--h2c` | Target supports HTTP/1.1 only; h2c uses prior knowledge with no upgrade fallback. | Remove `--h2c` or split h2c-only services into separate scans. |
| HTTPS still uses HTTP/1.1 with default config | Server/proxy does not advertise `h2` via ALPN, or `--http1`/preset disabled HTTP/2. | Verify server ALPN support; fallback to HTTP/1.1 is expected when h2 is not offered. |
| Framing checks do not test HTTP/2 | `A5` raw framing probes are HTTP/1.1-only. | Expected behavior; use protocol-specific testing tools where authorized. |

### Proxy quick reference

Detailed guidance: [HTTP Proxy Guide](20-proxy.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Invalid proxy URL error | Unsupported scheme (`socks5://`, `https://`), missing host, port `0`, or path/query/fragment. | Use `http://[user:pass@]host[:port]` (scheme-less `host:port` accepted). Only HTTP upstream proxies are supported. |
| Proxy 407 authentication required | Missing/wrong proxy credentials or special characters not percent-encoded in URL userinfo. | Percent-encode reserved characters in `user:pass` and verify credentials. |
| `CONNECT` failed with HTTP status | Proxy blocks target/port, refuses tunneling, or returns non-200 response. | Check proxy ACL/logs and authorize destination host/port for `CONNECT`. |
| Proxy timeout/refused/malformed response | Proxy unreachable, slow, or response headers >16 KiB. | Verify proxy network path/health and use standard compact proxy responses. |
| TLS error when using proxy | Certificate verification fails inside the tunnel; proxy itself may be working. | Supply correct `--ca-file`/client cert/TLS bounds for the destination. |
| `no_proxy` bypass not working | Pattern does not match destination hostname; ports are not part of matching. | Use host-only domain, leading-dot domain, IP, CIDR, or `*`. Check post-redirect destination host. |
| Environment proxy variables ignored | Vane does not read `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`. | Configure `[proxy]` or `--proxy`/`--no-proxy` explicitly. |
| Proxy failure aborts scan rather than connecting directly | Vane does not silently retry around a failed proxy. | Add intended direct destinations to `no_proxy`; otherwise fix proxy configuration. |

---

## Active scanning, detection, and OAST problems

### Active checks do not run or produce no findings

| Symptom | Likely cause | Resolution |
|---|---|---|
| No active findings at all | Preset is `passive`, crawl discovered no usable pages, or scan failed before active stage. | Run `vane phases <preset>`; use `light`/`ci` or higher; check crawl summary and standard error. |
| Some parameters not tested | Parameter in `skip_parameters`, kind not in `insertion_points.kinds`, or `max_per_request` cap reached. | Review `[insertion_points]` settings; inspect derived positions for a representative request with `vane fuzz --list-positions`; adjust carefully. |
| Medium/deep checks missing | Selection flags don't enable required tier in custom preset. | Explicitly enable `medium_active` or `intrusive_active` as intended; verify with `vane phases`. |
| Blind/OAST checks missing under `light` | Built-in `light` disables OAST even though some blind checks are `A2`. | Use `medium` or a custom profile with OAST enabled. |
| Stored XSS not found under light | `S2` stored revisit requires medium tier or higher. | Use `medium`, `intrusive`, or `deep`, or custom profile enabling medium phases. |
| Timing or boolean SQLi results inconsistent | Dynamic page content, latency, target load, or WAF interference affects differential/timing checks. | Reduce concurrency, increase timeout, rerun in stable window, inspect evidence, and verify manually. |
| SQLi/SSTI/EL/JWT/CORS/GraphQL findings absent | Relevant request/input not discovered, auth needed, feature conditions not met, or target not vulnerable. | Confirm pages/API seeds, session login, input positions, and check phases. Seed authenticated/header-bearing requests via OpenAPI or rewrite rules. See [Check Coverage and Tuning Guide](16-check-corpus.md). |
| Many duplicate or merged-looking findings | Vane consolidates findings sharing rule ID, URL, and parameter, combining evidence. | Expected behavior. Review evidence and detail; use distinct base rule IDs/metadata for custom checks that need separate reporting. |
| Findings seem like false positives | Some checks are heuristic, some WAF/error pages trigger signatures, and application context may make behavior intentional. | Review HTML evidence exchanges, reproduce with `vane send`/manual testing, confirm application context, and tune configuration rather than relying blindly on titles. |

### OAST listener and callbacks

Detailed guidance: [Out-of-Band Testing Guide](06-oast.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| No OAST listener starts | OAST disabled in preset or no selected check requires callbacks. | Use `medium`/`intrusive`/`deep` or custom preset with `[oast] enabled = true`. Check `vane phases`. |
| Listener bind error / address in use | Fixed bind port occupied or insufficient permission for low port. | Use free ports above 1024 or `:0` ephemeral ports; stop conflicting scans/processes. |
| Callback URLs unreachable from remote target | Default loopback mode, listener bound to `127.0.0.1`, missing `advertised_host`, missing DNS wildcard, or firewall/NAT blocking. | Set `advertised_host` to reachable host:port, bind to reachable interface, publish wildcard DNS for `zone`, and allow target egress/inbound callback traffic. |
| DNS callbacks arrive but HTTP don't (or vice versa) | Target egress allows only one protocol, wrong advertised port, or wildcard hostname points to unreachable address. | Confirm target network policy and DNS resolution/port mapping; either protocol callback can confirm evaluation where supported by the check. |
| No callback for suspected blind issue | Target not vulnerable, input point not eligible/not reached, OAST off, or target cannot perform outbound DNS/HTTP. | Validate network reachability with a controlled callback test, confirm active profile/OAST, and manually test eligible input where authorized. |
| Callback arrives late | Target latency exceeded `wait_ms`. | Increase `[oast] wait_ms`. Late callbacks before scan consolidation may still be correlated; callbacks after process exit cannot be captured. |
| MCP `list_oast_interactions` empty while scans have callbacks | Scan tasks use their own per-scan listener; shared MCP listener is separate and used by `mint_oast_payload`. | Query scan findings for callback rows; use `mint_oast_payload` only for manual shared-listener tests. |
| Nuclei `interactsh` template no callbacks | Template skipped/invalid, target cannot reach listener, callback matcher conditions not met, or wrong `interactsh` field used. | Check progress for loaded/skipped templates and auto-enable message; verify OAST addressing and matcher parts/DSL fields. See [Nuclei Template Compatibility](17-nuclei.md). |

---

## Fuzzing problems

Detailed guidance: [Fuzzing Guide](13-fuzz.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Missing request file or parsing error | Path wrong, empty file, missing request target, or no Host header and no `--url`. | Check path and raw HTTP request format; provide `Host` or `--url`. |
| `no insertion points derived` | Request contains no supported input locations under preset insertion settings (for example JSON without JSON content type or no eligible headers). | Inspect request content types/structure, use `--list-positions` to verify, and adjust preset `insertion_points.kinds` or request file. |
| No positions match selection / empty filter | Missing `--position`/`--kind`/`--all-positions`, or selector does not match derived positions. | Copy exact labels from `--list-positions`; use `KIND:NAME` selectors or `--all-positions` alone. |
| Unknown attack or invalid processor error | Typo in `--attack` or `--processor` spec. | Use `sniper`, `battering-ram`, `pitchfork`, or `cluster-bomb` and documented processor specs (`url-encode`, `base64`, `hex`, `uppercase`, `lowercase`, `prefix=`, `suffix=`, `replace=FROM=>TO`). |
| Payload set count error for pitchfork/cluster-bomb | Number of payload sets neither equals selected positions nor one shared set. | Provide one set per position or a single shared payload file/inline set. |
| Overlapping positions error for multi-position attack | Selected positions overlap (for example `entire_body` plus body params). | Use `--attack sniper` or select non-overlapping positions. |
| Plan exceeds max cases | Planned requests exceed `--max-cases` (default 10000). | Reduce payloads/positions, simplify attack mode, or raise `--max-cases` intentionally. |
| Results show `ERR` | Target/network/TLS/proxy/timeout error during case. | Read `ERROR` column or JSON `error`; verify `--url` scheme, TLS/proxy settings, connectivity, and request timeout. |
| Matched response body not visible | Fuzzer output stores status/size/time/match only. | Resend matched request with `vane send` or targeted single-case fuzzer + manual inspection. |
| HTTPS fuzz target fails unexpectedly | `--url` omitted, so destination derived as `http://` from Host header. | Provide explicit `--url https://...` and TLS options (`--ca-file`, client certs) as needed. |

---

## Custom checks and Nuclei template problems

### Native YAML DSL

Detailed guidance: [Declarative Check DSL Guide](10-dsl.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| YAML validation error before scan | Syntax/indentation issue, missing required field, wrong enum, unknown `issue_def_id`, duplicate ID, invalid regex, marker/OAST placeholder mismatch. | Review error and schema validation table. Validate inline with MCP `validate_dsl_checks` if available. |
| Loaded checks produce no findings | Phase disabled by selected preset, input kinds not derived, skip list blocks parameter, match conditions too strict/case-sensitive, or OAST disabled. | Confirm `vane phases <preset>`, insertion positions, matcher logic, and OAST configuration. |
| OAST placeholder check never matches | OAST disabled in preset, payload missing `{oast*}` placeholder, or match combines `oast: true` with response matchers. | Use OAST-enabled preset, include OAST placeholder in probe payload, and keep `match: { oast: true }` as sole matcher condition. |
| Custom finding metadata not what you expected | Used a base `issue_def_id` whose metadata differs, or omitted metadata overrides. | Use matching catalog rule ID or generic `9000001` with explicit `name`, `severity`, `cwe`, `remediation` overrides. |

### Nuclei templates

Detailed guidance: [Nuclei Template Compatibility Guide](17-nuclei.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Template skipped or rejected | Unsupported protocol/feature, invalid YAML, unsupported matcher/extractor/helper/variable, duplicate template ID, invalid payload config. | Read skip/error message and compare with supported template subset. Explicit bad files fail loading; directories may skip unsupported files with warnings. |
| Template loaded but no finding | Phase disabled, request paths/payloads wrong, matchers not satisfied, extractor mismatch, or OAST unmatched. | Verify `x-vane-phase`/`--nuclei-phase` and preset phases, inspect template request/matcher logic, and confirm OAST reachability for `interactsh` templates. |
| Duplicate template ID error | Same `id` appears in multiple loaded files. | Make template IDs unique across all loaded paths. |
| `flow`, `cookie-reuse`, redirect controls, or unsupported extractor errors | Features outside supported HTTP compatibility subset. | Rewrite using sequential HTTP blocks, variables, regex extractors, and supported matchers. See limitations in Nuclei guide. |
| MCP cannot load Nuclei templates | MCP tools currently expose native YAML DSL validation/execution only. | Use CLI `--nuclei-templates` for Nuclei templates, or adapt simple checks to native YAML DSL. |

---

## Reporting, CI, store, and resume problems

### Reports and SARIF

Detailed guidance: [CI/CD and SARIF Reporting Guide](09-ci.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Reports not created | Output directory missing/unwritable, pre-flight validation failure, invalid `--fail-on`, store cancel before report write, or runtime failure. | Create output directory, fix validation errors shown on stderr, and check exit code. |
| Pipeline fails with exit code `2` | Policy gate triggered by findings at/above `--fail-on` threshold. | Review reports, remediate or risk-accept findings, or adjust threshold. Reports are written before exit `2`. |
| Invalid `--fail-on` severity error | Value not one of `high`, `medium`, `low`, `info`. | Use supported severity value (case-insensitive). |
| SARIF upload finds no results | Reports not generated, upload step skipped because scan step failed without `if: always()`/`when: always`, or upload points to wrong path. | Ensure artifact upload steps run unconditionally where supported. Verify file exists and contains `rules`/`results`. |
| JSON lacks request/response evidence bodies | JSON report contains finding metadata, evidence counts, and OAST rows; full evidence exchanges are in HTML reports and stored archives. | Use HTML report or evidence review workflow for complete request/response bodies. |
| CI logs show banner or colour codes | Force-color setting or terminal environment. | Pass `--no-banner --color never` or set `NO_COLOR=1`; CI non-TTY stderr normally suppresses banner automatically. |

### Store, delta, and resume

Detailed guidance: [Persistence, Resume, and Delta Scans Guide](08-store.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| `--resume requires --store <path>` | Resume requested without a store path. | Supply both `--store <path>` and `--resume`. |
| Store cannot be opened | Missing parent directory, permissions, path is a directory, disk full, or invalid/corrupt database file. | Fix path/permissions/space; restore valid backup or use a new database file rather than manually editing it. |
| Delta always says first recorded run | Store path changed, target URL string differs (scheme/trailing slash/hostname/query), or prior run did not complete. | Use same store file and exact same start URL; confirm prior runs completed and wrote store summary. |
| Resume starts fresh or skips expected behavior | No unfinished run for exact target, newer completed run exists, store path differs, or interruption occurred before a phase checkpoint. | Check progress output messages. Use same store path/start URL; expect crawl/passive resume according to completed checkpoints; active stage always reruns on resume. |
| `scan cancelled: run #N left unfinished ...` | Expected store-backed cancellation outcome after Ctrl-C/interrupt. | Re-run same target with same store and `--resume`. Reports are generated when resumed run completes. |
| Store files consume significant disk | Run history, evidence, and archived crawl pages accumulate until removed. | Plan retention, backups, and separate stores per environment; treat databases as sensitive and protect access. |

---

## MCP server problems

Detailed guidance: [MCP Server Guide](11-mcp.md).

| Symptom | Likely cause | Resolution |
|---|---|---|
| Client fails to launch server / server exits immediately | Wrong binary path, missing execute permission, invalid JSON in client config, invalid `--preset` path, or unreadable preset TOML. | Use absolute executable path, verify `vane --version` works, validate preset with `vane phases <preset>`, and inspect server stderr. |
| Client reports protocol/JSON parse errors | A wrapper script is writing non-protocol text to stdout, or client not using stdio transport. | Launch `vane mcp` directly with args, not through a stdout-printing shell wrapper. Ensure stdout exclusively carries MCP messages. |
| Tool error for unknown preset or file path | Preset ID unknown or relative path not resolved on server process's working directory/filesystem. | Use built-in IDs from `list_presets` or absolute paths readable by server host. |
| `start_scan`/`run_dsl_checks` task fails | Invalid URL, unreachable target, preset/TLS/proxy/OAST error, or unreadable check path. | Call `get_task` for `task_id`, inspect `error` and progress; fix environment/path and start new task. |
| Task stays `cancelling` briefly | Cancellation takes effect at safe boundaries; in-flight crawl request or active operation may finish first. | Poll `get_task` until `cancelled`. `stop_task` is idempotent. |
| `query_findings` returns zero or unexpected results | Task still running (findings populate on completion), `task_id` omitted (uses most recent completed task), or filters too restrictive. | Wait for `completed`, pass explicit `task_id`, and inspect returned `total` vs `count` and exact filter values. |
| Tasks disappeared after server restart | MCP task/finding state is in memory per server process. | Expected behavior. Keep server process alive for session continuity; use CLI `--store`/reports for persistent history. |
| `mint_oast_payload` or callbacks fail | Bind port unavailable, invalid `[oast]` settings in server default preset, or target cannot reach payload URL/domain. | Fix startup preset OAST bind/zone/advertised settings; use `list_oast_interactions` and verify callback network path. See [Out-of-Band Testing Guide](06-oast.md). |

---

## Common error messages and first responses

Exact wording may evolve, but these patterns map to common causes:

| Message / pattern | Meaning | First step |
|---|---|---|
| `parsing preset '<path>'` / TOML parse error | Custom preset file is invalid TOML or has a value of the wrong type. | Fix TOML syntax/types; use `{ secs = N, nanos = 0 }` for durations; validate with `vane phases <path>`. |
| `preset spec must not be empty` | Empty preset argument was supplied. | Provide a valid built-in ID or path, or omit preset to use default `light`. |
| `invalid severity for --fail-on: '...'` | Policy threshold is not a supported severity. | Use `high`, `medium`, `low`, or `info`. |
| `--resume requires --store <path>` | Resume requested without persistent store. | Add `--store <path>` along with `--resume`. |
| `http.h2c requires http.http2 = true` | h2c enabled while HTTP/2 disabled. | Enable `http2` or remove h2c/`--h2c`. |
| `invalid proxy configuration` | Proxy URL malformed or unsupported proxy scheme. | Use `http://[user:pass@]host[:port]`; only HTTP upstream proxies supported. |
| `reading <file>` / missing file context | Request file, payload file, rules file, spec, certificate, or store path cannot be read. | Verify path relative to process working directory, permissions, and container mount. |
| `no --url given and request has no Host header` | Raw request file used without a Host header or destination override. | Add a `Host` header to the request file or pass `--url`. |
| `--all-positions cannot be combined with --position/--kind` | Conflicting fuzzer selection options. | Use `--all-positions` alone, or remove it and use selectors/kinds. |
| `no payloads provided; use --payload <VALUE> and/or --payload-file <PATH>` | Fuzz run has no payload input. | Supply inline payloads or a non-empty payload file. |
| `no positions selected` / `no insertion points derived` | Fuzzer position selection or derivation produced no target positions. | Run `--list-positions`; fix request structure/preset insertion settings/selectors. |
| `declarative check '<id>' references unknown issue_def_id <n>` | Custom YAML check names a rule ID not present in the built-in catalog. | Use a valid rule ID from [Detection Catalog](03-detection-catalog.md) or `9000001` for generic custom metadata. |
| `scan cancelled: run #N left unfinished ...; re-run with --resume to continue` | Store-backed scan was interrupted. | Re-run same target with same `--store` path and `--resume`. |
| `policy: failing — N finding(s) at or above '<severity>'` | Scan completed and policy gate tripped. | Review reports; this is exit code `2`, not a runtime crash. |

---

## Diagnostic command reference

| Goal | Command |
|---|---|
| Check version | `vane --version` |
| Show commands and options | `vane --help`; `vane <command> --help` |
| List built-in presets | `vane presets` |
| List presets as JSON | `vane presets --json` |
| Inspect enabled phases and OAST/session summary | `vane phases <preset-id-or-path>` |
| Send one raw HTTP request | `vane send request.txt --url <URL>` |
| List fuzzer insertion positions | `vane fuzz request.txt --url <URL> --preset <preset> --list-positions` |
| List positions as JSON | `vane fuzz request.txt --url <URL> --list-positions --json` |
| Validate options/help for scan | `vane scan --help` |
| Summarize report counts in shell | `jq '.finding_count, (.findings \| group_by(.severity) \| map({(.[0].severity): length}) \| add)' vane-report.json` |
| Validate inline DSL via MCP tool | Call `validate_dsl_checks` with `{ "yaml": "..." }` |
| Check MCP tasks | Call `list_tasks`, `get_task` with `task_id`, and inspect `error` / `progress` |

---

## Getting help

If the guidance in this documentation does not resolve the issue:

1. Collect the output of `vane --version` and the exact command or MCP tool call.
2. Record expected and actual behavior.
3. Capture relevant standard error and exit code; include sanitized report
   excerpts if applicable.
4. Describe the environment: Linux version, whether running in Docker,
   target protocol (HTTP/1.1, HTTP/2, h2c, HTTPS/mTLS), proxy/OAST usage,
   selected preset/TOML settings, and authentication mode.
5. Remove credentials, session cookies, internal hostnames, customer data, and
   sensitive report content before sharing logs or attachments.

Use the project issue tracker for bugs and feature requests at
`https://github.com/sudor-io/vane`. Report potential security vulnerabilities in
Vane itself privately according to [SECURITY.md](../SECURITY.md) rather than
opening a public issue.

---

## Related documentation

- [Vane Overview](00-overview.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Presets and Configuration Profiles](12-presets.md)
- [Authenticated Scanning Guide](07-sessions.md)
- [Out-of-Band Testing Guide](06-oast.md)
- [HTTPS and TLS Configuration](18-https.md)
- [HTTP/2 and h2c Guide](19-http2.md)
- [HTTP Proxy Guide](20-proxy.md)
- [CI/CD and SARIF Reporting](09-ci.md)
- [MCP Server Guide](11-mcp.md)
- [Persistence, Resume, and Delta Scans Guide](08-store.md)
