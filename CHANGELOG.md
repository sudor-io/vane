# Changelog

All notable changes to Vane are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning follows
[Semantic Versioning](https://semver.org/) with pre-1.0 compatibility caveats.

## [Unreleased]

### Changed

- Running a whole template library sends about an eighth of the requests on
  sites without WordPress. Templates for WordPress, and templates that try more
  than 300 names, run only on sites that show the product. Lists of more than
  5000 names are left out. `--all-templates` runs everything.
- Browser mode follows menus built by scripts, also menus inside menus and
  elements that are neither button nor link. It chooses a file in upload fields
  and goes on for as long as pressing leads to new kinds of requests.

### Added

- `--form-value NAME=VALUE` and `scope.form_values`: values for form fields,
  such as a test account, without which a form only answers "unknown".
- Browser mode types into text boxes that only a script reads. Where the text
  ends up in the address, the address is tested, since a link is then enough.
- Cookies set by the site are tested on the pages that react to them. Cookies
  that only identify a session or count visitors are left out.
- Values stored as base64, in cookies, URL parameters, and form fields, are
  tested in that form.
- A target that refuses connections, for example while it restarts, is waited
  for (up to a minute), and the test continues where it was. When more than 5 %
  of the active tests got no answer, the scan is reported as incomplete.
- Commands that one request stores and a later one runs are found, also where
  the application removes a bad value again and only a request sent at the same
  moment can use it.
- Login tokens (JWT) are tested where they are usually kept: in cookies, and on
  pages that hand them out. New forgeries are an empty signature, a key inside
  the token, an empty file as key, and the public key used as a shared secret.
  Weak secrets are also recognised for HS384 and HS512.
- Files that are handed out by a number which can be counted up are reported as
  a hint to check who may read them.
- Path traversal is found behind filters that look for `..` in the address
  before it is decoded.
- Uploads: a parameter that names the stored file or its folder, and `../` in
  the file name, are tested.

### Fixed

- "JWT none algorithm" was reported wherever the answer was not 401 or 403. The
  forged token now has to get the user's own page, and a wrongly signed one not.
- An uploaded file was not found when the answer named its address from a
  folder above the form.
- "Backup file" was reported on pages that show the requested name without its
  punctuation.
- "JWT signature not verified" was reported on pages that answer everybody. The
  altered token now has to get the user's own page, and an unreadable one not.
- "Web cache deception" was reported where every answer was made anew. The
  visitor without a session now has to receive the stored page itself, and the
  login, not another header, has to make the difference.
- Cache poisoning was not tested behind caches that ignore unknown parameters.
  Vane now uses a parameter of the page that the cache looks at, and makes sure
  first that no visitor can receive a probe.
- SQL injection is found where a Java application prints only the message of
  its embedded database.
- A problem in a cookie that shows on more than five pages is reported once,
  with the list of pages.
- Templates that ask the server for a page of another host could replace the
  scan's login with a new, empty session. The rest of the tests then only saw
  the login page.
- A login that ended during the attack phase went unnoticed when the
  application answered with a redirect to its login page, and the remaining
  tests of that session found nothing. Vane now logs in again; with `check_url`
  set it first makes sure that the login is really gone.
- Applications that fail when two requests overlap, for example because they
  lock the user's record, answered most probes with an error page that hid the
  result. Such pages are recognised and tested one request at a time.
- Forms with a number field that is not marked as one were refused by servers
  that convert their input, and so was every test of the form. Refused guesses
  are sent once more as numbers.
- A slow form page was read again before each probe of the form, which held up
  the whole scan. A hidden value that is the same in every session, or whose
  page no longer answers, is now sent as it was found.
- Scripts and images that the browser loads no longer use up
  `crawl_max_pages`, which left many forms of large applications untested.
  Forms and addresses with parameters are visited first, and a limit reached
  after the browser stage is reported.
- A payload in a cookie was replaced by the session's own value before it was
  sent, and values the server set in reply could change the session.
- `User-Agent` and `Referer` are tested on every page that mentions them, not
  only on the first ten pages.
- Parameters nothing mentions are looked for on all pages, also on those that
  the browser has seen with another parameter.
- Browser mode sees the whole of script-driven sites. The browser slowed down
  every tab but one, so that pages which load in steps were left before they
  had asked for anything.
- Browser mode presses the buttons of the menu entry that is already open
  before it presses the other entries, which replace them.
- Access control: pages named in a menu that a script builds for the second
  account are not reported, and more than five pages that merely had no link
  are one finding.
- Reflected XSS is found where the site's own scripts get plain text or JSON
  and a visitor who opens the same address gets a page.
- A scan that gave up on a target stays stopped and says so in the report, also
  when the target comes back, and no longer waits for tests still running.
- Tests that lost requests because the target was busy or restarting are
  repeated once at the end of the active audit, for a limited time.
- DOM XSS in one route of a single-page application is reported once.
- Browser mode no longer goes on pressing buttons because of new pictures, and
  waits less after a button that requests nothing.
- Time-based SQL injection is found inside brackets, in double quotes, in a
  sort order, and where the application removes AND and OR.
- Error-based SQL injection is found where quotes are escaped but the database
  reads a character set such as GBK.
- Stored XSS in a form that overwrites its own values is looked for right after
  it was submitted.
- GraphQL introspection is tested among the first checks.
- Pages reached through a redirect are tested at their final address. Before,
  every test of such a page only reached the redirect.
- A form that is one list, such as a menu, is opened with each of its entries.
- Password fields of the logged-in user's own forms are filled with the current
  password, so that a settings form does not lock the scan out.
- A hung request no longer costs the login: the old session stays in use until
  the new one works, configured cookies are kept, and the new login does not
  wait behind the requests that hang.
- Several sessions are used without `session.check_url` when a crawled page
  shows whether the login is alive.
- Boolean SQL injection is found where no condition returns the normal page, and
  a database error shown only as a sentence on a normal page is found by
  counting quotes. Errors of H2, HSQLDB, and Derby are recognized directly.
- Counting quotes no longer takes a command line for a SQL statement, and PHP
  code injection is not called SQL injection when it runs `SLEEP`. It is also
  found on servers without curl.
- The same value reached in several ways is reported once.
- TE.CL request smuggling is not reported for servers that hold back their
  answer to any pipelined request.
- Stored XSS is no longer attributed to a payload whose number begins with the
  number of the one that was stored.
- Template conditions that refer to an answer that never came do not match.
- Access control: a page the second account reaches through its own forms is not
  reported, and pages that merely had no link are rated medium.
- Uploads are also tried with other spellings of the script extension.
- WebSockets whose messages the user types are tested.
- The scan stops when the target has not answered for one to two minutes, and a
  stopped scan that is stored still writes its report.
- Requests sent as the second account no longer carry credentials that a script
  of the first account had added to them.
- SQL, NoSQL, and boolean injection findings must reproduce while all other
  scan traffic is paused. Errors caused by the application's own state, such as
  a table being rebuilt, are no longer reported as injection.
- Boolean SQL injection is found on small pages where a single word changes,
  such as `{"found": true}` against `{"found": false}`.
- Backup files are no longer reported where the application gives the same page
  for names that cannot exist.
- SQL errors embedded in HTML or JSON are recognised, and injections behind a
  generic error page are found by quote parity.
- Stored XSS is reported on the page it was submitted to, and no longer in JSON
  or plain-text responses.
- A scan whose target cannot be reached fails instead of reporting no findings.
- One hanging request no longer stalls the scan, timeouts are not retried, and
  Ctrl-C reports partial results immediately.
- "HTTP PUT method enabled" is informational.
- Command-injection payloads always leave the original command an argument.
  Without one, commands such as `nslookup` wait for input forever, and the
  request keeps its session locked on the server.
- After a timeout the scan continues in a new session instead of queueing
  behind the request that is still running.
- Requests that fail during the crawl are tried again once at the end.
- Probes keep sample values that contain spaces intact.
- Requests ask for HTML the way a browser does (`Accept`). Frameworks that
  pick the content type from it answered in plain text, which hid real XSS.
- One entry of an API description that cannot be used no longer rejects the
  whole description.
- A crawl that stops at `crawl_max_pages` or `crawl_time_limit` says how many
  known addresses it did not visit.
- Configured API keys, captured tokens, and pre-seeded cookies are only sent to
  the scan target; they previously followed redirects to other hosts.
- Scans contact the target only. Redirects to other hosts are not followed, and
  templates cannot address third parties. Open-proxy probes are sent to the
  target instead of to the URL they name.
- Passive scans never submit forms or send state-changing API operations, and
  no crawl presses delete/remove/deactivate-style controls
  (`scope.avoid_destructive`).
- State-changing requests are not repeated after a timeout or dropped
  connection.
- Rate-limited (`429`) answers are retried and never interpreted by checks.
- Templates: payload files are loaded (their path was sent literally), binary
  needles are hex, `\w`/`\s`/`\d` are ASCII, and unknown DSL names are
  rejected instead of read as empty.

- Reflected XSS confirmation now parses responses as HTML5 and requires the
  canary to be live code; encoded, attribute-trapped, RCDATA, comment, and
  JSON-script reflections are no longer reported. Single-quoted attribute
  contexts use single-quote breakouts.
- SQL error detection uses DBMS-specific signatures that must be absent from a
  fresh baseline; generic words (`odbc`, `jdbc`, `ora-`) no longer match.
- Boolean SQL injection works on pages with dynamic content (CSRF tokens,
  timestamps) through a response-diff engine, and requires an independent
  confirmation pair.
- Time-based SQL injection requires the delay to scale across short, zero, and
  long probes measured against a repeated baseline.
- Open redirect resolves the `Location` host instead of substring matching and
  also detects `Refresh` and meta-refresh redirects.
- Smuggling probes must reproduce across two probe/control rounds.
- OAST payload ids are 128-bit random values; an IP `advertised_host` carries
  the id in the URL path.
- Synthesised cookie headers no longer swallow the blank line ending the
  request head (POST bodies were lost).
- The failure budget now records transport failures; a scan-wide circuit
  breaker stops active work against an unresponsive target.
- A `403` no longer triggers re-authentication unless a configured
  `check_url` confirms the session expired; re-logins are rate limited.

### Added

- Active checks: dangerous file upload, guessable session identifiers, exposed
  password reset secrets, web cache poisoning and deception, and race
  conditions. A passive check for password changes without the current password.
- WebSockets are tested for connections from other sites, and their messages
  for SQL and command injection.
- Smuggling checks for disguised Transfer-Encoding headers, CL.0, and HTTP/2
  requests that a front end rewrites as HTTP/1.1.
- The two-account test can also try to change the first account's records and
  puts them back (`access_control.test_changes`, off by default).
- Seed requests from Postman collections, HAR files, WSDL files, and GraphQL
  schemas (`--postman`, `--har`, `--wsdl`, `--graphql-schema`).
- DOM-based XSS from messages, the referrer, the window name, and storage.
- `--resume` goes on in the middle of the active audit instead of repeating it.
- CI builds on Windows, and version tags are set up to produce release archives
  for Linux, macOS, and Windows. The macOS build has not been verified.
- Browser mode (`--browser`, `[browser]`): pages are opened in an installed
  Chrome or Chromium, their scripts run, and their buttons are pressed. Every
  request goes through Vane's own HTTP stack, so scope, session, and limits
  apply. The browser is closed when it uses more than `memory_limit_mb`.
- DOM-based XSS is tested in browser mode, for the URL fragment, query
  parameters, and parameters of script routes. A finding means that injected
  code ran.
- Logins with further steps (`[[session.steps]]`) and one-time codes of
  authenticator apps (`session.totp_secret`, `{totp}`).
- Probes carry a current form token. Tokens that are valid once or for one
  session are read again from the page with the form.
- Broken access control is tested with a second account (`[access_control]`).
- API calls are reconstructed from JavaScript with their method, path, query,
  and body fields. API descriptions served by the site itself are imported.
- GraphQL: every operation of the server's schema that takes arguments is
  called and its arguments are tested. Names that look destructive are skipped,
  for queries as well as mutations.
- Parameters that pages accept but nothing on the site mentions are found by
  trying common names, names used elsewhere on the site, and names from error
  messages (`scope.guess_parameters`).
- Active checks: AngularJS client-side template injection, XPath injection, and
  LDAP injection. XML external entities are also tested on endpoints that
  normally receive forms or JSON, and entity expansion is reported.
- Path traversal: payloads for filters that require the expected directory or
  file name, or that block `..` and `%2f`. Parameters that follow `..` are
  reported with medium severity when no system file can be read.
- Endpoints that only take POST are sent a minimal XML document and audited if
  they accept it (`scope.submit_forms`). Blind XXE probes also use parameter
  entities, which many parsers leave enabled.
- Directory listings generated by Node.js, Tomcat, and Jetty are recognised.
- Concurrent active audit (`execution.parallelism`) with timing-sensitive
  checks on a serial lane; repeated endpoint/parameter shapes and static
  assets are audited once.
- Insertion points for XML elements and attributes, multipart values and file
  names, nested JSON (objects, arrays, booleans, null), GraphQL string
  arguments, URL path folders, parameter names, and absent `User-Agent` /
  `Referer` headers (`header_extended` adds forwarding headers).
- Payload encoding per insertion-point syntax (query, form, cookie, header,
  JSON, XML, GraphQL).
- Crawler: form submission with type-aware values, include/exclude scope
  regexes, logout avoidance, per-path variant cap, robots.txt paths,
  JavaScript endpoint discovery, and concurrent fetching (`[scope]`).
- HTTP: static headers, response size cap, gzip/deflate/br decoding, retries
  with backoff honouring `Retry-After`, bounded traffic log.
- Sessions: login-form prefetch with hidden fields, JSON login bodies, token
  capture from JSON responses, logged-out indicator.
- Active checks: OS command injection (output and time based), HTTP response
  header injection, Host header injection, NoSQL operator injection, in-band
  XXE; broader path traversal and redirect payloads.
- Passive checks: error/stack-trace disclosure, version banners, private IPs,
  email addresses, exposed secrets, source maps, directory listings, mixed
  content, missing Subresource Integrity, vulnerable JavaScript libraries.
- `vane templates check` reports template-library compatibility (loaded,
  loaded with ignored keys, skipped, top skip reasons, most-needed missing
  capabilities) without scanning. Template directories load recursively and
  duplicate ids are skipped instead of aborting the load.
- Template engine: `flow` block orchestration (`http(N)`/`http('id')` with
  `&&`, `||`, parentheses, `;`), redirect options (`redirects`,
  `host-redirects`, `max-redirects`), response headers and numbered
  per-request fields (`content_type`, `body_2`) as parts and DSL fields,
  `internal` matchers and extractors, `kval`/`json`/`dsl` extractors,
  extractor-only templates, arithmetic and concatenation operators, nested
  placeholders, stable `randstr_N`, `--var name=value` runtime inputs, and
  helpers including `compare_versions`, `md5`, `sha1`, `mmh3`, `hmac`,
  `date_time`, and `rand_text_*`. Public-library compatibility rose from about
  48% to about 88% of web-application templates (about 96% with `--var`).
- Accuracy benchmark harness (`bench/`) with expected-findings matrices and a
  scoring script.
- Scan output reports when a scan is incomplete (cancelled or stopped by the
  circuit breaker).

### Changed

- One problem that appears on many pages is reported once, with a list of the
  other pages.
- `crawl_max_pages` defaults to 300 (was 100).
- The checks most likely to find something serious run first on every page, and
  URL path segments that are fixed routes are not tested as input.
- The active audit uses up to 10 parallel sessions, prints its progress and
  slowest check, tests pages with identical content once, and tests absent
  headers on a sample of pages.
- **Scans are fast by default:** up to 40 requests in flight and no rate cap,
  with automatic back-off when the target struggles. `--speed normal|slow`,
  `--rate`, and `--concurrency` turn it down. The previous default was 2
  requests in flight and 10 per second.
- Templates, host checks, and time-based checks run concurrently; suspected
  delays are confirmed with all other traffic paused. Identical first requests
  of templates are sent once, and template libraries load on all cores.

- Documentation cleanup and public repository restructuring: removed legacy
  research exports and internal planning notes from the current tree; rewrote
  the README and documentation around Vane's own workflows; added governance,
  security, changelog, and third-party notice files.
- Release notes and repository metadata aligned with experimental preview
  status.

### Documentation

- Added contributor, security reporting, code of conduct, and changelog
  guidance.
- Documented the current check corpus, architecture, roadmap, and known
  limitations.

## [0.1.0] - 2026-12-17

Experimental public preview (pre-1.0).

### Added

- Rust workspace with 13 crates covering core domain models, HTTP transport,
  API import, crawling, auditing, checks, OAST, reporting, persistence, DSL,
  fuzzing, MCP, and CLI.
- Built-in check corpus: 60 checks (24 passive + 36 active) backed by 55 issue
  definitions.
- Crawling, authenticated sessions, cookie jar, stored XSS revisit, nested
  insertion points, and location swapping.
- Self-hosted DNS/HTTP OAST listener with blind probes for SSRF, XXE, command
  injection, JNDI/gadget expressions, SSTI/SSI, and language code-injection
  families.
- Intrusive HTTP smuggling (CL.TE/TE.CL) and client-side desync checks.
- HTTP/1.1 and HTTP/2 transport (ALPN with HTTP/1.1 fallback plus opt-in
  cleartext h2c), rustls TLS controls (custom CA, mTLS, version bounds,
  explicit lab insecure mode), upstream HTTP proxy chaining, and match/replace
  rewrite rules.
- OpenAPI 3.x and Swagger 2.0 (JSON/YAML) import that converts operations into
  scan seed requests.
- Declarative YAML check DSL, Nuclei HTTP template subset, fuzzer engine, and
  MCP stdio server.
- HTML, JSON, and SARIF 2.1.0 reports; SQLite persistence with delta scans and
  checkpointed resume; CI severity gate; Dockerfile.
- Linux x86_64 release archive and `SHA256SUMS` release asset.

### Known limitations

- Experimental pre-1.0 release; CLI and library APIs may change.
- Independent vulnerable-lab validation and cross-tool benchmarking are not
  yet completed.
- Prebuilt binaries are published only for Linux x86_64; other platforms are
  untested in CI.
- API import supports one OpenAPI/Swagger spec per scan with local `$ref`s and
  JSON or form bodies.
- No headless browser DOM analysis, scripting/WASM extension runtime,
  distributed queue, or full BOLA/IDOR automation yet.

[Unreleased]: https://github.com/sudor-io/vane/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sudor-io/vane/releases/tag/v0.1.0
