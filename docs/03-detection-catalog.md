# Detection Catalog

Vane v0.1.0 ships **60 built-in checks** (24 passive and 36 active) backed by
**55 issue definitions** stored in `issue-defs/*.toml` and embedded at build
time. Counts are locked by repository tests.

This catalog describes the implemented check corpus and the data model for
issue definitions. It does not claim independent benchmark results; built-in
checks are evaluated internally against local fixtures, with broader
vulnerable-lab validation listed on the roadmap.

## 1. Passive checks (24)

Passive checks are `P1` (`Request` scope) observations over an exchange. They
perform no active mutation of the target request.

| Check ID | Issue ID | Focus |
|---|---|---|
| `headers.csp.missing` | `2098441` | Content-Security-Policy not enforced |
| `headers.csp.unsafe_script` | `2098436` | CSP allows untrusted script execution |
| `headers.csp.unsafe_style` | `2098437` | CSP allows untrusted style execution |
| `headers.csp.allowlisted_scripts` | `2098435` | CSP uses allowlisted script sources |
| `headers.csp_malformed` | `2098438` | CSP syntax cannot be parsed |
| `headers.xss_filter_disabled` | `5245360` | Browser XSS filter disabled |
| `headers.hsts_missing` | `16777984` | HSTS not enforced |
| `headers.content_type_missing` | `8389888` | Content-Type missing |
| `headers.content_type_incorrect` | `8389632` | Declared content type conflicts with body shape |
| `headers.nosniff_missing` | `9000300` | Sniffable type lacks `X-Content-Type-Options: nosniff` |
| `headers.frame_protection` | `9000301` | HTML response lacks frame protection |
| `headers.cacheable` | `7340288` | Response has cacheable sensitive content |
| `cookies.httponly` | `5244416` | Cookie lacks HttpOnly |
| `cookies.secure` | `5243392` | Cookie lacks Secure |
| `cookies.parent_domain` | `5243648` | Cookie scoped to parent domain |
| `cookies.samesite` | `9000302` | Session-like cookie lacks SameSite |
| `cookies.prefix` | `9000303` | `__Secure-`/`__Host-` prefix rules violated |
| `session.token_in_url` | `5244672` | Session-like token appears in URL |
| `creds.password_in_url` | `4195328` | Password-like value appears in URL |
| `creds.password_autocomplete` | `5244928` | Password field allows autocomplete |
| `info.b64_param` | `7340544` | Base64-like data in a parameter |
| `csrf.missing_token` | `2098944` | State-changing form lacks anti-CSRF token |
| `cors.arbitrary_origin` | `2098689` | Response trusts arbitrary origin with credentials |
| `tls.cleartext` | `16777728` | Target reached over unencrypted HTTP |

## 2. Active checks (36)

Active checks are gated by phase and scope. `InsertionPoint` checks mutate
derived insertion points; `Request` checks inspect or replay the page request;
`Host` checks run once per observed scheme/host/port authority.

### Injection and input validation

| Check ID | Issue ID | Phase / Scope | Detection approach |
|---|---|---|---|
| `xss.reflected` | `2097920` | A2 / InsertionPoint | Canary reflection plus context-aware breakout execution proof |
| `xss.stored` | `2097936` | S2 / Request | Registers marker probes; runner revisit pass detects executable storage |
| `sqli.error` | `1049088` | A2 / InsertionPoint | Error-signature matching on quote-bearing payloads |
| `sqli.boolean` | `1049088` | A2 / InsertionPoint | Differential response comparisons for boolean pair payloads |
| `sqli.time` | `1049088` | A4 / InsertionPoint | Timing threshold on database delay payloads |
| `traversal.file` | `1049344` | A2 / InsertionPoint | Traversal payloads checked for `/etc/passwd` signatures |
| `redirect.open` | `5243136` | A1 / InsertionPoint | External redirect target reflected into `Location` |
| `ssti.expression` | `1052800` | A2 / InsertionPoint | Arithmetic evaluation proof across template families |
| `el.expression` | `1052448` | A2 / InsertionPoint | Arithmetic evaluation proof across expression languages |
| `cmdi.oast` | `1048832` | A3 / Request | Shell payloads with unique OAST callbacks |
| `ssrf.oast` | `3146256` | A2 / Request | Callback URLs injected into parameter-bearing requests |
| `xxe.oast` | `1049600` | A2 / Request | XML external entity payloads with OAST callbacks |
| `log4shell.jndi` | `3146240` | A3 / Request | JNDI lookup expressions across headers/parameters with DNS callback confirmation |
| `ognl.gadget` | `1052448` | A3 / Request | OGNL object-graph templates with callback confirmation |
| `spel.gadget` | `1052448` | A3 / Request | SpEL object-graph templates with callback confirmation |
| `ssti.oast` | `1052800` | A3 / Request | Template-engine command payloads with HTTP callback |
| `ssi.oast` | `9000312` | A3 / Request | SSI directive payloads with HTTP callback |
| `codeinjection.php` | `1051648` | A3 / Request | PHP runtime payloads with callback confirmation |
| `codeinjection.node` | `1051904` | A3 / Request | Server-side JavaScript payloads with callback confirmation |
| `codeinjection.perl` | `1052160` | A3 / Request | Perl payloads with callback confirmation |
| `codeinjection.ruby` | `1052416` | A3 / Request | Ruby payloads with callback confirmation |
| `codeinjection.python` | `1052432` | A3 / Request | Python payloads with callback confirmation |

Exact check IDs for language probes live in
[`06-oast.md`](06-oast.md) and `crates/vane-checks/src/blind_checks.rs`.

### Authentication, access, and platform configuration

| Check ID | Issue ID | Phase / Scope | Detection approach |
|---|---|---|---|
| `jwt.none` | `2099457` | A1 / Request | Replaces an observed token with an `alg=none` forged token |
| `jwt.weak_hmac` | `2099459` | A1 / Request | Verifies HS256 signatures against weak-secret candidates |
| `jwt.unverified` | `9000304` | A1 / Request | Mutates claim and signature, checks acceptance |
| `cors.origin_probe` | `2098689` | A1 / Request | Sends attacker origin and checks credential-bearing reflection |
| `cors.subdomain_origin` | `9000305` | A1 / Request | Probes sibling subdomain origin with credentials |
| `cors.null_origin` | `9000306` | A1 / Request | Sends `Origin: null` and checks credential-bearing reflection |
| `config.http_put` | `9000307` | A2 / Request | `OPTIONS` request checks advertised `PUT` support |
| `disclosure.backup` | `9000308` | A2 / Request | Probes common backup suffixes and compares responses |
| `disclosure.source` | `9000309` | A2 / Host | Probes common source-control/config paths once per host |
| `graphql.introspection` | `9000310` | A2 / Request | Posts introspection query to GraphQL-looking endpoints |
| `graphql.suggestions` | `9000311` | A2 / Request | Posts unknown-field query and checks suggestion leakage |

### Framing integrity (intrusive)

| Check ID | Issue ID | Phase / Scope | Detection approach |
|---|---|---|---|
| `smuggling.clte` | `9000200` | A5 / Host | CL.TE timing probe against a successful control |
| `smuggling.tecl` | `9000201` | A5 / Host | TE.CL timing probe against a successful control |
| `desync.client` | `9000202` | A5 / Host | Single POST body answered as a second response on same connection |

These probes send intentionally ambiguous framing and must only be used where
authorized. See [`15-smuggling.md`](15-smuggling.md).

## 3. Declarative and template checks

In addition to built-in checks, active scans can load:

- Native Vane YAML checks via `--checks` (issue definition `9000001`
  `dsl.generated` is used when metadata is not overridden).
- A subset of Nuclei HTTP templates via `--nuclei-templates`; synthetic issue
  IDs are assigned in the reserved `0x4E000000` namespace.

See [`10-dsl.md`](10-dsl.md) and [`17-nuclei.md`](17-nuclei.md).

## 4. Issue definition data format

Definitions live in `issue-defs/*.toml` and are loaded by
`vane-checks::TomlCatalog`:

```toml
[[def]]
id = 1049344
slug = "file-path-traversal"
name = "File path traversal"
typical_severity = "high"
cwe = ["CWE-22"]
phase = "A2"
summary = "A parameter is used in a file operation such that traversal sequences reach outside the intended directory..."
references = ["https://owasp.org/www-community/attacks/Path_Traversal"]
```

Required fields include a stable numeric `id`, `slug`, `name`,
`typical_severity`, `cwe`, `phase`, `summary`, and `references`. Findings reference
the definition ID; SARIF rules use it as the rule ID and the fingerprint
partial property.

## 5. Corpus limitations

- Built-in detections rely on heuristics and locally authored fixtures; they do
  not constitute independent validation or a guarantee of accuracy.
- Some classes use conservative heuristics (for example signature- or
  timing-based checks) and may require manual confirmation.
- Unsupported classes and future check ideas are listed in
  [`01-feature-map.md`](01-feature-map.md) and [`04-roadmap.md`](04-roadmap.md).
- See [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) for dependency and
  provenance review notes.
