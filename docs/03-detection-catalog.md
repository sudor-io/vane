# VA Engine — Detection Catalog

Derived from the 190 Burp KB issue definitions extracted from `burpsuite.jar`
(60 HIGH / 22 MEDIUM / 36 LOW / 72 INFO). This is the coverage target for our
check corpus, grouped by engine capability (which detection machinery each
group needs). Full definitions with remediation text, references, and CWE
mappings: `../../burp-va-research/resources/knowledge-base/Issues/`.

**This catalog is factual reference data** (issue names, severity conventions are
not copyrightable expression; remediation TEXT must be rewritten in our own words).

## Group A — Injection family (reflection/context analysis + error signatures)

Detection machinery: payload canaries → context-aware reflection → sink classification; error-signature DB; OAST for blind cases.

| Issue (Burp name) | Sev | Our check id |
|---|---|---|
| SQL injection / (second order) | HIGH | `sqli.error`, `sqli.blind_bool`, `sqli.blind_time`, `sqli.oast`, `sqli.second_order` |
| SQL statement in request parameter | MEDIUM | `sqli.echo` |
| OS command injection | HIGH | `cmdi.reflection`, `cmdi.oast`, `cmdi.time` |
| LDAP injection / XPath injection | HIGH | `ldap.injection`, `xpath.injection` |
| Expression Language injection | HIGH | `el.injection` |
| Server-side template injection | HIGH | `ssti.detect` (engine-specific probes) |
| PHP/Perl/Python/Ruby/JS code injection; "Unidentified code injection" | HIGH | `codeexec.{lang}` |
| PHP RCE (PHP2Shell), React RSC RCE | HIGH | `rce.phpversion`, `rce.react-rsc` |
| SSI injection | HIGH | `ssi.injection` |
| XML external entity injection (XXE) | HIGH | `xxe.file`, `xxe.oast` |
| XML injection / entity expansion | MEDIUM | `xml.injection`, `xml.billion-laughs` |
| Serialized object in HTTP message | HIGH | `deser.detect` (lang fingerprints) |
| HTTP request smuggling / client-side desync | HIGH | `smuggling.clte`, `smuggling.tecl`, `desync.client` |
| SMTP header injection | MEDIUM | `smtpi.header` |
| GraphQL content type not validated | LOW | `graphql.content_type` |

## Group B — XSS & client-side (DOM/JS analysis + reflection)

| Issue | Sev | Our check id |
|---|---|---|
| XSS reflected / stored / DOM-based / reflected-DOM / stored-DOM | HIGH | `xss.reflected`, `xss.stored`, `xss.dom` |
| JavaScript injection (all 5 variants) | HIGH | `jsi.*` (same engine as XSS, JS context) |
| Client-side SQL/XPath/JSON injection (DOM variants) | HIGH/LOW | `dom.{sqli,xpath,json}` |
| Client-side template injection | HIGH | `dom.csti` |
| CSS injection (reflected/stored) | MEDIUM | `css.injection` |
| Link manipulation / cookie manipulation / Ajax header manipulation (DOM variants) | LOW | `dom.link`, `dom.cookie`, `dom.ajax_header` |
| Document domain manipulation | MEDIUM | `dom.document_domain` |
| WebSocket URL poisoning (3 variants) | HIGH | `dom.ws_url` |
| Client-side HTTP parameter pollution | LOW | `cspp.detect` |
| Client-side prototype pollution | INFO | `dom.proto_pollution` |
| Denial of service (stored DOM) | LOW | `dom.dos` |
| Local file path manipulation (3 DOM variants) | HIGH | `lfm.*` |

## Group C — Path/file/server interaction

| Issue | Sev | Our check id |
|---|---|---|
| File path traversal / manipulation | HIGH | `traversal.file` |
| Open redirection (reflected/stored/DOM) | LOW–MEDIUM | `redirect.*` |
| External service interaction — HTTP (SSRF) | HIGH | `ssrf.http` (+ oast) |
| Out-of-band resource load (HTTP) | HIGH | `ssrf.oob` |
| HTTP PUT enabled | HIGH | `config.http_put` |
| Backup file / source code disclosure | LOW | `disclosure.backup`, `disclosure.source` |
| Form action hijacking | MEDIUM | `hijack.form_action` |

## Group D — Headers & transport hygiene (pure passive)

| Issue | Sev | Our check id |
|---|---|---|
| CSP: not enforced / malformed / allows untrusted script|style / clickjacking / form hijacking / allowlisted scripts | INFO | `headers.csp.*` |
| Browser XSS filter disabled | INFO | `headers.xss_filter` |
| HSTS not enforced; unencrypted communications | LOW | `headers.hsts`, `tls.cleartext` |
| TLS certificate issue; TLS cookie without secure flag | MEDIUM | `tls.cert`, `cookies.secure` |
| Cookie without HttpOnly / scoped to parent domain / password in cookie | LOW | `cookies.httponly`, `cookies.scope`, `cookies.password` |
| Cleartext password submission / password autocomplete / password in GET / in URL / returned later | HIGH–LOW | `creds.*` |
| Session token in URL | MEDIUM | `session.token_in_url` |
| Content-type issues (missing/incorrect) | LOW–INFO | `headers.content_type` |
| Cacheable HTTPS response | INFO | `headers.cacheable` |
| CSRF | MEDIUM | `csrf.detect` (token presence × state-changing request) |
| CORS: arbitrary origin / all subdomains / unencrypted origin | HIGH–LOW | `cors.*` |
| Flash / Silverlight cross-domain policy | HIGH | `policy.flash`, `policy.silverlight` |

## Group E — JWT & tokens

| Issue | Sev | Our check id |
|---|---|---|
| JWT none algorithm / signature not verified | HIGH | `jwt.none`, `jwt.unverified` |
| JWT arbitrary jku / x5u / self-signed JWK header | HIGH | `jwt.jku`, `jwt.x5u`, `jwt.jwk` |
| JWT weak HMAC secret / private key disclosed | HIGH | `jwt.weak_hmac`, `jwt.key_disclosure` |

## Group F — Platform/config detection (passive + light probes)

| Issue | Sev | Our check id |
|---|---|---|
| ASP.NET ViewState without MAC / tracing / debugging enabled | HIGH–MEDIUM | `aspnet.*` |
| GraphQL introspection / suggestions enabled | LOW | `graphql.introspection`, `graphql.suggestions` |
| Vulnerable JavaScript dependency (RetireJS data) | LOW | `deps.retirejs` |
| Vulnerable PHP version | HIGH | `php.version` |
| Base64-encoded data in parameter | INFO | `info.b64_param` |
| Broken access control | INFO | `access.broken` (manual/agent-assisted) |
| BCheck/Bambda/Burp-AT generated issue | INFO | (ours: `dsl.generated`) |

## Severity × machinery heat-map

| Machinery | HIGH | MED | LOW | INFO | Phase target |
|---|---|---|---|---|---|
| Reflection+context (A/B) | ~30 | 4 | 12 | 2 | A1–A4 + P1 |
| OAST-dependent | ~10 | 0 | 0 | 0 | A3+ |
| Pure passive headers/transport (D/E/F) | ~15 | 15 | 20 | ~60 | P1/P2 |
| Error-signature | ~8 | 2 | 2 | 4 | A2 |
| Time-based | ~4 | 1 | 0 | 0 | A4 |
| DOM/JS analysis | ~18 | 3 | 10 | 2 | S1/P2 (static), P3 (dynamic) |
| Cache/desync/smuggling (advanced) | ~6 | 3 | 0 | 0 | A5 |

## Build order for the check corpus

1. **P0 (MVP, ~25 checks)**: Group D passive set (headers/CSP/cookies/TLS) +
   reflected XSS + SQLi error/boolean + path traversal + open redirect + SSRF-basic +
   JWT set (cheap, high signal).
2. **P1 (~40 more)**: OAST-dependent set (SSRF-blind, blind XXE, blind cmdi, log4shell-style),
   stored variants, CSRF, CORS family, GraphQL probes.
3. **P2**: template/code-injection breadth, smuggling/desync, deserialization,
   DOM static analysis, dependency scanning (RetireJS DB).
4. **P3**: second-order, cache attacks, dynamic DOM (headless), sequencer-class stats.

## Catalog data format (`issue-defs/*.yaml`)

```yaml
id: 1049344            # stable numeric (Burp typeIndex kept for migration familiarity)
slug: path-traversal
name: "File path traversal"
typical_severity: high
cwe: ["CWE-22"]
summary: |
  <our own words — Burp's remediation text is copyrighted, write fresh>
references:
  - https://owasp.org/www-community/attacks/Path_Traversal
detection: traversal.file
phase: A2
```
