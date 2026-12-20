# Java Expression and JNDI Testing Guide

Java applications frequently process user input through logging frameworks,
template engines, and expression languages. When input is evaluated by those
components, attackers may be able to trigger Java class lookups or execute
object-graph expressions that cause outbound network activity.

Vane includes out-of-band checks for two high-impact Java/JVM testing areas:

- **Log4Shell-style JNDI lookups** that resolve attacker-controlled hostnames or
  initiate lookup connections.
- **OGNL and SpEL object-graph expression evaluation** that reaches Java classes
  and triggers DNS or HTTP callbacks.

This guide explains when these checks run, how to configure callback networking,
how to interpret the findings, and how to troubleshoot missing confirmations.

> **Authorization and safety:** Only assess applications you own or have
> explicit written permission to test. These checks inject lookup and
> expression-evaluation probes into headers and parameters. They are detection
> probes intended to confirm evaluation through Vane's callback listener; they
> do not deliver serialized payloads, run LDAP/RMI exploitation servers, or
> attempt post-exploitation actions.

---

## How these checks work

Vane's JNDI and Java-expression checks belong to the **medium active tier**
(`A3`) and rely on out-of-band confirmation:

1. Vane starts the OAST listener when the selected profile enables OAST and an
   OAST-requiring check is selected.
2. For each eligible insertion point, Vane generates a unique callback hostname
   or callback URL.
3. Vane sends probes into eligible parameters and, for JNDI-style testing,
   log-bearing request headers such as `User-Agent`, `Referer`, and
   `X-Forwarded-For`.
4. If the application evaluates the input through a vulnerable lookup or
   expression engine, it resolves the generated hostname or contacts the
   callback URL.
5. Vane records the DNS query or HTTP request and associates it with the
   original URL, parameter, and finding.

Because the callback address is unique to the probe, a recorded interaction is
direct evidence that the target processed the injected expression or lookup and
attempted an outbound action.

### OGNL/SpEL versus arithmetic expression checks

At the light tier (`A2`), Vane includes arithmetic expression checks that prove
an engine evaluates expressions returning computed results. The `A3`
OGNL/SpEL checks go further by evaluating Java object-graph expressions that
reference classes associated with network resolution and command execution.

Both the arithmetic expression check and the OGNL/SpEL callback checks share the
public finding type **Expression language injection** (rule ID `1052448`). When
a parameter triggers both direct evaluation evidence and an out-of-band
callback, Vane consolidates the results into one finding with combined evidence
and callback details.

---

## Availability and requirements

| Requirement | Details |
|---|---|
| **Preset / phase** | Enabled by `medium`, `intrusive`, and `deep` profiles through phase `A3`. The `light`, `ci`, and `passive` profiles do not run these checks. |
| **OAST** | Must be enabled. `medium`, `intrusive`, and `deep` enable OAST by default. |
| **Callback reachability** | The target must be able to resolve generated callback hostnames and/or make HTTP requests to the OAST listener for confirmation. For remote targets, configure `[oast] advertised_host` and reachable listener binds. |
| **Eligible requests** | Requests discovered through crawling, OpenAPI seeding, or authenticated sessions containing parameters, JSON fields, cookies, or eligible headers. |
| **Authorization** | Explicit permission for active testing and out-of-band callbacks against the target environment. |

Relevant public rule IDs:

| Rule ID | Finding type | Used for |
|---:|---|---|
| `3146240` | External service interaction (DNS) | Log4Shell-style JNDI lookup evaluation confirmed by a DNS or HTTP callback. |
| `1052448` | Expression language injection | OGNL and SpEL object-graph expression evaluation confirmed by a DNS or HTTP callback. |

For the broader OAST check catalog, see the [Out-of-Band Testing Guide](06-oast.md).

---

## Quick start

### Run a medium-tier scan

```sh
vane scan https://app.example.test/ \
  --preset medium \
  --out reports/medium
```

Confirm that `A3` and OAST are enabled in the selected profile before scanning:

```sh
vane phases medium
```

The output should show `A3` in the enabled phase list and `oast: enabled=true`.

### Try the local demonstration target

The repository includes a local demo target with planted OGNL, SpEL, and
Log4Shell-style sinks and a preset with fixed loopback OAST ports.

From the repository root:

```sh
# Terminal 1: start the demo target
python3 examples/gadget-demo/target.py 18095

# Terminal 2: run a medium-depth scan
vane scan http://127.0.0.1:18095/ \
  --preset examples/gadget-demo/preset.toml \
  --out /tmp/gadget-report
```

Expected out-of-band confirmations:

- `/ognl` parameter `expr` — Expression language injection with OGNL callback
  evidence.
- `/spel` parameter `expr` — Expression language injection with SpEL callback
  evidence.
- `/log` parameter `msg` — External service interaction (DNS) from an evaluated
  JNDI lookup.

A light-tier scan runs no `A3` probes and reports none of these callback-backed
findings.

---

## Configuring Java/JNDI and OGNL/SpEL testing

### Custom medium profile

There are no dedicated command-line flags for JNDI/OGNL/SpEL checks; use a
preset TOML file to control selection, OAST, and execution limits.

```toml
# java-medium.toml
[selection]
passive = true
light_active = true
medium_active = true
intrusive_active = false

[execution]
max_requests_per_second = 20.0
per_host_concurrency = 2
request_timeout = { secs = 20, nanos = 0 }
crawl_max_depth = 4
crawl_max_pages = 100
crawl_time_limit = { secs = 600, nanos = 0 }

[oast]
enabled = true
zone = "oast.vane.test"
wait_ms = 1500
dns_bind = "127.0.0.1:0"
http_bind = "127.0.0.1:0"
```

Validate the profile:

```sh
vane phases ./java-medium.toml
```

Run the scan:

```sh
vane scan https://app.example.test/ \
  --preset ./java-medium.toml \
  --out reports/java-medium
```

### Remote targets and callback networking

For targets not running on the Vane host, configure addresses the target can
reach:

```toml
[oast]
enabled = true
zone = "oast.example.net"
advertised_host = "203.0.113.25:8080"
wait_ms = 2000
dns_bind = "0.0.0.0:5353"
http_bind = "0.0.0.0:8080"
```

Ensure:

- A wildcard DNS record for the callback zone points to the Vane listener.
- The listener binds an interface reachable from the target network.
- Firewalls allow the target's DNS and HTTP callback traffic.
- The target application's runtime allows outbound DNS and HTTP requests.

See the [Out-of-Band Testing Guide](06-oast.md) for a complete remote OAST setup
checklist.

### Authenticated applications

If expression evaluation or logging sinks exist behind a login, configure a
`[session]` profile along with the medium selection and OAST settings. Vane
authenticates before crawling and applies session cookies to active probes.

See the [Authenticated Scanning Guide](07-sessions.md).

---

## What the findings mean

### External service interaction (DNS) — rule `3146240`

A finding with this rule ID and a callback interaction indicates that the target
evaluated a JNDI/Log4Shell-style lookup embedded in an eligible header or
parameter and attempted to resolve or contact the generated hostname.

Typical places where this matters include applications that log user-controlled
headers (such as `User-Agent`, `Referer`, or forwarded-for headers) or pass
request parameters into log messages and lookup-capable logging libraries.

**What to review:**

- The affected URL and parameter or header name.
- The OAST interaction protocol (`dns` or `http`), remote address, and lookup
  detail.
- The probe requests in the finding evidence to see which header or parameter
  carried the lookup.
- Whether the vulnerable logging path is reachable in production and what
  privileges the logging component has.

### Expression language injection — rule `1052448`

A finding with this rule ID and callback evidence indicates that user input
reached an OGNL or SpEL evaluation context capable of resolving Java classes or
initiating network access. The detail text identifies the evaluated family
(OGNL or SpEL) and the callback protocols.

**What to review:**

- The affected parameter name and request location.
- Whether the finding includes only callback evidence or also consolidates
  earlier arithmetic expression evaluation evidence from the same parameter.
- Which framework or component consumes the input (for example a Java web
  framework using OGNL or Spring expression evaluation).
- Potential impact beyond the callback: sandbox restrictions, available classes,
  and access to sensitive data or internal services.

### Confidence and evidence

These callback-confirmed findings are reported with **certain** confidence in
the sense that the callback demonstrates evaluation. Impact and exploitability
still require normal manual analysis.

Evidence includes:

- The baseline request/response exchange.
- Probe request/response exchanges showing the attempted expressions or lookups.
- OAST interaction rows with payload ID, protocol, remote address, and request
  detail.

Findings appear in HTML and JSON reports with callback details. In JSON, check
`id`, `severity`, `confidence`, `parameter`, `oast_count`, and the `oast` array.

---

## Manual verification and follow-up

Use the confirmation evidence to validate the finding in a controlled way:

1. Review the affected endpoint and input location in the HTML report evidence.
2. Confirm that the parameter or header is genuinely processed by the
   application in the affected path and is not merely logged by an unrelated
   reverse proxy or collector.
3. If needed, reproduce the input placement with `vane send` using a raw request
   and an approved callback address.
4. Evaluate the framework/component version and whether the expression or
   lookup path is reachable by lower-privileged users.
5. Work with application owners on remediation:
   - Upgrade or patch vulnerable logging frameworks and expression engines.
   - Disable risky lookup behavior and expression evaluation of user input.
   - Restrict outbound network access from application servers as defense in
     depth.
   - Apply input validation and context-appropriate encoding where user input is
     used.

> **Important:** These checks confirm lookup/expression evaluation through
> DNS/HTTP callbacks. They do not need to load remote classes or execute
> post-exploitation code to produce evidence, and the absence of an exploitation
> step does not mean the vulnerability is low risk.

---

## Best practices

- **Use a dedicated callback domain and listener.** Keep the OAST zone separated
  from production domains and restrict listener access to authorized networks.
- **Verify callback reachability first.** Confirm the target network can resolve
  the zone and reach the HTTP callback port; otherwise absence of findings is
  inconclusive.
- **Tune wait windows for the environment.** Set `wait_ms` high enough for DNS
  caching and application processing latency, especially across slow network
  paths.
- **Keep request rates moderate.** Active scans still crawl and probe many
  inputs. Lower `max_requests_per_second` and `per_host_concurrency` for fragile
  or shared environments.
- **Review header and parameter eligibility.** JNDI-style checks target
  log-like headers and eligible parameters; if an application only uses a custom
  header not derived as an insertion point, use a manual request/fuzzer workflow
  or adjust the request structure.
- **Combine with light-tier evidence.** Review existing arithmetic expression
  findings under `light` when validating medium-tier OGNL/SpEL callbacks; they
  may consolidate under the same finding.
- **Avoid leaking sensitive data.** Do not place real secrets, customer data, or
  sensitive identifiers in custom payloads, preset files, or callback labels.
- **Document authorization.** Because `A3` probes trigger outbound callbacks and
  expression evaluation, ensure the assessment authorization explicitly allows
  active testing and OAST interactions.

---

## Troubleshooting Java/JNDI and OGNL/SpEL checks

| Symptom | Likely cause | Resolution |
|---|---|---|
| No findings when using `light`, `ci`, or `passive` | These profiles do not enable `A3` or OAST. | Use `medium`, `intrusive`, or `deep`, or a custom profile with `medium_active = true` and `[oast] enabled = true`. Confirm with `vane phases <preset>`. |
| Listener never starts | OAST disabled, selected checks don't require OAST, or no eligible inputs/pages discovered. | Verify OAST is enabled, target crawling succeeds, and eligible parameters/headers are present. Use `medium` or custom profile. |
| Listener starts but no callbacks arrive | Callback network path is blocked, target uses loopback-unreachable advertised settings, DNS wildcard missing, target egress restricts DNS/HTTP, or application is not vulnerable. | Configure `advertised_host`, reachable bind addresses, wildcard DNS, and firewall rules. Test reachability from the target environment. Refer to [Out-of-Band Testing Guide](06-oast.md). |
| OGNL/SpEL finding reports no separate callback finding | Both arithmetic expression checks (`A2`) and OGNL/SpEL checks (`A3`) share rule ID `1052448`; same URL and parameter consolidate into one finding. | Expected behavior. Inspect the finding detail and OAST interaction evidence to confirm whether callbacks are present. |
| Callback appears in DNS but not HTTP or vice versa | Different expressions or lookup variants resolve hostnames versus making HTTP requests; target may allow one egress channel and block the other. | Either DNS or HTTP confirmation is sufficient to confirm evaluation. Check target egress policy if you expect a specific protocol. |
| Callback timing is slower than `wait_ms` | Slow DNS resolution, target latency, or network distance. | Increase `[oast] wait_ms`. Late callbacks that arrive before scan consolidation can still be correlated; callbacks after process exit are not captured. |
| JNDI check finds lookup in headers but not parameters | Parameter is excluded by insertion-point configuration, is not eligible for the check's scope, or target does not process parameter input through the vulnerable logger. | Review affected header/parameter scope, check `skip_parameters`/`insertion_kinds` settings, and validate with a manual targeted request where authorized. |
| No LDAP/RMI server interaction observed | Vane's OAST listener provides DNS and HTTP callbacks; it does not host LDAP or RMI servers. JNDI confirmation uses DNS/HTTP resolution evidence. | Expected design. DNS/HTTP callback confirms the lookup path without hosting exploit infrastructure. |
| Assessment triggers only a consolidated arithmetic finding, but suspected OGNL/SpEL vulnerability remains | Sandbox, patched framework or component, or expression context may block object-graph class access; or target input is not reaching the vulnerable evaluator in the same request. | Review application logs/framework versions, try authenticated workflows or alternate request structures, and perform manual code-assisted testing if authorized. |
| Unexpected callbacks from unrelated traffic | Shared callback domain or background traffic querying the listener. | Vane correlates registered payload IDs to findings; unrelated background requests without registered IDs do not produce findings. Use a dedicated zone for assessments. |
| Callback details missing from report | Finding had no callback interaction recorded during scan, or report was reviewed without checking OAST section. | Confirm the finding's `oast_count` in JSON or out-of-band section in HTML. Ensure callbacks arrived before scan completion. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Current limitations

- **DNS/HTTP confirmation only:** The built-in listener records DNS and HTTP
  callbacks. LDAP, RMI, and SMTP servers are not hosted, and Vane does not
  deliver serialized gadget payloads or perform exploitation.
- **Coverage scope:** OGNL and SpEL checks target common object-graph evaluation
  patterns. Engine-specific sandbox escapes, uncommon expression dialects, and
  arbitrary custom classpaths may require manual testing.
- **JNDI lookup confirmation:** JNDI-style checks confirm lookup resolution or
  request initiation through DNS/HTTP. They do not determine whether remote
  class loading would succeed against a particular Java runtime version.
- **Framework context:** Findings require the vulnerable input path to be
  reachable and processed during the scan. Client-side-only expressions, gated
  workflows, multi-step state transitions, or inputs not represented in crawled
  requests may not be exercised automatically.
- **No dedicated CLI toggles per check:** Selection follows preset phases and
  OAST settings rather than per-check CLI switches. Use custom presets and
  `skip_parameters`/`insertion_kinds` where needed.
- **Callback capture window:** Interactions are correlated during the scan and
  before report generation; callbacks arriving after the server/process exits
  are not added to results.

---

## Related documentation

- [Out-of-Band Testing Guide](06-oast.md)
- [Detection Catalog](03-detection-catalog.md)
- [Check Coverage and Tuning Guide](16-check-corpus.md)
- [Active Scanning Guide](05-active-audit.md)
- [Troubleshooting Guide](23-troubleshooting.md)
