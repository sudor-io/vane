# OpenAPI and Swagger API Scanning Guide

Web applications and APIs often expose operations that are not linked from the
HTML user interface. Vane can import an OpenAPI 3.x or Swagger 2.0 description
(JSON or YAML) and turn each described API operation into concrete scan seed
requests.

Each imported operation is fetched with its HTTP method, path/query/header/cookie
parameters, and supported request body, then enters the same discovery,
transport, passive and active assessment, OAST, storage, and reporting workflow
as crawled pages. This lets you assess unlinked API endpoints without manually
building requests.

Requests can also be taken from [other files](#other-formats): Postman
collections, HAR files, WSDL descriptions of SOAP services, and GraphQL schemas.

---

## Quick start

### Import a spec on the command line

```sh
vane scan https://api.example.test/ \
  --openapi ./api/openapi.yaml \
  --out reports/api-scan \
  --fail-on high
```

On success, scan progress reports the number of imported operations:

```text
· api: imported 2 operation(s) from ./api/openapi.yaml
```

### Store API seeding in a preset

```toml
# api-profile.toml
[selection]
passive = true
light_active = true
medium_active = true

[api]
openapi = "/etc/vane/specs/openapi.yaml"

[execution]
max_requests_per_second = 20.0
crawl_max_pages = 150
```

```sh
vane phases ./api-profile.toml
vane scan https://api.example.test/ \
  --preset ./api-profile.toml \
  --out reports/api-scan
```

`vane phases` only checks that the preset TOML parses and shows the resolved
phases; misspelled keys are ignored silently. The spec file is checked when a
scan using the preset starts.
### Try the local demonstration

The repository includes a local demo target whose front page has no links to
its API, plus an OpenAPI description with an unlinked GET query operation and
POST JSON-body operation.

From the repository root:

```sh
# Terminal 1: start the demo target
python3 examples/openapi-demo/target.py 18310

# Terminal 2: baseline scan without the spec
vane scan http://127.0.0.1:18310/ \
  --out /tmp/openapi-baseline

# Terminal 3: scan with API seeding enabled
vane scan http://127.0.0.1:18310/ \
  --openapi examples/openapi-demo/openapi.yaml \
  --out /tmp/openapi-demo --fail-on high
```

Without `--openapi`, baseline discovery crawls only the front page and does not
reach the unlinked API routes. With the spec, Vane imports both operations,
crawls the front page plus the seeded API requests, and reports findings on the
seeded operations with request method and body evidence.

---

## Configuration reference

API seeding is configured in the `[api]` section of a preset or custom TOML
file.

| Config key | CLI flag | Default | Behavior |
|---|---|---|---|
| `api.openapi` | `--openapi <PATH>` on `scan` | Not set (disabled) | Path to an OpenAPI 3.x or Swagger 2.0 document in JSON or YAML. Setting the path enables API operation seeding for the scan. |

Notes:

- `--openapi` is available on `vane scan` only. It is not a `send` or `fuzz`
  option because API seeding is a multi-operation scan discovery feature.
- `--openapi` overrides the preset's `api.openapi` path for that scan.
- MCP and preset-driven scans inherit `api.openapi` from the resolved preset
  TOML.
- `--store`/`--resume` works with API seeding: imported seed pages are archived
  with other crawled pages, so a resumed run can restore them without
  re-crawling. The spec is still loaded and validated on each scan invocation.

### Validation timing

The spec is parsed and validated **before any network request or store run
starts**. The scan fails early with a clear error naming the spec path and cause
when:

- The file is missing or unreadable.
- The document is invalid JSON or YAML.
- The version is unsupported or missing.
- `paths` is missing or contains no operations.
- An external `$ref` is present or a local `$ref` cannot be resolved.
- A server URL or path template is malformed.

No target reports are written when spec validation fails.

---

## Supported specifications and behavior

### Versions and formats

- **OpenAPI 3.x** documents (`openapi: "3.0.3"`) in JSON or YAML.
- **Swagger 2.0** documents (`swagger: "2.0"`) in JSON or YAML.
- The version must be a string. In YAML, quote it: an unquoted `swagger: 2.0`
  is read as a number and fails with a missing-version error.
- Vane attempts JSON parsing first and then YAML parsing.
- Unsupported or unrecognized versions fail with a clear error.

### Target origin and base path

The scan target URL (`vane scan <URL>`) supplies the destination scheme, host,
and port. The target URL must use `http` or `https`.

- Absolute server URLs in the specification do **not** change the contacted
  host; Vane only uses the server URL's path component. This keeps seeded requests
  bound to the authorized scan target.
- **OpenAPI 3:** The base path comes from `servers[0].url`'s path. Server URL
  variables are expanded using each variable's `default` value. Path-item and
  operation-level `servers` entries override the document default when present.
- **Swagger 2:** The base path comes from `basePath`.

Example: if the target is `https://api.example.test/` and the spec defines
`servers: [{ url: /api/v1 }]`, an operation path `/users` is requested at
`https://api.example.test/api/v1/users`.

### Operations

- Every `get`, `put`, `post`, `delete`, `options`, `head`, `patch`, and `trace`
  entry under `paths` becomes one seed request, with an uppercase HTTP method.
- Path item `$ref`s and local `$ref`s (for example `#/components/...` and
  `#/definitions/...`) are resolved with cycle/depth guards.
- External `$ref`s are rejected with a clear error. Bundle external
  specifications into a self-contained document ahead of time when needed.

### Parameters

Path-level and operation-level `parameters` lists are merged; operation
parameters override path-level entries with the same `name` and `in` location.

Supported parameter locations:

| `in` value | Handling |
|---|---|
| `path` | Replaces `{name}` placeholders in the path with URL-encoded values. |
| `query` | Appends query parameters to the request target. Array values repeat the key per item (`tags=a&tags=b`). |
| `header` | Adds request headers. Transport-owned headers (`Host`, `Content-Length`, `Connection`, `Transfer-Encoding`, `Content-Type`) are skipped. Generated header values containing CR, LF, or NUL are rejected. |
| `cookie` | Combined into a `Cookie` header. |
| `body` / `formData` (Swagger 2) | Handled as request bodies as described below. |

### Sample value selection

Vane builds concrete request values rather than leaving placeholders unresolved.
For each parameter or schema property, sample selection follows this preference
order:

1. Explicit `example`.
2. First entry in `examples` (using its `value`).
3. Swagger 2 `x-example`.
4. Schema `example` or `examples`.
5. Schema `default`.
6. First `enum` value (`enum[0]`).
7. Schema type/format fallback:
   - Strings: `"sample"` or format-appropriate samples for `uuid`, `date`,
     `date-time`, `time`, `email`, `uri`/`url`, `hostname`, `ipv4`, `ipv6`,
     `byte`, and `binary`.
   - Integers and numbers: `1`.
   - Booleans: `true`.
   - Arrays: one sample item.
   - Objects: include all declared properties recursively, with schema depth
     capped at `8`.
   - `allOf`: merges object properties from branches plus direct properties.
   - `oneOf` / `anyOf`: uses the first branch.
   - Local `$ref` schemas are resolved.

> **Tip:** Providing realistic `example` values in the spec improves seeded
> request quality and makes active checks more likely to exercise real
> application logic. Without examples, Vane still generates structurally valid
> placeholder values from schema types.

### Request bodies

#### OpenAPI 3 `requestBody`

- `$ref`-resolved request bodies are read from their `content` map.
- Vane prefers the first JSON media type, then
  `application/x-www-form-urlencoded`, then the first listed media type.
- If the selected media type provides an explicit `example` or `examples` value,
  Vane uses it.
- Otherwise Vane serializes the schema sample:
  - JSON media types: serialized as JSON. If the schema is missing, `{}` is used.
  - Form-urlencoded: serialized as `k=v&...` from object properties.
- Media types other than JSON and form-urlencoded (for example `multipart/form-data`,
  XML, plain text, binary) omit the request body, but the operation is still
  seeded with its path, query, header, and cookie parameters.

#### Swagger 2 bodies

- Parameters with `in: body` use the schema sample and `consumes` media types
  (operation-level `consumes` overrides document-level, defaulting to
  `application/json`).
- Parameters with `in: formData` build an
  `application/x-www-form-urlencoded` body.

Seed requests include generated `Host`, `Connection: close`, and (when a body
exists) `Content-Type`/`Content-Length` headers plus the body bytes, so method,
target, headers, and body are preserved in traffic evidence, logs, and store
archives.

### Authentication and security schemes

OpenAPI security schemes and OAuth flows are **not** automatically converted
into credentials or login flows. To assess protected API operations, use one of
these options:

- Configure a `[session]` login or pre-seeded session cookies for cookie-based
  authentication.
- Supply `--rewrite` rules that add an `Authorization` or API-key header to
  outbound requests.
- Include an explicit header parameter in the specification with a test value.
- Provide client certificates through the `[tls]` configuration for mTLS-protected
  APIs.

> **Security:** Avoid storing real production API keys or bearer tokens in
> specification files committed to source control. Use protected rewrite files,
> session configuration, or test-environment values.

---

## How imported operations are scanned

### Discovery and seeding order

A scan with API seeding begins with the start URL, then queues imported API seed
requests at depth `0`, followed by robots/sitemap discovery and link-discovered
same-origin pages.

- Each seed request is sent through the normal transport path, so redirects,
  request rate limits, per-host concurrency slots, timeouts, cookies, proxy
  settings, TLS/HTTP2 controls, rewrite rules, traffic logging, and error
  handling are shared with crawled pages.
- Operations that cannot be turned into a request are skipped with a warning;
  the import fails only when none is usable.
- A description the site serves itself, linked or at a usual address such as
  `/openapi.json` or `/v3/api-docs`, is imported without `--openapi`. Active
  scans send its `GET` and `POST` operations; `PUT`, `PATCH`, and `DELETE`
  need `avoid_destructive = false`.
- Imported operations count as pages against `execution.crawl_max_pages` and
  `execution.crawl_time_limit`. Raise `crawl_max_pages` for large specifications.
- Same-origin scope enforcement applies to seeds.
- Deduplication uses `METHOD URL` with normalized URLs and fragments dropped:
  GET and POST seeds for the same URL are both fetched, while duplicate
  same-method/URL operations collapse into one request.
- HTML returned by an API seed request can discover additional same-origin links
  at depth `1`, up to `execution.crawl_max_depth`.

### Auditing imported requests

- The seed exchange is recorded with its actual request bytes.
- Passive checks inspect API response headers and bodies (for example CORS,
  content-type, cache, and other response observations).
- Active insertion-point derivation runs on each seed request, producing URL
  parameter, JSON body string, cookie, and header positions as applicable.
- Active probes on JSON body positions keep the JSON body valid by re-quoting
  and escaping payload strings, so SQL injection, XSS, traversal, and redirect
  checks can reach server-side string handling.
- OpenAPI-seeded requests work with OAST-enabled profiles when inputs in the
  seeded request trigger outbound behavior.

### Reports and store

- Imported API endpoints appear in the crawl site map, scan progress, report
  findings, and evidence exchanges (with method and body preserved).
- With `--store`, seed pages and responses are archived for delta scans and
  resume behavior.
- HTML, JSON, and SARIF outputs include findings from API operations just like
  findings from crawled pages.

---

## Working examples

### Example OpenAPI 3 description

```yaml
openapi: 3.0.3
info:
  title: Example API
  version: "1.0"
servers:
  - url: /api/v1
paths:
  /users:
    get:
      operationId: listUsers
      parameters:
        - name: search
          in: query
          required: false
          schema:
            type: string
            example: ada
      responses:
        "200":
          description: user list
  /notes:
    post:
      operationId: createNote
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                title:
                  type: string
                  example: hello
              required: [title]
      responses:
        "200":
          description: note created
```

Scan the API origin:

```sh
vane scan https://api.example.test/ \
  --openapi ./openapi.yaml \
  --preset medium \
  --out reports/api-medium
```

Vane seeds:

- `GET /api/v1/users?search=ada`
- `POST /api/v1/notes` with JSON body containing `title: "hello"` and
  `Content-Type: application/json`.

### Example Swagger 2 description

```yaml
swagger: "2.0"
info:
  title: Legacy API
  version: "1.0"
basePath: /api/v1
consumes:
  - application/json
paths:
  /notes:
    post:
      parameters:
        - name: body
          in: body
          schema:
            $ref: "#/definitions/Note"
      responses:
        "200":
          description: created
definitions:
  Note:
    type: object
    properties:
      title:
        type: string
        example: hello
```

Vane resolves the local `$ref`, uses `basePath` `/api/v1`, and sends a JSON
request body to `POST /api/v1/notes`.

### Add an Authorization header with rewrite rules

When API authentication uses a bearer token and the OpenAPI security scheme is
not modeled automatically:

```toml
# api-auth-rules.toml
[[rules]]
direction = "request"
part = "headers"
pattern = '(?m)^Host: ([^\r\n]+)'
replacement = "Host: $1\r\nAuthorization: Bearer assessment-token"
regex = true
enabled = true
```

```sh
vane scan https://api.example.test/ \
  --openapi ./openapi.yaml \
  --rewrite ./api-auth-rules.toml \
  --out reports/api-auth
```

Remember that response/request rewrite rules affect what checks see; review
[Rewrite Rules Guide](21-rewrite.md) before using them in production-like
pipelines.

### Combine API seeding with authenticated session scanning

```toml
# api-session-profile.toml
[selection]
passive = true
light_active = true
medium_active = true

[api]
openapi = "/etc/vane/specs/openapi.yaml"

[session]
enabled = true
login_url = "https://app.example.test/login"
username = "assessment-user"
password = "use-a-protected-secret"
success_indicator = "Dashboard"
reauth = true

[execution]
max_requests_per_second = 15.0
crawl_max_pages = 150
```

The session logs in before crawling; API seeds are fetched with the resulting
session cookies. See the [Authenticated Scanning Guide](07-sessions.md).

---

## Best practices

- **Keep the spec self-contained.** Bundle or resolve external `$ref`s before
  scanning; only local references are supported.
- **Use realistic examples.** Supply representative query values, path
  parameters, and JSON/form bodies so active checks exercise application logic
  rather than generic placeholder errors.
- **Verify base path and target origin.** Remember that the scan target URL
  supplies scheme/host/port while the spec supplies the base path; absolute
  server hosts do not change the contacted target.
- **Raise crawl limits for large specs.** Imported operations count against
  `crawl_max_pages` and `crawl_time_limit`. Plan page limits and request pacing
  for the total number of operations and discovered pages.
- **Account for optional parameters and properties.** Vane includes optional
  parameters/properties to maximize audit surface, which can increase request
  volume and active insertion points. Use `max_per_request`, `skip_parameters`,
  and rate limits to keep scans focused.
- **Configure authentication explicitly.** OpenAPI security schemes are not
  auto-populated; use a session profile, protected rewrite rules, explicit header
  parameters, or mTLS as appropriate.
- **Protect API secrets.** Do not put real production tokens or customer data
  in committed spec examples, rule files, or presets.
- **Use one spec per workflow.** Separate specs/profiles per service or API
  version when possible so reviews, rate limits, and authorization scope remain
  clear.
- **Test with a local or staging API first.** Use `--fail-on high` and report
  artifacts to validate seeded operation coverage before scheduling against
  shared environments.
- **Pair with the fuzzer for payload matrices.** API seeding produces one sample
  request per operation/property, not a matrix of boundary or payload tests; use
  `vane fuzz` or custom checks for targeted payload campaigns.

---

## Troubleshooting API seeding

| Symptom | Likely cause | Resolution |
|---|---|---|
| Scan fails before any network work with spec path error | File missing/unreadable, invalid JSON/YAML, unsupported version, missing `paths`, empty operations, external/unresolved `$ref`, or malformed server/path template. | Read the error cause and spec path. Validate JSON/YAML structure, ensure `openapi: "3.x.y"` or `swagger: "2.0"` (quoted), include operations under `paths`, and replace external refs with local/bundled definitions. |
| `contains no accepted operations` error | Spec has `paths` but no supported HTTP method entries, or operations are under unsupported keys. | Ensure operations use GET/PUT/POST/DELETE/OPTIONS/HEAD/PATCH/TRACE under `paths`. |
| No API seeding occurs on scan | `--openapi` not passed, preset `[api]` section missing `openapi`, or CLI flag not used with the intended preset. | Check scan progress for `api: imported N operation(s) from ...`. Add `--openapi` or set `[api] openapi` in the selected preset. |
| Seeded requests target an unexpected path or host | Base path comes from `servers[0].url`/path or Swagger `basePath`; absolute server hosts are ignored for routing; target URL origin is always used. | Review `servers`/`basePath` and ensure path-item/operation-level servers aren't overriding the base path. Start the scan with the intended API origin URL. |
| Only part of a large spec is scanned | Imported operations count against `crawl_max_pages` and `crawl_time_limit`; discovery may stop at limits. | Increase `crawl_max_pages` and/or `crawl_time_limit`, reduce per-host load if needed, and check scan summary page counts. |
| Seeded requests return `401`/`403` or login page content | Security schemes/OAuth are not auto-applied; credentials absent or session not authenticated. | Configure `[session]`, add an authorization header with `--rewrite`, include an explicit header parameter with a test value, or use mTLS. Verify login outcome in scan output. |
| Request body missing for an operation | Media type is not JSON or form-urlencoded (for example multipart, XML, text, binary), schema is missing/unusable, or media selection picked a different entry. | Use JSON or `application/x-www-form-urlencoded` for materialized bodies or adjust the spec; path/query/header params still seed without body. Multipart/XML request bodies are not generated. |
| Body fields have placeholder/default values instead of intended examples | Schema lacks `example`/`examples`/`default`/`enum`, or example defined on an unsupported location. | Add explicit examples at parameter/media/schema level. Review sample selection order in this guide. |
| External `$ref` rejected | Spec references other files or URLs. | Resolve/bundle external references into a single self-contained spec before scanning. |
| Path/query parameters malformed or missing | Unsupported parameter location or serialization style, or operation-level parameter override replaced path-level value unexpectedly. | Check `in` values (`path`, `query`, `header`, `cookie`, Swagger `body`/`formData`), names, and operation-level overrides. Ensure path template placeholders match parameter names. |
| No active findings on seeded JSON endpoints | Active tier disabled (passive-only preset), content type missing/not JSON, body fields not recognized as top-level JSON strings, or target not vulnerable. | Use at least `light` active profile, ensure request has valid JSON content type/body structure, inspect derived insertion points via fuzzing a representative raw request, and verify auth. |
| OAST checks not firing on seeded requests | OAST disabled in preset, input doesn't trigger callbacks, or callback networking unreachable. | Use `medium`/OAST-enabled profile and verify listener reachability; ensure seeded request includes parameters/values that reach the vulnerable sink. |
| Scan error says unsupported spec version | Document is not OpenAPI 3.x or Swagger 2.x or version field is malformed. | Update/convert the spec or supply a supported version. |
| `--openapi` rejected on `send` or `fuzz` | API seeding is a scan-discovery capability; those commands do not accept `--openapi`. | Use `vane scan --openapi` for multi-operation API seeding, or build targeted raw requests for `send`/`fuzz`. |
| API spec has basic examples but optional fields cause noisy or excessive probes | Optional parameters/properties are included by default to maximize audited surface; one sample per field. | Adjust `max_per_request`, add noisy fields to `skip_parameters`, restrict input kinds, and use custom checks/fuzzing for targeted testing. |

For broader diagnostics, see the [Troubleshooting Guide](23-troubleshooting.md).

---

## Other formats

| File | Flag | Preset key in `[api]` |
|---|---|---|
| Postman collection, format 2.0 or 2.1 | `--postman` | `postman` |
| HAR file, saved from a browser's network panel or a proxy | `--har` | `har` |
| WSDL 1.1 description of a SOAP service | `--wsdl` | `wsdl` |
| GraphQL schema as text, or a saved introspection answer | `--graphql-schema` | `graphql_schema` |

```sh
vane scan https://api.example.test/ \
  --postman ./shop.postman_collection.json \
  --graphql-schema ./schema.graphql --graphql-url /api/graphql \
  --out reports/api-scan
```

The files can be combined. What applies to all of them:

- Requests go to the host of the scan target, whatever host the file names.
- `Cookie` and `Authorization` headers in the files are left out, since they
  belong to a login that may have ended. Configure a [session](07-sessions.md)
  or `[http.headers]` instead.
- The [rules for state-changing operations](#state-changing-operations) apply.
  The request to `session.login_url` is not repeated.

**Postman:** Variables are filled in from the collection and its folders.
Others get a sample value, and one at the start of an address, such as
`{{baseUrl}}`, stands for the target. If the collection calls several hosts by
name, only the target's requests are used, or, if it is not among them, those
of the host named most often. Scripts, environments, and `Authorization`
settings are not used. Files for upload are replaced by a small text file.

**HAR:** Only requests to the host of the target are used, each once. Images,
styles, and scripts are skipped. HAR files often contain passwords and session
cookies in clear text, so keep them out of version control.

**WSDL:** One envelope is built for every operation with a SOAP 1.1 or 1.2
binding, with sample values from the types in the file. Schemas loaded with
`import` or `include` are not fetched, so put them into the file.

**GraphQL:** Operations are built from the schema the same way as from the
server's introspection answer. This helps where introspection is turned off.
The address of the service is `/graphql` unless `--graphql-url` names another.

---

## Current API import limitations

- **One spec per scan:** `api.openapi` accepts a single spec path. Multiple
  specs/environments require separate scans or presets.
- **Local refs only:** External `$ref`s are rejected; bundle external documents
  before scanning.
- **Single server environment:** Base path uses the first server/default server
  path (with path/operation overrides) and server variable defaults; multiple
  environments and server selection matrices are not expanded automatically.
- **Single sample value per parameter/property:** Vane generates one concrete
  request per operation from examples/defaults/enums/type samples. It does not
  generate multiple examples, boundary-value matrices, or schema-fuzzing payloads
  automatically. Use `vane fuzz` or custom workflows for payload campaigns.
- **Optional inputs included:** Optional parameters and object properties are
  included to maximize assessment surface, which can increase request count and
  probe volume.
- **Supported body media types:** Only JSON and
  `application/x-www-form-urlencoded` request bodies are materialized.
  Multipart, XML, plain text, and binary bodies are omitted while path, query,
  header, and cookie parameters still seed the request.
- **Schema depth cap:** Object sample generation recurses up to depth `8`;
  deeply nested structures beyond that depth may be simplified.
- **No automatic auth generation:** Security schemes, OAuth flows, and API keys
  are not converted into credentials or login exchanges automatically. Use
  sessions, rewrite rules, explicit header parameters, or mTLS configuration.
- **No API-specific vulnerability checks:** Imported operations are audited by
  the shared passive/active check corpus. Mass assignment is not
  tested. Access control is tested with a second account.
- **MCP/CLI surface:** CLI exposes `--openapi` and the flags for the other
  formats on `scan`; MCP/preset scans can
  inherit `api.openapi` from preset TOML. There is no separate MCP tool argument
  for API descriptions beyond preset configuration.

---

## Related documentation

- [Capabilities Reference](01-feature-map.md)
- [Architecture and Configuration Guide](02-architecture.md)
- [Active Scanning Guide](05-active-audit.md)
- [Authenticated Scanning Guide](07-sessions.md)
- [Rewrite Rules Guide](21-rewrite.md)
- [Fuzzing Guide](13-fuzz.md)
- [Troubleshooting Guide](23-troubleshooting.md)

## State-changing operations

Passive scans send only `GET`, `HEAD`, and `OPTIONS` operations from a spec.
Active scans also send writes, except `DELETE` and operations whose path names
a destructive action; set `avoid_destructive = false` under `[scope]` to
include those.

With `read_only = true` under `[scope]`, no writing operation is sent at all, from
any file or from a description the site serves. GraphQL queries are still sent,
since they only read; mutations and SOAP operations are left out.

To see what a file contains before scanning:

```sh
vane api ./api/openapi.yaml --kind openapi --url https://api.example.test/
```

It prints every request as JSON, with `"writes": true` for those that may change
something, and sends nothing.
