# OpenAPI / Swagger API Seeding — As-Built (Phase 5l)

`vane-api` turns OpenAPI 3.x and Swagger 2.0 descriptions (JSON or YAML) into
concrete scan seed requests. During `vane scan`, each described operation is
fetched with its HTTP method, path/query/header/cookie parameters, and
JSON/form request body, then enters the same sitemap, traffic log, passive
checks, active insertion-point checks, OAST, store, and report pipeline as a
crawled page. Unlinked API endpoints are therefore discovered and audited
without hand-building requests.

```sh
# Import an OpenAPI 3.x or Swagger 2.0 spec on scan
vane scan http://127.0.0.1:18310/ \
  --openapi examples/openapi-demo/openapi.yaml \
  --out /tmp/openapi-demo --fail-on high

# Or via a preset / TOML config ([api] overlay)
vane scan http://127.0.0.1:18310/ --preset api-preset.toml
```

## 1. Configuration

`ScanConfig.api.openapi` (`[api]` in TOML presets/configs) points at one spec
file. The default is `None` (seeding disabled), so existing presets need no
changes.

| Config key | CLI flag | Default | Behavior |
|---|---|---|---|
| `api.openapi` | `--openapi <PATH>` | `None` | Path to an OpenAPI 3.x (`openapi: 3.*`) or Swagger 2.0 (`swagger: 2.*`) document in JSON or YAML. `None` disables API seeding. |

- `[api]` overlays merge like other config sections; MCP and preset-driven
  scans inherit it through `ScanConfig`. The CLI exposes `--openapi <PATH>` on
  `scan` (not `send`/`fuzz`: API import is multi-operation scan discovery).
- The spec is parsed before any network request or store run is started.
  Missing files, invalid JSON/YAML, unsupported versions, missing `paths`,
  empty operation sets, external/unresolved `$ref`s, and malformed server or
  path templates fail with the spec path and cause in the error; no reports
  are written.
- A successful import logs `api: imported N operation(s) from <path>` to scan
  progress. Spec operations count as pages against `execution.crawl_max_pages`
  and `crawl_time_limit`; raise `crawl_max_pages` for large specs. Seeded pages
  are depth 0, same-origin scoped to the scan target, and archived in
  `--store` runs so resume rehydrates them without re-crawling (the spec is
  still loaded/validated on each scan invocation).

## 2. Spec support

`vane-api` exposes library entry points
`vane_api::import_openapi_file(path, &target_url) -> Result<Vec<Request>>` and
`vane_api::import_openapi_str(text, &target_url)`. The target URL supplies
scheme/host/port (must be `http`/`https`); spec-provided absolute server hosts
are not contacted. The base path comes from the spec.

- **Versions / parsing**: OpenAPI 3.x YAML or JSON; Swagger 2.0 YAML or JSON.
  JSON is tried first, then YAML. Unsupported versions fail clearly.
- **Base path**: OpenAPI 3 uses `servers[0].url`'s path, expanding
  `servers[].variables.<name>.default` placeholders into the URL; path-item
  and operation-level `servers` override the document default when present.
  Swagger 2 uses `basePath`. Absolute server URLs contribute only their path;
  the target origin is always used.
- **Operations**: every `get`/`put`/`post`/`delete`/`options`/`head`/`patch`/
  `trace` entry under `paths` becomes one seed request (uppercase method).
  Path item `$ref`s and local `$ref`s (`#/components/...`,
  `#/definitions/...`) are resolved with cycle/depth guards. External refs are
  rejected with a clear error; bundle external specs ahead of time if needed.
- **Parameters**: path-level `parameters` and operation-level `parameters` are
  merged (operation entries override same name + `in`). Supported `in` values:
  `path`, `query`, `header`, `cookie` (Swagger 2 `body`/`formData` handled as
  bodies below). Path template `{name}` placeholders are replaced with
  URL-encoded values. Query arrays repeat the key per item (`tags=a&tags=b`);
  cookies are combined into a `Cookie` header. Transport-owned header
  parameters (`Host`, `Content-Length`, `Connection`, `Transfer-Encoding`,
  `Content-Type`) are skipped; CR/LF/NUL in generated header values is
  rejected.
- **Sample value selection**: explicit `example`, then first `examples` entry's
  `value`, then `x-example` (Swagger 2), then schema `example`/`examples`,
  `default`, and `enum[0]`. If none are present, values derive from schema
  type/format: strings use `sample` or format samples (`uuid`, `date`,
  `date-time`, `time`, `email`, `uri`/`url`, `hostname`, `ipv4`, `ipv6`,
  `byte`, `binary`); integers/numbers use `1`; booleans use `true`; arrays use
  one item; objects include all declared properties recursively (depth capped
  at 8). `allOf` merges object properties from branches plus direct
  properties; `oneOf`/`anyOf` take the first branch; `$ref` schemas resolve
  locally.
- **Request bodies**:
  - OpenAPI 3 `requestBody` (`$ref`-resolved) reads `content` and prefers the
    first JSON media type, then `application/x-www-form-urlencoded`, else the
    first listed media type. An explicit media `example`/`examples` value wins;
    otherwise the schema sample is serialized: JSON media as JSON (missing
    schema falls back to `{}`), form-urlencoded as `k=v&...` from object
    properties.
  - Swagger 2 `in: body` parameters use the schema sample with `consumes`
    (operation-level overriding document-level, default `application/json`);
    `in: formData` fields build an `application/x-www-form-urlencoded` body.
  - Media types other than JSON/form-urlencoded (multipart, XML, text, binary,
    ...) omit the body but still seed the request with path/query/header
    params.
  - The seed request raw bytes include `Host`, `Connection: close`,
    `Content-Type`/`Content-Length` when a body exists, and the body itself, so
    the method/target/headers/body are preserved in traffic, evidence, logs,
    and store archives.
- **Auth/security**: OpenAPI security schemes and OAuth flows are not
  auto-generated. Use `[session]` cookies/login, `--rewrite` request header
  rules (for example add `Authorization: Bearer ...`), or explicit header
  parameters in the spec.

## 3. Pipeline behavior

- **Crawling**: `vane_crawl::crawl_with_seeds` queues the start URL first,
  then API seed requests at depth 0 (then robots-derived sitemap URLs and
  link-discovered pages). Each seed goes through `HttpStack::send`, so
  redirects, rate limits, per-host slots, timeouts, cookies, proxy, TLS/HTTP2,
  rewrite rules, traffic logging, and error handling are shared. Dedup keys
  are `METHOD URL` (normalized URL, fragment dropped): GET and POST seeds for
  the same URL are both fetched, duplicate same-method/url seeds/pages collapse.
  Same-origin scope enforcement applies to seeds; HTML returned by an API
  seed can discover same-origin links at depth 1 up to `crawl_max_depth`.
- **Auditing**: the seed exchange is recorded as a `CrawledPage` with its
  actual request raw bytes. Passive checks inspect API response headers/bodies
  (CORS, content-type, cache, etc.); active insertion-point derivation runs on
  the seed request, producing `param_url`/`param_json`/`param_cookie`/header
  points as applicable. JSON body probes now use the shared JSON string
  encoder in `active_checks::probe_request` for `ParamJson` insertion points so
  SQLi/XSS/traversal/open-redirect probes remain valid JSON and reach
  server-side string handling.
- **Reporting / store**: imported API endpoints appear in `sitemap.pages`,
  scan progress, reports, findings evidence (seed request with method/body plus
  probe), and SQLite crawl-page archives; `--store`/`--resume`/delta semantics
  work unchanged.

## 4. Verification

- `vane-api` unit tests (3) + doc test:
  - `openapi3_generates_seed_requests_for_all_parts` parses YAML with server
    variables, path/query/header/cookie parameters, `$ref` schema, and JSON
    request body; asserts concrete URLs, methods, headers, body values, and
    `Content-Length`.
  - `swagger2_json_body_refs_and_form_data_work` parses JSON with `basePath`,
    body schema `$ref` + `allOf`, formData body, and checks both seed requests.
  - `errors_are_clear_for_bad_documents_and_refs` covers invalid JSON/YAML,
    missing version, external `$ref`, unresolved local `$ref`, and empty
    operations.
- `vane-core` `api_preset_overlays` covers `[api] openapi` TOML parsing and
  overlay.
- `crates/vane-audit/tests/e2e_api.rs` (2):
  - `openapi_seeds_are_crawled_and_audited_without_html_links` proves baseline
    crawl sees only `/` and reports no SQLi; with `[api] openapi` the scan
    crawls 3 pages and reports high SQL injection (`1049088`) on both GET
    `/api/v1/users` (`search`) and POST `/api/v1/notes` (`title`, JSON body),
    with POST method/body preserved in evidence.
  - `invalid_api_spec_fails_before_network_and_reports_are_unaffected` proves a
    bad spec fails before any network request.
- `crates/vane-cli/tests/api_cli.rs` (3):
  - `scan_openapi_flag_seeds_api_endpoint_and_fails_on_high` proves `--openapi`
    imports 1 operation, finds SQLi in report JSON with `search` parameter and
    evidence, and exits 2 under `--fail-on high`.
  - `scan_reads_openapi_from_preset_config` proves `[api] openapi` preset
    inheritance.
  - `scan_rejects_missing_and_invalid_openapi_before_network` proves missing,
    malformed, and operation-less specs fail with clear path errors before
    writing reports.
- Full workspace test suite (282 tests), `cargo fmt --all`, clippy
  `-D warnings`, and release build.
- Demo: `examples/openapi-demo/` (`target.py` + YAML spec, unlinked GET query
  and POST JSON operations).

**Exit demo (verified):** `python3 examples/openapi-demo/target.py 18310`:
baseline `vane scan http://127.0.0.1:18310/ --out /tmp/openapi-demo-baseline
--fail-on high` crawls 1 page, 4 passive findings, exit 0 (no high). With
`--openapi examples/openapi-demo/openapi.yaml` the scan logs `api: imported 2
operation(s)`, crawls 3 pages with 0 errors, reports **high SQL injection**
(`1049088`) on `/api/v1/notes` (JSON body `title`) and
`/api/v1/users?search=ada` (query `search`), and exits 2 under `--fail-on
high`. 282 tests green, fmt+clippy clean, release build ok.

## 5. Limits / next steps

- One spec per scan (`api.openapi`), local `$ref`s only, first server only;
  external refs, multiple server environments, Postman collections, HAR files,
  WSDL/SOAP, and GraphQL schemas are not imported yet.
- Seed generation uses one sample value per parameter/property (examples/
  defaults/enums/type samples), not Burp-style schema fuzzing, boundary values,
  or per-example matrix expansion; optional parameters/properties are included
  to maximize audit surface, capped by schema depth (8) and
  `crawl_max_pages`.
- Only JSON and form-urlencoded bodies are materialized; multipart, XML, text,
  and binary request bodies are omitted while path/query/header params still
  seed.
- Security schemes/API keys/OAuth are not automatically populated; use
  `[session]`, `--rewrite` header injection, or spec header parameters.
- API-specific checks beyond the shared corpus (full BOLA/IDOR/mass-assignment,
  GraphQL schema-aware operations, per-endpoint auth differentials) remain
  future work; imported operations are audited by the same passive/active
  checks as crawled pages.
