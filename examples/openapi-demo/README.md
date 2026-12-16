# OpenAPI / Swagger API seeding demo

`target.py` serves a front page with **no links to its API**. Two unlinked
operations live only in `openapi.yaml`:

- `GET /api/v1/users?search=...` — returns a MySQL error signature when
  `search` contains quote-bearing input;
- `POST /api/v1/notes` with JSON body `{"title": ...}` — returns the same SQL
  error signature when `title` contains quote-bearing input.

The spec uses `servers: [{url: /api/v1}]`, a query parameter with an `example`,
and a JSON request-body schema, so the importer builds both concrete seed
requests (including the POST body and `Content-Type`).

## Run

```sh
cargo build --release

# terminal 1 — demo target
python3 examples/openapi-demo/target.py 18310

# terminal 2 — baseline: no links means only the front page is crawled
./target/release/vane scan http://127.0.0.1:18310/ \
  --out /tmp/openapi-demo-baseline

# with the spec: both unlinked API operations are seeded and audited
./target/release/vane scan http://127.0.0.1:18310/ \
  --openapi examples/openapi-demo/openapi.yaml \
  --out /tmp/openapi-demo --fail-on high
```

Expected:

- baseline scan crawls only 1 page and reports no SQL injection finding
  (`--fail-on high` would exit 0);
- the `--openapi` scan prints `api: imported 2 operation(s) from
  examples/openapi-demo/openapi.yaml`, crawls 3 pages (front page + both API
  operations), and reports the high **SQL injection** (`1049088`) finding on
  both `/api/v1/users` (parameter `search`) and `/api/v1/notes` (parameter
  `title`, JSON body) with probe evidence; `--fail-on high` exits 2.

The test equivalents are the `vane-api` unit tests, the `vane-core`
`api_preset_overlays` test, `crates/vane-audit/tests/e2e_api.rs`, and
`crates/vane-cli/tests/api_cli.rs`. See
[`docs/22-openapi.md`](../../docs/22-openapi.md).
