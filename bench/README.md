# Accuracy benchmark

Vane's detection claims are measured against deliberately vulnerable lab
applications with documented expected findings. Every release should record
a scorecard; a regression in recall or a triggered false-positive trap fails
the run.

## Layout

| Path | Purpose |
|---|---|
| `docker-compose.yml` | Lab targets, bound to `127.0.0.1` only |
| `expected/*.toml` | Expected-findings matrix per target (`must`, `optional`, `forbid`) |
| `presets/*.toml` | Target-specific scan settings (authentication, scope) |
| `score.py` | Scores a JSON report against a matrix; non-zero exit on regression |
| `run.sh` | Scans every target and writes reports and scorecards to `bench/results/` |

## Running

```sh
docker compose -f bench/docker-compose.yml up -d
cargo build --release
bench/run.sh
```

Before the first DVWA run, open `http://127.0.0.1:4280/setup.php` and create
the database. Pin each image to a digest after the first pull so results stay
comparable.

## Writing expectations

```toml
[[must]]
name = "SQL injection in search"
id = 1049088            # Vane issue definition id
url = "/rest/products/search"   # regex over the finding URL
optional = false        # optional expectations are reported but do not gate

[[forbid]]
name = "No SQL injection on a static page"
id = 1049088
url = "/about"
```

Only add an expectation after confirming the vulnerability manually in the
lab. Matrices describe what *should* be found; they are not a record of what
Vane currently finds.

> **Safety:** these applications are intentionally insecure. Keep them on
> loopback and stop them after benchmarking.
