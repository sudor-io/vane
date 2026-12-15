# Preset Registry — As-Built (Phase 5d)

`vane-core::preset` turns scan presets into a named, UUID'd registry embedded
at compile time. `presets/registry.toml` is the single metadata source, the
TOML files under `presets/tiers/` and `presets/end-to-end/` are thin config
diffs, and one resolver (`resolve_preset`) is shared by `vane scan`,
`vane phases`, `vane mcp`, and the MCP tools.

## 1. Registry data

`presets/registry.toml`:

```toml
version = 1

[[preset]]
id = "light"
name = "Light active"
uuid = "395c64ee-85da-49da-8df9-6d974bb7cb12"
description = "Passive plus light active checks (A1/A2). The default profile."
featured = true
default = true
order = 20
tags = ["tier", "light"]
file = "tiers/light.toml"
```

| Field | Meaning |
|---|---|
| `id` | lowercase lookup key (`[a-z0-9_-]+`), resolved case-insensitively |
| `name` | display name |
| `uuid` | stable UUID in 8-4-4-4-12 hex form, unique across the registry |
| `description` | one-line summary shown by `vane presets` and MCP |
| `featured` | recommended/featured flag |
| `default` | exactly one preset must be `true`; selected when no preset is supplied |
| `order` | display sort key (ties break by `id`) |
| `tags` | free-form labels (`tier`, `end-to-end`, `ci`, `oast`, ...) |
| `file` | config diff path under `presets/` (embedded via `include_str!`) |

`PresetRegistry::embedded()` parses the registry and all config diffs through
`ScanConfig::from_toml_str`; absent config keys fall back to the serde defaults
(the light profile). Validation rejects unsupported `version`, empty preset
lists, bad/duplicate ids, empty names/descriptions, malformed or duplicate
UUIDs, missing config files, invalid config TOML, and zero or multiple defaults.
Entries are returned ordered by `(order, id)`.

## 2. Built-in presets

### Metadata

| ID | Name | UUID | Flags | Order | Tags |
|---|---|---|---|---|---|
| `passive` | Passive only | `ef77f98a-c94c-4d3e-9553-78529cb5b970` | — | 10 | `tier`, `passive` |
| `light` | Light active | `395c64ee-85da-49da-8df9-6d974bb7cb12` | `default,featured` | 20 | `tier`, `light` |
| `medium` | Medium active | `1553fe6e-3992-4dea-ba46-ae516dd153df` | `featured` | 30 | `tier`, `medium`, `oast` |
| `intrusive` | Intrusive full audit | `78966ce7-94ff-4842-a9a1-be7652c718b8` | — | 40 | `tier`, `intrusive`, `thorough`, `oast` |
| `ci` | CI optimized | `82e9db72-81da-4ce5-8150-7608594f628a` | `featured` | 50 | `end-to-end`, `ci`, `fast` |
| `deep` | Deep crawl and audit | `d891c458-6069-4db9-a6bd-3cd75f70652c` | `featured` | 60 | `end-to-end`, `deep`, `thorough`, `oast` |

### Behavior

| ID | Config file | Enabled phases | Highlights |
|---|---|---|---|
| `passive` | `presets/tiers/passive.toml` | `P1 P2 S1` | Passive checks only; no outbound audit probes. |
| `light` | `presets/tiers/light.toml` | `P1 P2 S1 A1 A2` | Default profile; passive + light active. |
| `medium` | `presets/tiers/medium.toml` | `P1 P2 S1 A1 A2 A3 A4 S2 S3` | Adds A3/A4/S2/S3, nested insertion points, location swapping, OAST. |
| `intrusive` | `presets/tiers/intrusive.toml` | all 10 | Full ladder including A5; thorough execution, minimise false negatives, OAST. |
| `ci` | `presets/end-to-end/ci.toml` | `P1 P2 S1 A1 A2` | Bounded fast light scan for pipelines: minimise false positives, crawl depth 2 / pages 25, 50 requests/second, OAST off. |
| `deep` | `presets/end-to-end/deep.toml` | all 10 | Thorough, minimise false negatives, crawl depth 10 / pages 500, nested depth 3, nested + location swapping, OAST on. |

## 3. Resolution rules

`resolve_preset(spec: Option<&str>) -> Result<ResolvedPreset>`:

1. `None` → the registry's `default` preset (`light`), label `light`.
2. Trimmed empty string → error (`preset spec must not be empty`).
3. Known built-in id (case-insensitive) → that preset, label is its canonical
   lowercase id.
4. Anything that looks like a path (`*.toml`, contains `/` or `\`, or exists as
   a file) → read and parse the TOML file; label is the supplied path; source is
   `PresetSource::File`.
5. Anything else → error naming the unknown preset and listing the built-in
   ids.

`ResolvedPreset` exposes `config` and `source` (`PresetSource::Builtin(String)`
or `PresetSource::File(PathBuf)`), plus `.label()` and `.builtin_id()`.

Library surface:

- `PresetRegistry::embedded()` (process-wide `OnceLock`), `list()`, `featured()`,
  `default_preset()`, `get(id)`; `from_sources(registry_toml, files)` validates
  a custom registry (useful for tests/embedding).
- `Preset::{metadata, id, config, config_toml, overlay_on, enabled_phases}`.
- `PresetMetadata { id, name, uuid, description, featured, default, order, tags }`.
- `Phase::label()` (`P1`, `A1`, ...) is shared by CLI, MCP, and the registry.

## 4. CLI

```sh
vane presets              # aligned table: id, name, flags, order, tags, uuid, description
vane presets --json       # { count, presets: [{ id, name, uuid, description,
                          #   featured, default, order, tags, phases }] }
vane phases medium        # resolves built-in id (or a TOML path), prints `preset: medium`
vane scan $TARGET --preset ci
vane scan $TARGET --preset ./custom/preset.toml
vane mcp --preset deep    # default preset for MCP tool calls
```

`vane phases` prints the resolved preset label, selection/oast/session summary,
and phase labels (`P1`/`A1`/...) with codes. `--preset` on `scan` and `mcp` and
the positional preset on `phases` all accept built-in ids or TOML paths; invalid
specs fail before any network work or MCP handshake.

## 5. MCP integration

- New tool `list_presets` (no arguments) returns
  `{ count, presets: PresetView[] }` where `PresetView` carries `id`, `name`,
  `uuid`, `description`, `featured`, `default`, `order`, `tags`, and `phases`.
- `start_scan` and `run_dsl_checks` accept `preset` as a built-in id or TOML
  path; omission uses the server's `vane mcp --preset` default.
- `VaneMcp::new()` uses the registry default; `VaneMcp::from_preset(spec)`
  resolves a built-in id, path, or `None` at startup.
- Tool results record the resolved label in `TaskView.preset` (canonical id for
  built-ins, supplied path for files). See [`11-mcp.md`](11-mcp.md).

## 6. Adding a preset

- **Built-in:** add a TOML diff under `presets/` (for example
  `presets/end-to-end/fast.toml`), add its `[[preset]]` entry to
  `presets/registry.toml`, and add the `include_str!` pair to
  `EMBEDDED_CONFIGS` in `crates/vane-core/src/preset.rs`. The embed list is the
  only code touch; metadata and selection remain data. Registry validation
  tests catch duplicate ids/UUIDs, missing files, and default mistakes.
- **External/custom:** write a TOML diff anywhere and pass its path to
  `--preset` / the MCP `preset` argument — no rebuild or registry entry needed.
  See `examples/preset-demo/custom.toml`.

## 7. Verification

- `vane-core` unit tests (`preset.rs`): embedded metadata/UUID uniqueness/order,
  default `light`, case-insensitive lookup, named resolution for `medium`/`ci`/
  `deep` (selection, execution, insertion, OAST, phases), unknown-id and empty
  spec errors, custom path resolution, registry validation rejections (duplicate
  id/UUID, bad UUID, missing file, no default, broken TOML), and overlay use.
- `crates/vane-cli/tests/presets_cli.rs`: `vane presets` table + `--json`,
  `vane phases` for named built-ins/custom path/default/error, named presets
  changing scan behavior (`passive` no XSS vs `ci` finds `2097920`), and
  fail-fast invalid `--preset` for `scan` and `mcp`.
- `crates/vane-mcp/tests/e2e_mcp.rs`: tool surface includes `list_presets`,
  metadata/phases assertions, unknown-preset tool error; CLI stdio smoke test
  calls `list_presets` over JSON-RPC.
- Live demo: `examples/preset-demo/` (and `examples/mcp-demo/` prints presets).

## 8. Limits (roadmap)

- Only built-in presets are loaded into the registry at runtime; custom
  presets are standalone TOML paths (no user preset directory, registry file
  override, or preset inheritance/chaining yet).
- `Preset::overlay_on(base)` delegates to `ScanConfig::overlay`; resolution
  itself parses each TOML file as a config with serde defaults for absent keys.
- No icon assets; metadata is text flags/tags/order/description.
- Docs site and first external users remain the Phase 5 remainder.
