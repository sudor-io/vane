# va-engine

Independent web vulnerability-assessment engine in Rust.
Architected from deep structural research of Burp Suite's audit technology —
clean-room: concepts only, no vendor code.

**Status:** Planning complete — implementation starts at Phase 0.

## Documentation

| Doc | Contents |
|---|---|
| [docs/00-overview.md](docs/00-overview.md) | Vision, principles, scope, success criteria |
| [docs/01-feature-map.md](docs/01-feature-map.md) | Every subsystem & feature, prioritized (P0–P3) |
| [docs/02-architecture.md](docs/02-architecture.md) | Crates, data model, traits, pipeline, testing strategy |
| [docs/03-detection-catalog.md](docs/03-detection-catalog.md) | 190-issue detection catalog + check-id mapping + build order |
| [docs/04-roadmap.md](docs/04-roadmap.md) | Phased build plan with exit demos and risk register |
| docs/references/ | Burp research exports (analysis notes, BCheck DSL ref, tier presets) |

Full research artifacts live outside the repo:
`../burp-va-research/` (engine bytecode, API dumps, KB, docs) and
`../burp-analysis/` (scan-engine crawl, AI stack).
