# VA Engine — Project Overview

**Codename:** `va-engine` (rename when you're ready)
**Goal:** an independent, modern vulnerability-assessment engine for web applications, built in Rust, architected from first principles informed by deep structural research of Burp Suite's audit technology (see `references/`).

## Why build this

- Burp's engine is a 20k+-class JVM monolith; we can build a lean, deterministic,
  scriptable, distributable core with the same architectural maturity.
- The industry direction is engine-as-tool-surface (Burp AI drives scans through
  ~60 MCP tools) — design for that from day one.
- Clean-room: no Burp code. Only concepts, formats, and behavioral patterns.

## Design principles (non-negotiable)

1. **Engine as a library** — every capability is a Rust API first; CLI/UI/MCP are adapters.
2. **Everything is data** — checks catalog, issue definitions, configs, presets.
3. **Selection vs. execution axes** — what runs (tier/phases) is separate from how it runs (speed/accuracy/throttling).
4. **Evidence-first findings** — every finding carries requests, responses, OAST interactions, and provenance.
5. **Deterministic core, async shell** — pure decision logic (insertion-point derivation, phase gating, consolidation) separate from I/O (HTTP, polling).
6. **Cancellation-native** — pause/resume/stop are structural (tokens), not bolted on.
7. **Coverage accounting** — the engine records what didn't run and why, not just findings.

## Scope

**In:** web-app VA — crawling, passive + active auditing, OAST, issue lifecycle,
configs/presets, check DSL, agent tool surface, reporting.

**Out (for now):** GUI, mobile app testing, network-layer scanning, exploit generation.

## Success criteria

- v0.1 (MVP): crawl a site, run passive + A1-tier active checks, produce an HTML report with evidence.
- v0.5: full tier ladder, OAST integration, resumable scans.
- v1.0: DSL for third-party checks, MCP tool surface, CI-friendly (single binary, deterministic exit codes).

## Documentation map

| Doc | Contents |
|---|---|
| [01-feature-map.md](01-feature-map.md) | Every subsystem and feature, mapped and prioritized |
| [02-architecture.md](02-architecture.md) | Crate/module structure, data model, pipeline, traits |
| [03-detection-catalog.md](03-detection-catalog.md) | Full detection catalog (from Burp KB: 190 definitions) with category strategy |
| [04-roadmap.md](04-roadmap.md) | Phased build plan with milestones |
| `references/` | Exported research: Burp deep-analysis notes, scan-engine + AI analyses, BCheck DSL reference, 29 tier presets |
