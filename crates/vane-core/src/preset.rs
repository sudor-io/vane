//! Named preset registry: metadata + embedded config diffs.
//!
//! Built-in presets are data: `presets/registry.toml` lists each preset's
//! id, name, UUID, description, flags, display order, tags, and config file;
//! the config files under `presets/` are thin TOML overrides parsed into
//! [`ScanConfig`]. Both the registry and its config files are embedded at
//! compile time, so the binary carries every built-in preset regardless of
//! its working directory.
//!
//! `resolve_preset` is the single resolution path used by the CLI and MCP
//! adapter: `None` selects the registry's default preset, a known id resolves
//! the built-in, and anything else is treated as a TOML path.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::phase::Phase;

const REGISTRY_TOML: &str = include_str!("../../../presets/registry.toml");

/// Embedded config diffs keyed by the `file` path used in the registry.
const EMBEDDED_CONFIGS: &[(&str, &str)] = &[
    (
        "tiers/passive.toml",
        include_str!("../../../presets/tiers/passive.toml"),
    ),
    (
        "tiers/light.toml",
        include_str!("../../../presets/tiers/light.toml"),
    ),
    (
        "tiers/medium.toml",
        include_str!("../../../presets/tiers/medium.toml"),
    ),
    (
        "tiers/intrusive.toml",
        include_str!("../../../presets/tiers/intrusive.toml"),
    ),
    (
        "end-to-end/ci.toml",
        include_str!("../../../presets/end-to-end/ci.toml"),
    ),
    (
        "end-to-end/deep.toml",
        include_str!("../../../presets/end-to-end/deep.toml"),
    ),
];

/// Metadata for one named preset (registry row).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PresetMetadata {
    pub id: String,
    pub name: String,
    pub uuid: String,
    pub description: String,
    #[serde(default)]
    pub featured: bool,
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub order: i32,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A compiled named preset: metadata plus its parsed config.
#[derive(Debug, Clone)]
pub struct Preset {
    metadata: PresetMetadata,
    config_toml: String,
    config: ScanConfig,
}

impl Preset {
    pub fn metadata(&self) -> &PresetMetadata {
        &self.metadata
    }

    pub fn id(&self) -> &str {
        &self.metadata.id
    }

    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// The source TOML diff for introspection/export.
    pub fn config_toml(&self) -> &str {
        &self.config_toml
    }

    /// Apply this preset as an overlay on top of an existing base config.
    pub fn overlay_on(&self, base: &ScanConfig) -> ScanConfig {
        base.overlay(&self.config)
    }

    /// Phases activated by this preset's selection flags, in pipeline order.
    pub fn enabled_phases(&self) -> Vec<Phase> {
        Phase::enabled_phases(&self.config)
    }
}

/// Embedded (or test) registry of named presets, ordered by `(order, id)`.
#[derive(Debug, Clone)]
pub struct PresetRegistry {
    presets: Vec<Preset>,
    by_id: HashMap<String, usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    version: u32,
    preset: Vec<RegistryEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryEntry {
    id: String,
    name: String,
    uuid: String,
    description: String,
    #[serde(default)]
    featured: bool,
    #[serde(default)]
    default: bool,
    #[serde(default)]
    order: i32,
    #[serde(default)]
    tags: Vec<String>,
    file: String,
}

impl PresetRegistry {
    /// The compile-time embedded built-in registry.
    pub fn embedded() -> &'static Self {
        static REGISTRY: OnceLock<PresetRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| {
            Self::from_sources(REGISTRY_TOML, EMBEDDED_CONFIGS)
                .unwrap_or_else(|e| panic!("built-in preset registry is invalid: {e:#}"))
        })
    }

    /// Build and validate a registry from raw TOML and a set of named config
    /// files. Rejects duplicate ids/UUIDs, malformed metadata, unknown config
    /// files, invalid config TOML, and zero/multiple defaults.
    pub fn from_sources(registry_toml: &str, files: &[(&str, &str)]) -> Result<Self> {
        let parsed: RegistryFile =
            toml::from_str(registry_toml).context("parsing preset registry TOML")?;
        if parsed.version != 1 {
            bail!("unsupported preset registry version {}", parsed.version);
        }
        if parsed.preset.is_empty() {
            bail!("preset registry contains no presets");
        }
        let files_by_name: HashMap<&str, &str> = files.iter().copied().collect();
        let mut ids: HashSet<String> = HashSet::new();
        let mut uuids: HashSet<String> = HashSet::new();
        let mut presets = Vec::with_capacity(parsed.preset.len());
        let mut default_ids = Vec::new();

        for entry in parsed.preset {
            let id = entry.id.trim().to_ascii_lowercase();
            if id.is_empty() {
                bail!("preset id must not be empty");
            }
            if !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                bail!("preset id '{id}' must contain only lowercase letters, digits, '-' or '_'");
            }
            if entry.id != id {
                bail!(
                    "preset id '{}' must be lowercase without surrounding whitespace",
                    entry.id
                );
            }
            if !ids.insert(id.clone()) {
                bail!("duplicate preset id '{id}'");
            }
            if entry.name.trim().is_empty() {
                bail!("preset '{id}': name must not be empty");
            }
            if entry.description.trim().is_empty() {
                bail!("preset '{id}': description must not be empty");
            }
            if !valid_uuid(&entry.uuid) {
                bail!(
                    "preset '{id}': uuid '{}' is not in 8-4-4-4-12 hex form",
                    entry.uuid
                );
            }
            if !uuids.insert(entry.uuid.to_ascii_lowercase()) {
                bail!("preset '{id}': duplicate uuid '{}'", entry.uuid);
            }
            if entry.default {
                default_ids.push(id.clone());
            }
            let raw = files_by_name.get(entry.file.as_str()).ok_or_else(|| {
                anyhow::anyhow!(
                    "preset '{id}': config file '{}' is not embedded",
                    entry.file
                )
            })?;
            let config = ScanConfig::from_toml_str(raw)
                .with_context(|| format!("preset '{id}': parsing {}", entry.file))?;
            presets.push(Preset {
                metadata: PresetMetadata {
                    id,
                    name: entry.name,
                    uuid: entry.uuid,
                    description: entry.description,
                    featured: entry.featured,
                    default: entry.default,
                    order: entry.order,
                    tags: entry.tags,
                },
                config_toml: (*raw).to_string(),
                config,
            });
        }

        if default_ids.is_empty() {
            bail!("preset registry must mark exactly one preset as default");
        }
        if default_ids.len() > 1 {
            bail!(
                "preset registry must mark exactly one preset as default; found: {}",
                default_ids.join(", ")
            );
        }

        presets.sort_by(|a, b| {
            a.metadata
                .order
                .cmp(&b.metadata.order)
                .then_with(|| a.metadata.id.cmp(&b.metadata.id))
        });
        let by_id = presets
            .iter()
            .enumerate()
            .map(|(i, p)| (p.metadata.id.clone(), i))
            .collect();
        Ok(Self { presets, by_id })
    }

    /// All presets in display order (`order`, then id).
    pub fn list(&self) -> &[Preset] {
        &self.presets
    }

    /// Presets marked `featured`, in display order.
    pub fn featured(&self) -> Vec<&Preset> {
        self.presets
            .iter()
            .filter(|p| p.metadata.featured)
            .collect()
    }

    /// The single registry default preset.
    pub fn default_preset(&self) -> &Preset {
        self.presets
            .iter()
            .find(|p| p.metadata.default)
            .expect("validated registry has one default")
    }

    /// Look up a preset by id (case-insensitive, surrounding whitespace ignored).
    pub fn get(&self, id: &str) -> Option<&Preset> {
        let key = id.trim().to_ascii_lowercase();
        self.by_id.get(&key).map(|&i| &self.presets[i])
    }
}

fn valid_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Where a resolved preset came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetSource {
    /// Built-in registry id.
    Builtin(String),
    /// Caller-supplied TOML path.
    File(PathBuf),
}

/// Result of resolving a preset spec (built-in id, path, or default).
#[derive(Debug, Clone)]
pub struct ResolvedPreset {
    pub config: ScanConfig,
    pub source: PresetSource,
}

impl ResolvedPreset {
    /// Label recorded by callers (built-in id, or the path as supplied).
    pub fn label(&self) -> String {
        match &self.source {
            PresetSource::Builtin(id) => id.clone(),
            PresetSource::File(path) => path.display().to_string(),
        }
    }

    /// Built-in preset id when resolved from the registry.
    pub fn builtin_id(&self) -> Option<&str> {
        match &self.source {
            PresetSource::Builtin(id) => Some(id),
            PresetSource::File(_) => None,
        }
    }
}

/// Resolve a preset spec: `None` → registry default, known id → built-in,
/// otherwise a TOML file path.
pub fn resolve_preset(spec: Option<&str>) -> Result<ResolvedPreset> {
    let registry = PresetRegistry::embedded();
    match spec.map(str::trim) {
        None => {
            let preset = registry.default_preset();
            Ok(ResolvedPreset {
                config: preset.config().clone(),
                source: PresetSource::Builtin(preset.id().to_string()),
            })
        }
        Some("") => bail!("preset spec must not be empty"),
        Some(raw) => {
            if let Some(preset) = registry.get(raw) {
                return Ok(ResolvedPreset {
                    config: preset.config().clone(),
                    source: PresetSource::Builtin(preset.id().to_string()),
                });
            }
            let path = Path::new(raw);
            let looks_like_path =
                raw.ends_with(".toml") || raw.contains('/') || raw.contains('\\') || path.is_file();
            if looks_like_path {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading preset '{raw}'"))?;
                let config = ScanConfig::from_toml_str(&text)
                    .with_context(|| format!("parsing preset '{raw}'"))?;
                return Ok(ResolvedPreset {
                    config,
                    source: PresetSource::File(path.to_path_buf()),
                });
            }
            let ids: Vec<&str> = registry.list().iter().map(Preset::id).collect();
            bail!(
                "unknown preset '{raw}' (built-in presets: {}; pass a TOML path to use a custom preset)",
                ids.join(", ")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_registry_has_expected_metadata() {
        let registry = PresetRegistry::embedded();
        let list = registry.list();
        assert_eq!(list.len(), 6);
        let ids: Vec<&str> = list.iter().map(Preset::id).collect();
        assert_eq!(
            ids,
            ["passive", "light", "medium", "intrusive", "ci", "deep"]
        );
        assert_eq!(registry.default_preset().id(), "light");
        let featured: Vec<&str> = registry.featured().iter().map(|p| p.id()).collect();
        assert_eq!(featured, ["light", "medium", "ci", "deep"]);

        let mut uuids = HashSet::new();
        for preset in list {
            let m = preset.metadata();
            assert!(valid_uuid(&m.uuid), "{} uuid {}", m.id, m.uuid);
            assert!(uuids.insert(&m.uuid), "duplicate uuid {}", m.uuid);
            assert!(!m.name.is_empty() && !m.description.is_empty());
            assert!(!m.tags.is_empty());
        }
        assert!(
            registry.get("LIGHT").is_some(),
            "lookup is case-insensitive"
        );
        assert!(registry.get("nope").is_none());
    }

    #[test]
    fn named_presets_resolve_and_gate_phases() {
        let default = resolve_preset(None).unwrap();
        assert_eq!(default.builtin_id(), Some("light"));
        let light = resolve_preset(Some("light")).unwrap();
        assert_eq!(light.config, ScanConfig::default());
        assert_eq!(light.builtin_id(), Some("light"));

        let medium = resolve_preset(Some("MEDIUM")).unwrap();
        assert_eq!(medium.label(), "medium");
        assert!(medium.config.selection.medium_active);
        assert!(medium.config.insertion_points.use_nested);
        assert!(medium.config.insertion_points.use_location_swapping);
        assert!(medium.config.oast.enabled);
        let phases: Vec<&str> = Phase::enabled_phases(&medium.config)
            .iter()
            .map(|p| p.label())
            .collect();
        assert!(phases.contains(&"A3") && phases.contains(&"A4"));
        assert!(!phases.contains(&"A5"));

        let ci = resolve_preset(Some("ci")).unwrap();
        assert!(ci.config.selection.light_active);
        assert!(!ci.config.selection.medium_active);
        assert!(!ci.config.oast.enabled);
        assert_eq!(ci.config.execution.crawl_max_pages, 25);
        assert_eq!(ci.config.execution.crawl_max_depth, 2);
        assert_eq!(ci.config.execution.speed, crate::config::Speed::Fast);
        assert_eq!(
            ci.config.execution.accuracy,
            crate::config::Accuracy::MinimiseFalsePositives
        );

        let deep = resolve_preset(Some("deep")).unwrap();
        assert!(deep.config.selection.intrusive_active);
        assert!(deep.config.oast.enabled);
        assert_eq!(deep.config.execution.crawl_max_pages, 500);
        assert_eq!(deep.config.insertion_points.nested_depth, 3);
        assert_eq!(deep.config.execution.speed, crate::config::Speed::Thorough);
        assert_eq!(
            deep.config.execution.accuracy,
            crate::config::Accuracy::MinimiseFalseNegatives
        );
    }

    #[test]
    fn unknown_builtin_lists_choices() {
        let err = resolve_preset(Some("nope")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown preset 'nope'"), "{msg}");
        assert!(
            msg.contains("passive, light, medium, intrusive, ci, deep"),
            "{msg}"
        );
        let err = resolve_preset(Some("  ")).unwrap_err();
        assert!(format!("{err:#}").contains("must not be empty"));
    }

    #[test]
    fn custom_path_resolves_as_file_preset() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("vane-custom-preset-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            "[selection]\npassive = true\nlight_active = true\nmedium_active = true\n",
        )
        .unwrap();
        let resolved = resolve_preset(Some(path.to_str().unwrap())).unwrap();
        assert_eq!(resolved.builtin_id(), None);
        assert_eq!(resolved.label(), path.display().to_string());
        assert!(resolved.config.selection.medium_active);
        assert!(matches!(resolved.source, PresetSource::File(_)));
        let err = resolve_preset(Some("/definitely/missing/preset.toml")).unwrap_err();
        assert!(format!("{err:#}").contains("reading preset"), "{err:#}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn registry_validation_rejects_bad_metadata() {
        let valid = r#"
version = 1

[[preset]]
id = "one"
name = "One"
uuid = "11111111-1111-1111-1111-111111111111"
description = "First"
default = true
file = "one.toml"
"#;
        let reg = PresetRegistry::from_sources(valid, &[("one.toml", "")]).unwrap();
        assert_eq!(reg.default_preset().id(), "one");

        let duplicate = format!(
            "{valid}\n[[preset]]\nid = \"one\"\nname = \"Two\"\nuuid = \"22222222-2222-2222-2222-222222222222\"\ndescription = \"Dup\"\nfile = \"one.toml\"\n"
        );
        assert!(format!(
            "{:#}",
            PresetRegistry::from_sources(&duplicate, &[("one.toml", "")]).unwrap_err()
        )
        .contains("duplicate preset id 'one'"));

        let bad_uuid = valid.replace("11111111-1111-1111-1111-111111111111", "not-a-uuid");
        assert!(format!(
            "{:#}",
            PresetRegistry::from_sources(&bad_uuid, &[("one.toml", "")]).unwrap_err()
        )
        .contains("uuid"));

        let missing = valid.replace("file = \"one.toml\"", "file = \"missing.toml\"");
        assert!(format!(
            "{:#}",
            PresetRegistry::from_sources(&missing, &[("one.toml", "")]).unwrap_err()
        )
        .contains("is not embedded"));

        let no_default = valid.replace("default = true\n", "");
        assert!(format!(
            "{:#}",
            PresetRegistry::from_sources(&no_default, &[("one.toml", "")]).unwrap_err()
        )
        .contains("default"));

        let bad_config = PresetRegistry::from_sources(valid, &[("one.toml", "[selection\nbroken")]);
        assert!(bad_config.is_err());
        let dup_uuid = format!(
            "{valid}\n[[preset]]\nid = \"two\"\nname = \"Two\"\nuuid = \"11111111-1111-1111-1111-111111111111\"\ndescription = \"Dup\"\nfile = \"one.toml\"\n"
        );
        assert!(format!(
            "{:#}",
            PresetRegistry::from_sources(&dup_uuid, &[("one.toml", "")]).unwrap_err()
        )
        .contains("duplicate uuid"));
    }

    #[test]
    fn overlay_on_applies_preset_diff_to_a_base() {
        let registry = PresetRegistry::embedded();
        let medium = registry.get("medium").unwrap();
        let mut base = ScanConfig::default();
        assert!(!base.selection.medium_active);
        let merged = medium.overlay_on(&base);
        assert!(merged.selection.medium_active);
        assert!(merged.oast.enabled);
        base.selection.medium_active = false;
    }
}
