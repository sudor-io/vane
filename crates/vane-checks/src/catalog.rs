//! Catalog loader: issue definitions embedded from `issue-defs/*.toml`.

use std::collections::HashMap;
use vane_core::{Catalog, IssueDef};

#[derive(serde::Deserialize)]
struct Defs {
    #[serde(default)]
    def: Vec<IssueDef>,
}

/// Compile-time-embedded issue-definition catalog.
pub struct TomlCatalog {
    defs: Vec<IssueDef>,
    by_id: HashMap<u32, usize>,
}

const EMBEDDED_FILES: &[(&str, &str)] = &[
    (
        "headers.toml",
        include_str!("../../../issue-defs/headers.toml"),
    ),
    (
        "cookies.toml",
        include_str!("../../../issue-defs/cookies.toml"),
    ),
    ("creds.toml", include_str!("../../../issue-defs/creds.toml")),
    ("cors.toml", include_str!("../../../issue-defs/cors.toml")),
    (
        "active.toml",
        include_str!("../../../issue-defs/active.toml"),
    ),
    ("oast.toml", include_str!("../../../issue-defs/oast.toml")),
    (
        "smuggling.toml",
        include_str!("../../../issue-defs/smuggling.toml"),
    ),
    (
        "disclosure.toml",
        include_str!("../../../issue-defs/disclosure.toml"),
    ),
];

impl TomlCatalog {
    /// Load from embedded repo catalog files.
    pub fn embedded() -> Self {
        Self::from_sources(EMBEDDED_FILES.iter().map(|(n, s)| (*n, *s)))
    }

    /// Load from extra (caller-supplied) TOML sources, merged on top of the
    /// embedded catalog. Later definitions with the same id override earlier.
    pub fn with_overrides(extra: &[(&str, &str)]) -> Self {
        let mut files: Vec<(String, String)> = EMBEDDED_FILES
            .iter()
            .map(|(n, s)| (n.to_string(), s.to_string()))
            .collect();
        for (n, s) in extra {
            files.push((n.to_string(), s.to_string()));
        }
        Self::from_sources(files.iter().map(|(n, s)| (n.as_str(), s.as_str())))
    }

    fn from_sources<'a>(sources: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        let mut defs: Vec<IssueDef> = Vec::new();
        let mut by_id: HashMap<u32, usize> = HashMap::new();
        for (name, text) in sources {
            let parsed: Defs = toml::from_str(text).unwrap_or_else(|e| {
                panic!("issue-defs/{name}: invalid catalog TOML: {e}");
            });
            for def in parsed.def {
                if let Some(&idx) = by_id.get(&def.id) {
                    defs[idx] = def; // override
                } else {
                    by_id.insert(def.id, defs.len());
                    defs.push(def);
                }
            }
        }
        Self { defs, by_id }
    }
}

impl Catalog for TomlCatalog {
    fn lookup(&self, id: u32) -> Option<IssueDef> {
        self.by_id.get(&id).map(|&i| self.defs[i].clone())
    }

    fn all(&self) -> Vec<IssueDef> {
        self.defs.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_loads_all_groups() {
        let c = TomlCatalog::embedded();
        let all = c.all();
        assert!(all.len() >= 20, "expected >= 20 defs, got {}", all.len());
        // known ids from each group
        for id in [2098441u32, 5244416, 5244672, 2098689] {
            assert!(c.lookup(id).is_some(), "missing def {id}");
        }
    }

    #[test]
    fn every_check_id_resolves_in_catalog() {
        let catalog = TomlCatalog::embedded();
        for check in crate::checks::all_checks() {
            assert!(
                catalog.lookup(check.issue_def_id()).is_some(),
                "passive check {} references unknown def {}",
                check.id(),
                check.issue_def_id()
            );
        }
        for check in crate::active_checks::all_active_checks() {
            assert!(
                catalog.lookup(check.issue_def_id()).is_some(),
                "active check {} references unknown def {}",
                check.id(),
                check.issue_def_id()
            );
        }
    }

    #[test]
    fn built_in_corpus_has_at_least_sixty_checks() {
        let passive = crate::checks::all_checks().len();
        let active = crate::active_checks::all_active_checks().len();
        assert_eq!(passive, 34);
        assert_eq!(active, 45);
        assert!(
            passive + active >= 60,
            "expected >= 60 built-in checks, got {passive} passive + {active} active"
        );
        assert_eq!(TomlCatalog::embedded().all().len(), 74);
    }

    #[test]
    fn overrides_keep_the_embedded_catalog() {
        let c = TomlCatalog::with_overrides(&[]);
        assert!(c.lookup(2097920).is_some(), "active defs survive");
        assert!(c.lookup(3146256).is_some(), "oast defs survive");
    }
}
