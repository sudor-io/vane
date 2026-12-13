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

impl TomlCatalog {
    /// Load from embedded repo catalog files.
    pub fn embedded() -> Self {
        const FILES: &[(&str, &str)] = &[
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
        ];
        Self::from_sources(FILES.iter().map(|(n, s)| (*n, *s)))
    }

    /// Load from extra (caller-supplied) TOML sources, merged on top of the
    /// embedded catalog. Later definitions with the same id override earlier.
    pub fn with_overrides(extra: &[(&str, &str)]) -> Self {
        let mut files: Vec<(String, String)> = vec![
            (
                "headers.toml".into(),
                include_str!("../../../issue-defs/headers.toml").into(),
            ),
            (
                "cookies.toml".into(),
                include_str!("../../../issue-defs/cookies.toml").into(),
            ),
            (
                "creds.toml".into(),
                include_str!("../../../issue-defs/creds.toml").into(),
            ),
            (
                "cors.toml".into(),
                include_str!("../../../issue-defs/cors.toml").into(),
            ),
        ];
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
        for check in crate::checks::all_checks() {
            let def = TomlCatalog::embedded().lookup(check.issue_def_id());
            assert!(
                def.is_some(),
                "check {} references unknown def {}",
                check.id(),
                check.issue_def_id()
            );
        }
    }
}
