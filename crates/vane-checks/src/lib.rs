//! vane-checks — the check corpus.
//!
//! Catalog: `issue-defs/*.toml` at the repo root, embedded at compile time
//! and parsed into the [`Catalog`]. Checks are pure observers over an
//! exchange (Phase 1: passive, `CheckScope::Request`).

pub mod active_checks;
pub mod active_extra;
pub mod blind_checks;
pub mod catalog;
pub mod checks;
pub mod helpers;
pub mod injection;
pub mod passive_extra;
pub mod reflection;
pub mod smuggling;

pub use catalog::TomlCatalog;
