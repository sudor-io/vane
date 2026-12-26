//! vane-checks — the check corpus.
//!
//! Catalog: `issue-defs/*.toml` at the repo root, embedded at compile time
//! and parsed into the [`Catalog`]. Checks are pure observers over an
//! exchange (passive checks, `CheckScope::Request`).

pub mod active_checks;
pub mod active_extra;
pub mod active_jwt;
pub mod active_logic;
pub mod active_more;
pub mod blind_checks;
pub mod catalog;
pub mod checks;
pub mod diff;
pub mod helpers;
pub mod injection;
pub mod passive_extra;
pub mod passive_more;
pub mod reflection;
pub mod smuggling;
pub mod timing;

pub use catalog::TomlCatalog;
