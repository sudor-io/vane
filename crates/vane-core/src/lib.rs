//! vane-core — pure domain types for Vane.
//!
//! Everything here is I/O-free and deterministic: HTTP message views,
//! scan configuration, the audit phase ladder, insertion points, findings,
//! and task models. Async and network concerns live in `vane-http`/`vane-audit`.

pub mod active;
pub mod check;
pub mod config;
pub mod derive;
pub mod hashes;
pub mod http;
pub mod insertion;
pub mod issue;
pub mod json_spans;
pub mod oast;
pub mod phase;
pub mod preset;
pub mod stored;
pub mod task;

pub use active::{ActiveCheck, ActiveCheckContext, AuditHttp};
pub use check::{Catalog, Check, CheckContext, IssueDef};
pub use config::{
    ApiConfig, ExecutionConfig, FailureBudgetConfig, InsertionPointConfig, OastConfig, ProxyConfig,
    RedirectPolicy, RewriteConfig, RewriteDirection, RewritePart, RewriteRule, ScanConfig,
    ScopeConfig, SelectionConfig, SessionConfig,
};
pub use derive::{derive_insertion_points, session_cookie_points};
pub use http::{
    HttpExchange, HttpHeader, ParsedRequest, ParsedResponse, Request, Response, ResponseMeta,
};
pub use insertion::{InsertionKind, InsertionPoint};
pub use issue::{
    Confidence, ConsolidationAction, Finding, FindingFingerprint, OastInteraction, Severity,
};
pub use oast::{Oast, OastPayload, OastSpec};
pub use phase::Phase;
pub use preset::{
    resolve_preset, Preset, PresetMetadata, PresetRegistry, PresetSource, ResolvedPreset,
};
pub use stored::{StoredProbe, StoredRegistry};
pub use task::{AuditItem, AuditTask, CheckScope, TaskId, WorkUnit};
