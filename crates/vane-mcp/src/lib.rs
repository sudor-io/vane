//! vane-mcp — Model Context Protocol server adapter over the engine library.
//!
//! The server exposes the engine as agent-callable tools: background scan
//! tasks (start/list/inspect/stop), finding queries, declarative DSL check
//! validation and execution, and an OAST payload/interaction control plane.
//! It is a thin adapter — all scanning, DSL compilation, OAST minting, and
//! phase gating delegate to `vane-audit`/`vane-dsl`/`vane-oast`.
//!
//! Run over stdio with `vane mcp`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use vane_checks::TomlCatalog;
use vane_core::active::ActiveCheck;
use vane_core::check::Catalog;
use vane_core::oast::{Oast, OastSpec};
use vane_core::preset::{resolve_preset, PresetRegistry};
use vane_core::{ScanConfig, Severity};
use vane_oast::OastServer;

// ------------------------------------------------------------------ outputs

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Running,
    Cancelling,
    Completed,
    Cancelled,
    Failed,
}

impl TaskStatus {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "running" => Some(Self::Running),
            "cancelling" => Some(Self::Cancelling),
            "completed" => Some(Self::Completed),
            "cancelled" => Some(Self::Cancelled),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Summary of one compiled declarative check.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CheckSummary {
    pub id: String,
    pub issue_def_id: u32,
    pub issue_name: String,
    pub phase: String,
    pub uses_oast: bool,
}

/// One OAST callback observed by the MCP server's shared listener underlying a
/// minted payload.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct OastInteractionRow {
    pub payload_id: String,
    pub protocol: String,
    pub remote: String,
    pub detail: String,
}

/// One finding row returned by finding queries.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct FindingRow {
    pub issue_def_id: u32,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub parameter: Option<String>,
    pub detail: String,
    pub remediation: String,
    pub cwe: Vec<String>,
    pub evidence_count: usize,
    pub oast_count: usize,
    pub oast: Vec<OastInteractionRow>,
}

impl FindingRow {
    fn from_finding(f: &vane_core::issue::Finding) -> Self {
        Self {
            issue_def_id: f.issue_def_id,
            name: f.name.clone(),
            severity: f.severity.as_str().to_string(),
            confidence: format!("{:?}", f.confidence).to_lowercase(),
            url: f.url.to_string(),
            parameter: f.parameter.clone(),
            detail: f.detail.clone(),
            remediation: f.remediation.clone(),
            cwe: f.cwe.iter().cloned().collect(),
            evidence_count: f.evidence.len(),
            oast_count: f.oast.len(),
            oast: f
                .oast
                .iter()
                .map(|i| OastInteractionRow {
                    payload_id: i.payload_id.clone(),
                    protocol: i.protocol.clone(),
                    remote: i.remote.clone(),
                    detail: i.detail.clone(),
                })
                .collect(),
        }
    }
}

/// Compact task view returned by start/stop and list operations.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct TaskView {
    pub task_id: u64,
    pub target: String,
    pub status: TaskStatus,
    pub preset: Option<String>,
    pub checks: Vec<CheckSummary>,
    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub pages: usize,
    pub findings_count: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct TaskDetail {
    pub task: TaskView,
    pub progress: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ListTasksOutput {
    pub count: usize,
    pub tasks: Vec<TaskView>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct QueryFindingsOutput {
    pub task_id: u64,
    pub target: String,
    pub status: TaskStatus,
    /// Findings on the task before filters were applied.
    pub total: usize,
    /// Findings matching all supplied filters.
    pub count: usize,
    pub findings: Vec<FindingRow>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ValidateDslOutput {
    pub count: usize,
    pub checks: Vec<CheckSummary>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct OastPayloadView {
    pub id: String,
    pub domain: String,
    pub url: String,
    pub authority: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct MintOastOutput {
    pub zone: String,
    pub dns_addr: String,
    pub http_addr: String,
    pub count: usize,
    pub payloads: Vec<OastPayloadView>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ListOastInteractionsOutput {
    pub active: bool,
    pub zone: Option<String>,
    pub dns_addr: Option<String>,
    pub http_addr: Option<String>,
    pub count: usize,
    pub interactions: Vec<OastInteractionRow>,
}

/// One built-in named preset advertised to agents.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PresetView {
    pub id: String,
    pub name: String,
    pub uuid: String,
    pub description: String,
    pub featured: bool,
    pub default: bool,
    pub order: i32,
    pub tags: Vec<String>,
    pub phases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ListPresetsOutput {
    pub count: usize,
    pub presets: Vec<PresetView>,
}

// ------------------------------------------------------------------ inputs

#[derive(Debug, Deserialize, JsonSchema)]
pub struct StartScanArgs {
    /// Target start URL (http/https).
    pub url: String,
    /// Optional built-in preset id (see `list_presets`) or a TOML path.
    /// Defaults to the server's `--preset` or the registry default.
    pub preset: Option<String>,
    /// Optional YAML check files/directories added to the active corpus.
    #[serde(default)]
    pub checks: Vec<String>,
    /// Override OAST listener enablement for this scan.
    pub oast_enabled: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunDslChecksArgs {
    /// Target start URL (http/https).
    pub url: String,
    /// Inline YAML check definition(s) (single or multi-document).
    pub yaml: Option<String>,
    /// YAML check files/directories (optional when `yaml` is supplied).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Optional built-in preset id (see `list_presets`) or a TOML path.
    pub preset: Option<String>,
    /// Override OAST listener enablement for this scan.
    pub oast_enabled: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ValidateDslChecksArgs {
    /// Inline YAML check definition(s) (single or multi-document).
    pub yaml: Option<String>,
    /// YAML check files/directories.
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListTasksArgs {
    /// Optional status filter: running|cancelling|completed|cancelled|failed.
    pub status: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TaskIdArgs {
    pub task_id: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryFindingsArgs {
    /// Task to query. When omitted, the most recently completed task is used.
    pub task_id: Option<u64>,
    /// Minimum/exact severity filter: high|medium|low|info|false_positive.
    pub severity: Option<String>,
    /// Confidence filter: tentative|firm|certain.
    pub confidence: Option<String>,
    /// Exact catalog issue definition id.
    pub issue_def_id: Option<u32>,
    /// Case-insensitive substring match on the finding URL.
    pub url_contains: Option<String>,
    /// Case-insensitive exact match on the finding parameter.
    pub parameter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MintOastArgs {
    /// How many payloads to mint (1..=32, default 1).
    pub count: Option<u32>,
    /// Label stored with each payload in the OAST spec metadata.
    pub label: Option<String>,
}

// ------------------------------------------------------------------ state

struct TaskRecord {
    id: u64,
    target: String,
    status: TaskStatus,
    preset: Option<String>,
    checks: Vec<CheckSummary>,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    pages: usize,
    findings: Vec<FindingRow>,
    error: Option<String>,
    progress: Vec<String>,
    cancel: CancellationToken,
}

impl TaskRecord {
    fn view(&self) -> TaskView {
        TaskView {
            task_id: self.id,
            target: self.target.clone(),
            status: self.status,
            preset: self.preset.clone(),
            checks: self.checks.clone(),
            started_at_ms: self.started_at_ms,
            finished_at_ms: self.finished_at_ms,
            pages: self.pages,
            findings_count: self.findings.len(),
            error: self.error.clone(),
        }
    }
}

struct State {
    tasks: Mutex<Vec<TaskRecord>>,
    next_id: AtomicU64,
    oast: AsyncMutex<Option<OastServer>>,
    default_config: ScanConfig,
    default_preset: Option<String>,
}

impl State {
    fn lock_tasks(&self) -> std::sync::MutexGuard<'_, Vec<TaskRecord>> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push_progress(&self, id: u64, msg: String) {
        let mut tasks = self.lock_tasks();
        if let Some(task) = tasks.iter_mut().find(|t| t.id == id) {
            if task.progress.len() >= 200 {
                task.progress.remove(0);
            }
            task.progress.push(msg);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn check_summary(check: &vane_dsl::DslCheck, catalog: &TomlCatalog) -> CheckSummary {
    let def = catalog.lookup(check.definition_id());
    CheckSummary {
        id: check.check_id().to_string(),
        issue_def_id: check.definition_id(),
        issue_name: def
            .map(|d| d.name)
            .unwrap_or_else(|| format!("unknown #{}", check.definition_id())),
        phase: check.phase().label().to_string(),
        uses_oast: check.uses_oast(),
    }
}

fn load_requested_checks(
    yaml: Option<&str>,
    paths: &[String],
) -> Result<Vec<vane_dsl::DslCheck>, String> {
    let mut checks = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(text) = yaml.map(str::trim).filter(|s| !s.is_empty()) {
        let loaded = vane_dsl::load_checks(text).map_err(|e| format!("{e:#}"))?;
        for check in loaded {
            if !seen.insert(check.check_id().to_string()) {
                return Err(format!("duplicate DSL check id '{}'", check.check_id()));
            }
            checks.push(check);
        }
    }
    if !paths.is_empty() {
        let loaded = vane_dsl::load_checks_paths(paths).map_err(|e| format!("{e:#}"))?;
        for check in loaded {
            if !seen.insert(check.check_id().to_string()) {
                return Err(format!("duplicate DSL check id '{}'", check.check_id()));
            }
            checks.push(check);
        }
    }
    if checks.is_empty() {
        return Err("provide inline `yaml` and/or `paths` with at least one check".into());
    }
    let catalog = TomlCatalog::embedded();
    for check in &checks {
        if catalog.lookup(check.definition_id()).is_none() {
            return Err(format!(
                "declarative check '{}' references unknown issue_def_id {}",
                check.check_id(),
                check.definition_id()
            ));
        }
    }
    Ok(checks)
}

// ------------------------------------------------------------------ server

/// The vane MCP server handler. Cheap to clone (shared state via `Arc`).
#[derive(Clone)]
pub struct VaneMcp {
    state: Arc<State>,
    tool_router: ToolRouter<Self>,
}

impl Default for VaneMcp {
    fn default() -> Self {
        Self::new()
    }
}

impl VaneMcp {
    /// Build a server using the registry default preset (light).
    pub fn new() -> Self {
        let resolved = resolve_preset(None).expect("built-in default preset is valid");
        let label = resolved.label();
        Self::with_config(resolved.config, Some(label))
    }

    /// Build a server with an explicit default scan config and preset label.
    pub fn with_config(default_config: ScanConfig, default_preset: Option<String>) -> Self {
        Self {
            state: Arc::new(State {
                tasks: Mutex::new(Vec::new()),
                next_id: AtomicU64::new(1),
                oast: AsyncMutex::new(None),
                default_config,
                default_preset,
            }),
            tool_router: Self::tool_router(),
        }
    }

    /// Build a server whose default scan config comes from a preset spec:
    /// built-in id, TOML path, or `None` for the registry default. Invalid or
    /// unreadable presets fail at startup.
    pub fn from_preset(spec: Option<&str>) -> anyhow::Result<Self> {
        let resolved = resolve_preset(spec)?;
        let label = resolved.label();
        Ok(Self::with_config(resolved.config, Some(label)))
    }

    /// Serve MCP over stdio until the client disconnects or the transport
    /// closes.
    pub async fn serve_stdio(self) -> anyhow::Result<()> {
        let transport = rmcp::transport::stdio();
        let service = self.serve(transport).await?;
        service.waiting().await?;
        Ok(())
    }

    fn resolve_config(&self, preset: Option<&str>) -> Result<(ScanConfig, Option<String>), String> {
        match preset {
            Some(spec) => {
                let resolved = resolve_preset(Some(spec)).map_err(|e| format!("{e:#}"))?;
                let label = resolved.label();
                Ok((resolved.config, Some(label)))
            }
            None => Ok((
                self.state.default_config.clone(),
                self.state.default_preset.clone(),
            )),
        }
    }

    fn spawn_scan(
        &self,
        target: url::Url,
        mut config: ScanConfig,
        checks: Vec<vane_dsl::DslCheck>,
        preset_label: Option<String>,
        oast_enabled: Option<bool>,
    ) -> Result<TaskView, String> {
        if let Some(enabled) = oast_enabled {
            config.oast.enabled = enabled;
        }
        let catalog = TomlCatalog::embedded();
        let summaries: Vec<CheckSummary> =
            checks.iter().map(|c| check_summary(c, &catalog)).collect();

        let id = self.state.next_id.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let record = TaskRecord {
            id,
            target: target.to_string(),
            status: TaskStatus::Running,
            preset: preset_label,
            checks: summaries,
            started_at_ms: now_ms(),
            finished_at_ms: None,
            pages: 0,
            findings: Vec::new(),
            error: None,
            progress: Vec::new(),
            cancel: cancel.clone(),
        };
        let view = record.view();
        self.state.lock_tasks().push(record);

        let extra: Vec<Box<dyn ActiveCheck>> = checks
            .into_iter()
            .map(|c| Box::new(c) as Box<dyn ActiveCheck>)
            .collect();
        let state_bg = Arc::clone(&self.state);
        // The audit run's future is intentionally `!Send` (it carries an
        // optional `&Store` for resumable scans), so each task gets a
        // dedicated thread driving a current-thread Tokio runtime. The MCP
        // server itself stays responsive on its own runtime.
        let spawn_result = std::thread::Builder::new()
            .name(format!("vane-scan-{id}"))
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let mut tasks = state_bg.lock_tasks();
                        if let Some(task) = tasks.iter_mut().find(|t| t.id == id) {
                            task.status = TaskStatus::Failed;
                            task.error = Some(format!("building scan runtime: {err}"));
                            task.finished_at_ms = Some(now_ms());
                        }
                        return;
                    }
                };
                let progress_state = Arc::clone(&state_bg);
                let on_progress = move |msg: String| {
                    progress_state.push_progress(id, msg);
                };
                let result = rt.block_on(vane_audit::run_scan_with_checks(
                    target,
                    config,
                    cancel.clone(),
                    on_progress,
                    extra,
                ));
                let cancelled = cancel.is_cancelled();
                let mut tasks = state_bg.lock_tasks();
                if let Some(task) = tasks.iter_mut().find(|t| t.id == id) {
                    task.finished_at_ms = Some(now_ms());
                    match result {
                        Ok(output) => {
                            task.pages = output.sitemap.pages.len();
                            task.findings = output
                                .findings
                                .iter()
                                .map(FindingRow::from_finding)
                                .collect();
                            if cancelled {
                                task.status = TaskStatus::Cancelled;
                            } else {
                                task.status = TaskStatus::Completed;
                            }
                        }
                        Err(err) => {
                            if cancelled {
                                task.status = TaskStatus::Cancelled;
                            } else {
                                task.status = TaskStatus::Failed;
                                task.error = Some(format!("{err:#}"));
                            }
                        }
                    }
                }
            });
        if let Err(err) = spawn_result {
            let mut tasks = self.state.lock_tasks();
            if let Some(task) = tasks.iter_mut().find(|t| t.id == id) {
                task.status = TaskStatus::Failed;
                task.error = Some(format!("spawning scan thread: {err}"));
                task.finished_at_ms = Some(now_ms());
            }
        }
        Ok(view)
    }

    async fn ensure_oast(&self) -> Result<OastServer, String> {
        let mut guard = self.state.oast.lock().await;
        if guard.is_none() {
            // The shared listener honors the server default preset's `[oast]`
            // settings (zone, advertised host, bind addresses, wait window).
            let cfg = self.state.default_config.oast.clone();
            let server = OastServer::start(&cfg)
                .await
                .map_err(|e| format!("starting OAST listener: {e:#}"))?;
            *guard = Some(server);
        }
        guard
            .as_ref()
            .map(Clone::clone)
            .ok_or_else(|| "OAST listener was not initialized".to_string())
    }
}

#[tool_router]
impl VaneMcp {
    /// List built-in named presets with metadata and enabled phases.
    #[tool(
        name = "list_presets",
        description = "List the built-in named scan presets with id, name, UUID, description, display order, tags, featured/default flags, and enabled phases. Pass a preset id (or a TOML path) as `preset` to start_scan or run_dsl_checks."
    )]
    async fn list_presets(&self) -> Result<Json<ListPresetsOutput>, String> {
        let registry = PresetRegistry::embedded();
        let presets: Vec<PresetView> = registry
            .list()
            .iter()
            .map(|preset| {
                let m = preset.metadata();
                PresetView {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    uuid: m.uuid.clone(),
                    description: m.description.clone(),
                    featured: m.featured,
                    default: m.default,
                    order: m.order,
                    tags: m.tags.clone(),
                    phases: preset
                        .enabled_phases()
                        .iter()
                        .map(|p| p.label().to_string())
                        .collect(),
                }
            })
            .collect();
        Ok(Json(ListPresetsOutput {
            count: presets.len(),
            presets,
        }))
    }

    /// Start an asynchronous scan task and return immediately with its task id.
    #[tool(
        name = "start_scan",
        description = "Start a background scan task (crawl + passive/active audit) against a URL. Optionally select a built-in preset id or TOML path, extra YAML checks, and override OAST enablement. Returns the task id; poll get_task for status and findings."
    )]
    async fn start_scan(
        &self,
        Parameters(args): Parameters<StartScanArgs>,
    ) -> Result<Json<TaskView>, String> {
        let target: url::Url = args.url.parse().map_err(|e| format!("invalid url: {e}"))?;
        let (config, preset_label) = self.resolve_config(args.preset.as_deref())?;
        let checks = if args.checks.is_empty() {
            Vec::new()
        } else {
            load_requested_checks(None, &args.checks)?
        };
        let view = self.spawn_scan(target, config, checks, preset_label, args.oast_enabled)?;
        Ok(Json(view))
    }

    /// Validate and run inline/path DSL checks against a target as a task.
    #[tool(
        name = "run_dsl_checks",
        description = "Compile inline YAML checks and/or YAML paths, validate their catalog references, and start a background scan task with those checks appended to the active corpus. Optionally select a built-in preset id or TOML path. Returns the task id."
    )]
    async fn run_dsl_checks(
        &self,
        Parameters(args): Parameters<RunDslChecksArgs>,
    ) -> Result<Json<TaskView>, String> {
        let target: url::Url = args.url.parse().map_err(|e| format!("invalid url: {e}"))?;
        let (config, preset_label) = self.resolve_config(args.preset.as_deref())?;
        let checks = load_requested_checks(args.yaml.as_deref(), &args.paths)?;
        let view = self.spawn_scan(target, config, checks, preset_label, args.oast_enabled)?;
        Ok(Json(view))
    }

    /// Validate DSL YAML and paths without running a scan.
    #[tool(
        name = "validate_dsl_checks",
        description = "Parse and validate declarative YAML checks from inline YAML and/or files/directories. Reports each check's id, catalog issue definition, phase, and OAST requirement, or a precise validation error."
    )]
    async fn validate_dsl_checks(
        &self,
        Parameters(args): Parameters<ValidateDslChecksArgs>,
    ) -> Result<Json<ValidateDslOutput>, String> {
        let checks = load_requested_checks(args.yaml.as_deref(), &args.paths)?;
        let catalog = TomlCatalog::embedded();
        let summaries: Vec<CheckSummary> =
            checks.iter().map(|c| check_summary(c, &catalog)).collect();
        Ok(Json(ValidateDslOutput {
            count: summaries.len(),
            checks: summaries,
        }))
    }

    /// List scan tasks, optionally filtered by status.
    #[tool(
        name = "list_tasks",
        description = "List scan tasks managed by this MCP session. Optionally filter by status (running, cancelling, completed, cancelled, failed)."
    )]
    async fn list_tasks(
        &self,
        Parameters(args): Parameters<ListTasksArgs>,
    ) -> Result<Json<ListTasksOutput>, String> {
        let status_filter = match args.status.as_deref() {
            Some(raw) => Some(
                TaskStatus::parse(raw)
                    .ok_or_else(|| format!("invalid status '{raw}' (expected running|cancelling|completed|cancelled|failed)"))?,
            ),
            None => None,
        };
        let tasks: Vec<TaskView> = self
            .state
            .lock_tasks()
            .iter()
            .filter(|t| status_filter.is_none_or(|want| t.status == want))
            .map(TaskRecord::view)
            .collect();
        Ok(Json(ListTasksOutput {
            count: tasks.len(),
            tasks,
        }))
    }

    /// Inspect one task including its recent progress lines.
    #[tool(
        name = "get_task",
        description = "Return one scan task's status, counters, error, and recent progress messages."
    )]
    async fn get_task(
        &self,
        Parameters(args): Parameters<TaskIdArgs>,
    ) -> Result<Json<TaskDetail>, String> {
        let tasks = self.state.lock_tasks();
        let task = tasks
            .iter()
            .find(|t| t.id == args.task_id)
            .ok_or_else(|| format!("unknown task_id {}", args.task_id))?;
        Ok(Json(TaskDetail {
            task: task.view(),
            progress: task.progress.clone(),
        }))
    }

    /// Request cancellation of a running task (idempotent for finished tasks).
    #[tool(
        name = "stop_task",
        description = "Request cancellation of a scan task. Running tasks move to cancelling and then cancelled; stopping an already finished task returns its current state."
    )]
    async fn stop_task(
        &self,
        Parameters(args): Parameters<TaskIdArgs>,
    ) -> Result<Json<TaskView>, String> {
        let mut tasks = self.state.lock_tasks();
        let task = tasks
            .iter_mut()
            .find(|t| t.id == args.task_id)
            .ok_or_else(|| format!("unknown task_id {}", args.task_id))?;
        if task.status == TaskStatus::Running {
            task.status = TaskStatus::Cancelling;
            task.cancel.cancel();
        }
        Ok(Json(task.view()))
    }

    /// Query findings from a completed (or running) task with filters.
    #[tool(
        name = "query_findings",
        description = "Query findings for a scan task, optionally filtering by severity, confidence, issue definition id, URL substring, and parameter. When task_id is omitted, the most recently completed task is used. Findings become available when the task finishes."
    )]
    async fn query_findings(
        &self,
        Parameters(args): Parameters<QueryFindingsArgs>,
    ) -> Result<Json<QueryFindingsOutput>, String> {
        let severity_filter = match args.severity.as_deref() {
            Some(raw) => Some(Severity::parse(raw).ok_or_else(|| {
                format!("invalid severity '{raw}' (expected high|medium|low|info|false_positive)")
            })?),
            None => None,
        };
        let confidence_filter = match args.confidence.as_deref() {
            Some(raw) => {
                let norm = raw.trim().to_ascii_lowercase();
                if !matches!(norm.as_str(), "tentative" | "firm" | "certain") {
                    return Err(format!(
                        "invalid confidence '{raw}' (expected tentative|firm|certain)"
                    ));
                }
                Some(norm)
            }
            None => None,
        };
        let url_needle = args.url_contains.as_deref().map(str::to_ascii_lowercase);
        let parameter_want = args.parameter.as_deref().map(str::to_ascii_lowercase);

        let tasks = self.state.lock_tasks();
        let task = match args.task_id {
            Some(id) => tasks
                .iter()
                .find(|t| t.id == id)
                .ok_or_else(|| format!("unknown task_id {id}"))?,
            None => tasks
                .iter()
                .rev()
                .find(|t| t.status == TaskStatus::Completed)
                .ok_or_else(|| {
                    "no completed tasks; supply task_id or wait for a scan to finish".to_string()
                })?,
        };
        let findings: Vec<FindingRow> = task
            .findings
            .iter()
            .filter(|f| severity_filter.is_none_or(|sev| f.severity == sev.as_str()))
            .filter(|f| {
                confidence_filter
                    .as_deref()
                    .is_none_or(|want| f.confidence == want)
            })
            .filter(|f| args.issue_def_id.is_none_or(|id| f.issue_def_id == id))
            .filter(|f| {
                url_needle
                    .as_deref()
                    .is_none_or(|needle| f.url.to_ascii_lowercase().contains(needle))
            })
            .filter(|f| {
                parameter_want.as_deref().is_none_or(|want| {
                    f.parameter
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(want))
                })
            })
            .cloned()
            .collect();
        Ok(Json(QueryFindingsOutput {
            task_id: task.id,
            target: task.target.clone(),
            status: task.status,
            total: task.findings.len(),
            count: findings.len(),
            findings,
        }))
    }

    /// Mint OAST callback payloads from the server's shared listener.
    #[tool(
        name = "mint_oast_payload",
        description = "Mint one or more unique out-of-band callback payloads (HTTP URL, DNS domain, authority) from the server's OAST listener. The listener starts on first use; use list_oast_interactions to read callbacks."
    )]
    async fn mint_oast_payload(
        &self,
        Parameters(args): Parameters<MintOastArgs>,
    ) -> Result<Json<MintOastOutput>, String> {
        let count = args.count.unwrap_or(1);
        if !(1..=32).contains(&count) {
            return Err("count must be between 1 and 32".into());
        }
        let label = args
            .label
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "mcp".to_string());
        let server = self.ensure_oast().await?;
        let mut payloads = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let spec = OastSpec {
                issue_def_id: 3146256,
                url: label.clone(),
                parameter: Some(label.clone()),
                detail: format!("MCP-minted OAST payload ({label})"),
            };
            let payload = server.mint(spec);
            payloads.push(OastPayloadView {
                id: payload.id,
                domain: payload.domain,
                url: payload.url,
                authority: payload.authority,
            });
        }
        Ok(Json(MintOastOutput {
            zone: server.zone().to_string(),
            dns_addr: server.dns_addr().to_string(),
            http_addr: server.http_addr().to_string(),
            count: payloads.len(),
            payloads,
        }))
    }

    /// Read interactions seen by the server's shared OAST listener.
    #[tool(
        name = "list_oast_interactions",
        description = "List all out-of-band callbacks seen so far by the server's shared OAST listener, including payload id, protocol, remote address, and request detail."
    )]
    async fn list_oast_interactions(&self) -> Result<Json<ListOastInteractionsOutput>, String> {
        let guard = self.state.oast.lock().await;
        match guard.as_ref() {
            None => Ok(Json(ListOastInteractionsOutput {
                active: false,
                zone: None,
                dns_addr: None,
                http_addr: None,
                count: 0,
                interactions: Vec::new(),
            })),
            Some(server) => {
                let interactions: Vec<OastInteractionRow> = server
                    .interactions()
                    .into_iter()
                    .map(|i| OastInteractionRow {
                        payload_id: i.payload_id,
                        protocol: i.protocol,
                        remote: i.remote,
                        detail: i.detail,
                    })
                    .collect();
                Ok(Json(ListOastInteractionsOutput {
                    active: true,
                    zone: Some(server.zone().to_string()),
                    dns_addr: Some(server.dns_addr().to_string()),
                    http_addr: Some(server.http_addr().to_string()),
                    count: interactions.len(),
                    interactions,
                }))
            }
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VaneMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("vane", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "vane vulnerability-assessment engine control plane. Discover presets with list_presets, start async scan tasks with start_scan or run_dsl_checks, poll get_task/list_tasks, stop with stop_task, and query findings with query_findings. Validate declarative checks with validate_dsl_checks and mint/observe OAST callbacks with mint_oast_payload/list_oast_interactions.",
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_CHECK: &str = r#"
id: dsl.one
issue_def_id: 9000001
phase: A2
probes:
  - payload: "{marker}"
    match:
      body_contains_marker: true
"#;

    #[test]
    fn task_status_parse_accepts_all_states() {
        for (raw, want) in [
            ("running", TaskStatus::Running),
            ("CANCELLING", TaskStatus::Cancelling),
            ("completed", TaskStatus::Completed),
            ("cancelled", TaskStatus::Cancelled),
            ("failed", TaskStatus::Failed),
        ] {
            assert_eq!(TaskStatus::parse(raw), Some(want));
        }
        assert_eq!(TaskStatus::parse("paused"), None);
    }

    #[test]
    fn inline_checks_parse_and_validate_against_catalog() {
        let checks = load_requested_checks(Some(ONE_CHECK), &[]).unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].check_id(), "dsl.one");
        assert_eq!(checks[0].definition_id(), 9000001);
        assert!(!checks[0].uses_oast());
    }

    #[test]
    fn duplicate_inline_ids_and_empty_input_are_rejected() {
        let duplicated = format!("{ONE_CHECK}\n---\n{ONE_CHECK}");
        let err = load_requested_checks(Some(&duplicated), &[]).unwrap_err();
        assert!(err.contains("duplicate DSL check id 'dsl.one'"), "{err}");

        let err = load_requested_checks(None, &[]).unwrap_err();
        assert!(err.contains("at least one check"), "{err}");
    }
}
