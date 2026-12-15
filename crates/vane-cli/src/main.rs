//! vane — VA engine CLI.
//!
//! Phase 0 surface: `vane send` (one request through the scoped stack,
//! printed with timings) and scaffolds for `scan`/`phases` that document
//! where Phase 1–2 land.

use anyhow::{Context, Result};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use std::time::Instant;
use vane_core::config::ScanConfig;
use vane_core::http::{Request, Response};
use vane_core::{Catalog, Phase, RedirectPolicy, Severity};
use vane_http::{HttpStack, SendPolicy};

#[derive(Parser)]
#[command(
    name = "vane",
    version,
    about = "vane — vulnerability assessment engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Send one raw HTTP request file through the scoped HTTP stack.
    Send {
        /// Path to a raw HTTP request (like Burp's Repeater input).
        /// The destination is taken from the absolute URL, or --url.
        file: String,
        /// Override the destination URL (scheme://host[:port]).
        #[arg(long)]
        url: Option<String>,
        /// Disable redirect following for this send.
        #[arg(long)]
        no_redirect: bool,
    },
    /// Show which audit phases a preset activates (tier-ladder introspection).
    Phases {
        /// Built-in preset id or a TOML path (defaults to the registry default).
        preset: Option<String>,
    },
    /// List the built-in named presets (metadata, flags, order, tags, phases).
    Presets {
        /// Emit machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Scan a URL: crawl + passive/active checks → HTML, JSON, and SARIF reports.
    Scan {
        /// Start URL.
        url: String,
        /// Built-in preset id or a TOML path.
        #[arg(long)]
        preset: Option<String>,
        /// Report output base path (writes <base>.html and <base>.json).
        #[arg(long, default_value = "vane-report")]
        out: String,
        /// SQLite store path: persist this run and report the delta against
        /// the target's previous run.
        #[arg(long)]
        store: Option<String>,
        /// Resume the target's unfinished run from stored checkpoints
        /// (requires --store).
        #[arg(long)]
        resume: bool,
        /// Exit with code 2 if any finding is at or above this severity
        /// (high|medium|low|info).
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<String>,
        /// YAML file or directory of declarative checks to add to the
        /// built-in active corpus (repeatable).
        #[arg(long = "checks", value_name = "PATH")]
        checks: Vec<String>,
    },
    /// Run the Model Context Protocol server over stdio (agent control plane).
    Mcp {
        /// Default built-in preset id or TOML path when a tool call does not
        /// supply one.
        #[arg(long)]
        preset: Option<String>,
    },
}

fn parse_raw_request(raw: &str, url_override: Option<&str>) -> Result<Request> {
    let url = match url_override {
        Some(u) => u.parse()?,
        None => {
            // Derive from the Host header + request target; plain http for now
            // (TLS arrives with rustls in Phase 1).
            let first_line = raw.lines().next().context("empty request file")?;
            let target = first_line
                .split(' ')
                .nth(1)
                .context("request line has no target")?;
            let host = raw
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .map(|(n, v)| (n.trim().eq_ignore_ascii_case("host"), v.trim()))
                })
                .filter(|(is_host, _)| *is_host)
                .map(|(_, v)| v.to_string())
                .context("no --url given and request has no Host header")?;
            format!(
                "http://{}{}",
                host,
                if target.starts_with('/') { target } else { "/" }
            )
            .parse()?
        }
    };
    // Normalize line endings and ensure the request ends with a blank line.
    let mut normalized = raw.replace("\r\n", "\n").replace('\n', "\r\n");
    if !normalized.ends_with("\r\n\r\n") {
        if normalized.ends_with("\r\n") {
            normalized.push_str("\r\n");
        } else {
            normalized.push_str("\r\n\r\n");
        }
    }
    Ok(Request::from_raw(url, Bytes::from(normalized.into_bytes())))
}

fn print_response(resp: &Response) {
    let parsed = resp.parsed();
    println!("{} {}", parsed.status, parsed.reason);
    for h in &parsed.headers {
        println!("{}: {}", h.name, h.value);
    }
    println!();
    let body = resp.body();
    let preview = String::from_utf8_lossy(&body[..body.len().min(2048)]);
    print!("{}", preview);
    if body.len() > 2048 {
        println!("\n… [{} bytes total]", body.len());
    }
}

fn print_presets_table(presets: &[vane_core::Preset]) {
    let header = [
        "ID",
        "NAME",
        "FLAGS",
        "ORDER",
        "TAGS",
        "UUID",
        "DESCRIPTION",
    ];
    let rows: Vec<[String; 7]> = presets
        .iter()
        .map(|preset| {
            let m = preset.metadata();
            let flags = match (m.default, m.featured) {
                (true, true) => "default,featured".to_string(),
                (true, false) => "default".to_string(),
                (false, true) => "featured".to_string(),
                (false, false) => "-".to_string(),
            };
            let tags = if m.tags.is_empty() {
                "-".to_string()
            } else {
                m.tags.join(",")
            };
            [
                m.id.clone(),
                m.name.clone(),
                flags,
                m.order.to_string(),
                tags,
                m.uuid.clone(),
                m.description.clone(),
            ]
        })
        .collect();
    let mut widths = [0usize; 7];
    for (i, cell) in header.iter().enumerate() {
        widths[i] = cell.len();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }
    let print_row = |cells: &[&str]| {
        let line: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:<width$}", c, width = widths[i]))
            .collect();
        println!("{}", line.join("  ").trim_end());
    };
    print_row(&header);
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep.join("  "));
    for row in &rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        print_row(&cells);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Send {
            file,
            url,
            no_redirect,
        } => {
            let raw = std::fs::read_to_string(&file).with_context(|| format!("reading {file}"))?;
            let request = parse_raw_request(&raw, url.as_deref())?;
            println!("▶ {} {}", request.parsed().method, request.url);
            let mut cfg = ScanConfig::default();
            cfg.execution.max_requests_per_second = None; // one-shot, no throttle
            if no_redirect {
                cfg.execution.redirect = RedirectPolicy::Never;
            }
            let stack = HttpStack::new(&cfg);
            let policy = SendPolicy::from_config(&cfg);
            let started = Instant::now();
            let resp = stack.send(request, &policy).await?;
            let total = started.elapsed();
            print_response(&resp);
            eprintln!(
                "— status {} | server {} | total {:?}",
                resp.status(),
                resp.meta
                    .elapsed
                    .map(|d| format!("{d:?}"))
                    .unwrap_or_else(|| "n/a".into()),
                total
            );
            Ok(())
        }
        Commands::Phases { preset } => {
            let resolved = vane_core::preset::resolve_preset(preset.as_deref())?;
            let label = resolved.label();
            let cfg = resolved.config;
            println!("preset: {label}");
            println!("selection: {:?}", {
                let s = &cfg.selection;
                (
                    s.passive,
                    s.light_active,
                    s.medium_active,
                    s.intrusive_active,
                )
            });
            println!(
                "oast: enabled={} zone={} advertised={:?}",
                cfg.oast.enabled, cfg.oast.zone, cfg.oast.advertised_host
            );
            println!(
                "session: enabled={} login={:?}",
                cfg.session.enabled, cfg.session.login_url
            );
            println!("active phases:");
            for phase in Phase::enabled_phases(&cfg) {
                println!(
                    "  {}  code={}  {}",
                    phase.label(),
                    phase.code(),
                    if phase.is_passive() {
                        "passive"
                    } else {
                        "active"
                    }
                );
            }
            Ok(())
        }
        Commands::Presets { json } => {
            let registry = vane_core::preset::PresetRegistry::embedded();
            if json {
                let presets: Vec<serde_json::Value> = registry
                    .list()
                    .iter()
                    .map(|preset| {
                        let m = preset.metadata();
                        let phases: Vec<&str> =
                            preset.enabled_phases().iter().map(|p| p.label()).collect();
                        serde_json::json!({
                            "id": &m.id,
                            "name": &m.name,
                            "uuid": &m.uuid,
                            "description": &m.description,
                            "featured": m.featured,
                            "default": m.default,
                            "order": m.order,
                            "tags": &m.tags,
                            "phases": phases,
                        })
                    })
                    .collect();
                let output = serde_json::json!({
                    "count": presets.len(),
                    "presets": presets,
                });
                println!("{}", serde_json::to_string_pretty(&output).unwrap());
            } else {
                print_presets_table(registry.list());
            }
            Ok(())
        }
        Commands::Scan {
            url,
            preset,
            out,
            store,
            resume,
            fail_on,
            checks,
        } => {
            let fail_threshold = match fail_on.as_deref() {
                Some(raw) => Some(Severity::parse(raw).ok_or_else(|| {
                    anyhow::anyhow!(
                        "invalid severity for --fail-on: '{raw}' (expected high|medium|low|info)"
                    )
                })?),
                None => None,
            };
            let extra_checks: Vec<Box<dyn vane_core::active::ActiveCheck>> = if checks.is_empty() {
                Vec::new()
            } else {
                let loaded = vane_dsl::load_checks_paths(&checks)?;
                let catalog = vane_checks::TomlCatalog::embedded();
                for check in &loaded {
                    if catalog.lookup(check.definition_id()).is_none() {
                        anyhow::bail!(
                            "declarative check '{}' references unknown issue_def_id {}",
                            check.check_id(),
                            check.definition_id()
                        );
                    }
                }
                eprintln!(
                    "· loaded {} declarative check(s) from {} path(s)",
                    loaded.len(),
                    checks.len()
                );
                loaded
                    .into_iter()
                    .map(|c| Box::new(c) as Box<dyn vane_core::active::ActiveCheck>)
                    .collect()
            };
            let target: url::Url = url.parse().context("parsing start URL")?;
            let cfg = vane_core::preset::resolve_preset(preset.as_deref())?.config;
            let cancel = tokio_util::sync::CancellationToken::new();
            let cancel_signal = cancel.clone();
            let signal_task = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("· interrupt received; leaving the run unfinished");
                    cancel_signal.cancel();
                }
            });
            let (output, recorded, resumed) = match &store {
                Some(path) => {
                    let db = vane_store::Store::open(path)?;
                    let outcome = vane_audit::run_resumable_scan_with_checks(
                        target,
                        cfg,
                        &db,
                        resume,
                        cancel,
                        |msg| eprintln!("· {msg}"),
                        extra_checks,
                    )
                    .await;
                    signal_task.abort();
                    let outcome = outcome?;
                    (outcome.scan, Some(outcome.recorded), outcome.resumed)
                }
                None => {
                    if resume {
                        signal_task.abort();
                        anyhow::bail!("--resume requires --store <path>");
                    }
                    let output = vane_audit::run_scan_with_checks(
                        target,
                        cfg,
                        cancel,
                        |msg| eprintln!("· {msg}"),
                        extra_checks,
                    )
                    .await;
                    signal_task.abort();
                    (output?, None, false)
                }
            };

            let html_path = format!("{out}.html");
            let json_path = format!("{out}.json");
            let sarif_path = format!("{out}.sarif");
            std::fs::write(
                &html_path,
                vane_report::html(&output.target, &output.findings),
            )
            .with_context(|| format!("writing {html_path}"))?;
            std::fs::write(
                &json_path,
                serde_json::to_string_pretty(&vane_report::json(&output.target, &output.findings))
                    .unwrap(),
            )
            .with_context(|| format!("writing {json_path}"))?;
            std::fs::write(
                &sarif_path,
                serde_json::to_string_pretty(&vane_report::sarif(&output.findings)).unwrap(),
            )
            .with_context(|| format!("writing {sarif_path}"))?;

            println!(
                "vane scan: {} pages, {} findings",
                output.sitemap.pages.len(),
                output.findings.len()
            );
            if let Some(session) = &output.session {
                println!("session: {}", session.message);
            }
            for (sev, n) in vane_report::severity_counts(&output.findings) {
                println!("  {sev}: {n}");
            }
            let oast_findings: Vec<_> = output
                .findings
                .iter()
                .filter(|f| !f.oast.is_empty())
                .collect();
            if !oast_findings.is_empty() {
                println!("out-of-band confirmations: {}", oast_findings.len());
                for f in &oast_findings {
                    let callbacks: Vec<&str> = f.oast.iter().map(|i| i.protocol.as_str()).collect();
                    println!(
                        "  [{}] {} — {} (callbacks: {})",
                        f.severity.as_str(),
                        f.name,
                        f.url,
                        callbacks.join(", ")
                    );
                }
            }
            for f in output.findings.iter().filter(|f| f.oast.is_empty()) {
                println!("  [{}] {} — {}", f.severity.as_str(), f.name, f.url);
            }
            if let (Some(rec), Some(db_path)) = (&recorded, &store) {
                println!(
                    "store: run #{} in {db_path} ({} findings){}",
                    rec.run.id,
                    rec.run.findings_count,
                    if resumed { " [resumed]" } else { "" }
                );
                match rec.delta.previous_run {
                    Some(prev) => {
                        println!(
                            "delta vs run #{prev}: {} new, {} persisting, {} resolved",
                            rec.delta.new.len(),
                            rec.delta.persisting.len(),
                            rec.delta.resolved.len()
                        );
                        for f in &rec.delta.new {
                            println!("  [new] [{}] {} — {}", f.severity.as_str(), f.name, f.url);
                        }
                        for f in &rec.delta.resolved {
                            println!(
                                "  [resolved] [{}] {} — {}",
                                f.severity.as_str(),
                                f.name,
                                f.url
                            );
                        }
                    }
                    None => println!("delta: first recorded run for this target"),
                }
            }
            println!("reports: {html_path}, {json_path}, {sarif_path}");
            if let Some(threshold) = fail_threshold {
                let tripped = output
                    .findings
                    .iter()
                    .filter(|f| f.severity.at_or_above(threshold))
                    .count();
                if tripped > 0 {
                    eprintln!(
                        "policy: failing — {tripped} finding(s) at or above '{}'",
                        threshold.as_str()
                    );
                    std::process::exit(2);
                }
            }
            Ok(())
        }
        Commands::Mcp { preset } => {
            let server = vane_mcp::VaneMcp::from_preset(preset.as_deref())?;
            eprintln!("· vane MCP server on stdio");
            server.serve_stdio().await?;
            Ok(())
        }
    }
}
