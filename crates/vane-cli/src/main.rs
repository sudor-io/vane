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
use vane_core::{Phase, RedirectPolicy};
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
        /// Path to a preset TOML (defaults to built-in light profile).
        preset: Option<String>,
    },
    /// Scan a URL (Phase 1: crawl + passive checks — scaffold).
    Scan {
        /// Start URL.
        url: String,
        /// Preset TOML path.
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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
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
            let cfg = match preset {
                Some(p) => {
                    let text =
                        std::fs::read_to_string(&p).with_context(|| format!("reading {p}"))?;
                    ScanConfig::from_toml_str(&text)?
                }
                None => ScanConfig::default(),
            };
            println!("selection: {:?}", {
                let s = &cfg.selection;
                (
                    s.passive,
                    s.light_active,
                    s.medium_active,
                    s.intrusive_active,
                )
            });
            println!("active phases:");
            for phase in Phase::enabled_phases(&cfg) {
                println!(
                    "  {}  code={}  {}",
                    phase.code(),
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
        Commands::Scan {
            url: _url,
            preset: _preset,
        } => {
            anyhow::bail!("scan lands in Phase 1 (crawl + passive checks). `vane send` and `vane phases` are live.")
        }
    }
}
