//! HTTP request smuggling / client-side desync probes (A5).
//!
//! These are Host-scope checks: they run once per scheme/host/port on the
//! first observed page and use the raw probe primitive on `AuditHttp` (whose
//! `vane-http` implementation still acquires the stack's politeness slots).
//!
//! - `smuggling.clte` sends a timing probe whose `Content-Length: 4` disagrees
//!   with a `Transfer-Encoding: chunked` body. A CL front-end truncates the
//!   body and a TE back-end waits forever; if the probe stalls past its
//!   deadline while a well-formed control request succeeds, the parsers
//!   disagree.
//! - `smuggling.tecl` mirrors that with `Content-Length: 6` and a body whose
//!   chunked terminal chunk ends before the declared length.
//! - `desync.client` sends one POST whose Content-Length body is itself a
//!   complete HTTP request. A conforming server consumes the body and answers
//!   once; a server that responds early and leaves the body on a persistent
//!   connection parses it as a second request and produces two complete
//!   responses.
//!
//! Timing checks report `Firm` confidence only after a control request to the
//! same URL completes within the same timeout, rejecting generic slowness or
//! unreachable targets.

use std::time::Duration;

use bytes::Bytes;
use url::Url;

use vane_core::active::{ActiveCheck, ActiveCheckContext, RawProbeOutcome};
use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};
use vane_core::issue::{Confidence, Finding};
use vane_core::task::CheckScope;
use vane_core::Phase;

/// Probe/control rounds that must all agree before reporting.
const SMUGGLING_ROUNDS: usize = 2;
const MIN_PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(2000);

pub fn smuggling_checks() -> Vec<Box<dyn ActiveCheck>> {
    vec![
        Box::new(SmugglingClte),
        Box::new(SmugglingTecl),
        Box::new(ClientSideDesync),
    ]
}

fn origin_form(url: &Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_string(),
    }
}

fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn timeout_from_baseline(baseline: Option<Duration>) -> Duration {
    match baseline {
        Some(elapsed) => elapsed
            .saturating_mul(4)
            .clamp(MIN_PROBE_TIMEOUT, MAX_PROBE_TIMEOUT),
        None => DEFAULT_PROBE_TIMEOUT,
    }
}

fn probe_timeout(ctx: &ActiveCheckContext<'_>) -> Duration {
    let baseline = ctx
        .exchange
        .response
        .as_ref()
        .and_then(|response| response.meta.elapsed);
    timeout_from_baseline(baseline)
}

fn clte_probe(origin: &str, authority: &str) -> Vec<u8> {
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 4\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         1\r\nA\r\n0\r\n\r\n"
    )
    .into_bytes()
}

fn tecl_probe(origin: &str, authority: &str) -> Vec<u8> {
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 6\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         0\r\n\r\nG"
    )
    .into_bytes()
}

fn control_probe(origin: &str, authority: &str) -> Vec<u8> {
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         \r\n"
    )
    .into_bytes()
}

fn desync_probe(origin: &str, authority: &str) -> Vec<u8> {
    let embedded = format!(
        "GET /vane-desync-probe HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Connection: close\r\n\
         \r\n"
    );
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         {embedded}",
        embedded.len()
    )
    .into_bytes()
}

fn raw_exchange(url: &Url, request: &[u8], outcome: &RawProbeOutcome) -> HttpExchange {
    let request = Request::from_raw(url.clone(), Bytes::from(request.to_vec()));
    let response = if outcome.raw.is_empty() {
        None
    } else {
        Some(Response::from_raw(
            Bytes::from(outcome.raw.clone()),
            ResponseMeta {
                elapsed: outcome.first_byte_elapsed.or(Some(outcome.elapsed)),
                remote_addr: None,
            },
        ))
    };
    HttpExchange { request, response }
}

async fn run_timing_probe(
    ctx: &ActiveCheckContext<'_>,
    issue_def_id: u32,
    probe: Vec<u8>,
    reason: &str,
) -> Vec<Finding> {
    let url = ctx.exchange.request.url.clone();
    let timeout = probe_timeout(ctx);
    let control_bytes = control_probe(&origin_form(&url), &authority(&url));
    // Two independent rounds: every framing probe must stall and every
    // interleaved control must complete promptly. A single stall (slow
    // upstream, transient network loss) cannot satisfy both rounds.
    let mut outcome = None;
    let mut control = None;
    for _round in 0..SMUGGLING_ROUNDS {
        let Ok(o) = ctx.http.send_raw(url.clone(), probe.clone(), timeout).await else {
            return vec![];
        };
        if !(o.timed_out && o.statuses.is_empty()) {
            return vec![];
        }
        let Ok(c) = ctx
            .http
            .send_raw(url.clone(), control_bytes.clone(), timeout)
            .await
        else {
            return vec![];
        };
        if c.timed_out || c.statuses.is_empty() {
            return vec![];
        }
        outcome = Some(o);
        control = Some(c);
    }
    let (Some(outcome), Some(control)) = (outcome, control) else {
        return vec![];
    };

    let detail = format!(
        "{reason} A well-formed control request to the same URL completed with status {} in {} ms, so the stall is specific to conflicting Content-Length/Transfer-Encoding framing rather than general slowness; the probe waited {} ms without receiving a complete response, and the probe/control pair reproduced across {SMUGGLING_ROUNDS} rounds.",
        control.statuses[0],
        control.elapsed.as_millis(),
        timeout.as_millis()
    );
    let mut finding = ctx.finding(issue_def_id, detail, Confidence::Firm);
    finding.parameter = None;
    finding.evidence = vec![
        ctx.exchange.clone(),
        raw_exchange(&url, &probe, &outcome),
        raw_exchange(&url, &control_bytes, &control),
    ];
    vec![finding]
}

struct SmugglingClte;

impl ActiveCheck for SmugglingClte {
    fn id(&self) -> &str {
        "smuggling.clte"
    }
    fn phase(&self) -> Phase {
        Phase::A5
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Host
    }
    fn issue_def_id(&self) -> u32 {
        9000200
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = &ctx.exchange.request.url;
            let probe = clte_probe(&origin_form(url), &authority(url));
            run_timing_probe(
                ctx,
                self.issue_def_id(),
                probe,
                "A CL.TE timing probe (Content-Length: 4 with Transfer-Encoding: chunked) stalled.",
            )
            .await
        })
    }
}

struct SmugglingTecl;

impl ActiveCheck for SmugglingTecl {
    fn id(&self) -> &str {
        "smuggling.tecl"
    }
    fn phase(&self) -> Phase {
        Phase::A5
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Host
    }
    fn issue_def_id(&self) -> u32 {
        9000201
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = &ctx.exchange.request.url;
            let probe = tecl_probe(&origin_form(url), &authority(url));
            run_timing_probe(
                ctx,
                self.issue_def_id(),
                probe,
                "A TE.CL timing probe (Content-Length: 6 with a chunked body ending early) stalled.",
            )
            .await
        })
    }
}

struct ClientSideDesync;

impl ActiveCheck for ClientSideDesync {
    fn id(&self) -> &str {
        "desync.client"
    }
    fn phase(&self) -> Phase {
        Phase::A5
    }
    fn scope(&self) -> CheckScope {
        CheckScope::Host
    }
    fn issue_def_id(&self) -> u32 {
        9000202
    }

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = ctx.exchange.request.url.clone();
            let timeout = probe_timeout(ctx);
            let probe = desync_probe(&origin_form(&url), &authority(&url));
            let Ok(outcome) = ctx.http.send_raw(url.clone(), probe.clone(), timeout).await else {
                return vec![];
            };
            let final_statuses: Vec<u16> = outcome
                .statuses
                .iter()
                .copied()
                .filter(|status| !(100..200).contains(status))
                .collect();
            if final_statuses.len() < 2 {
                return vec![];
            }
            let detail = format!(
                "A single POST request whose Content-Length body was itself a complete HTTP request produced {} complete responses (statuses {:?}). A conforming server consumes the body per Content-Length and answers once; a server that responds without draining the body leaves it on a persistent connection where it is parsed as a second request (client-side desync).",
                final_statuses.len(),
                final_statuses
            );
            let mut finding = ctx.finding(self.issue_def_id(), detail, Confidence::Firm);
            finding.parameter = None;
            finding.evidence = vec![ctx.exchange.clone(), raw_exchange(&url, &probe, &outcome)];
            vec![finding]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smuggling_checks_declare_metadata() {
        let checks = smuggling_checks();
        assert_eq!(checks.len(), 3);
        let ids: Vec<(&str, u32)> = checks.iter().map(|c| (c.id(), c.issue_def_id())).collect();
        assert_eq!(
            ids,
            [
                ("smuggling.clte", 9000200),
                ("smuggling.tecl", 9000201),
                ("desync.client", 9000202),
            ]
        );
        for check in &checks {
            assert_eq!(check.phase(), Phase::A5);
            assert_eq!(check.scope(), CheckScope::Host);
            assert!(!check.uses_oast());
        }
    }

    #[test]
    fn request_builders_set_conflicting_framing() {
        let origin = "/search?q=1";
        let authority = "example.test:8080";

        let clte = String::from_utf8(clte_probe(origin, authority)).unwrap();
        assert!(clte.starts_with("POST /search?q=1 HTTP/1.1\r\n"));
        assert!(clte.contains("Host: example.test:8080\r\n"));
        assert!(clte.contains("Content-Length: 4\r\n"));
        assert!(clte.contains("Transfer-Encoding: chunked\r\n"));
        assert!(clte.ends_with("\r\n\r\n1\r\nA\r\n0\r\n\r\n"));

        let tecl = String::from_utf8(tecl_probe(origin, authority)).unwrap();
        assert!(tecl.contains("Content-Length: 6\r\n"));
        assert!(tecl.contains("Transfer-Encoding: chunked\r\n"));
        assert!(tecl.ends_with("\r\n\r\n0\r\n\r\nG"));

        let control = String::from_utf8(control_probe(origin, authority)).unwrap();
        assert!(control.contains("Content-Length: 0\r\n"));
        assert!(control.contains("Connection: close\r\n"));
        assert!(!control.contains("Transfer-Encoding"));

        let desync = String::from_utf8(desync_probe(origin, authority)).unwrap();
        let (head, body) = desync.split_once("\r\n\r\n").unwrap();
        let declared: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(declared, body.len());
        assert!(body.starts_with("GET /vane-desync-probe HTTP/1.1\r\n"));
        assert!(body.ends_with("Connection: close\r\n\r\n"));
        assert!(head.contains("Connection: keep-alive"));
    }

    #[test]
    fn timeout_scales_from_baseline_with_bounds() {
        assert_eq!(timeout_from_baseline(None), DEFAULT_PROBE_TIMEOUT);
        assert_eq!(
            timeout_from_baseline(Some(Duration::from_millis(1))),
            MIN_PROBE_TIMEOUT
        );
        assert_eq!(
            timeout_from_baseline(Some(Duration::from_millis(500))),
            Duration::from_millis(2000)
        );
        assert_eq!(
            timeout_from_baseline(Some(Duration::from_secs(10))),
            MAX_PROBE_TIMEOUT
        );
    }

    #[test]
    fn origin_and_authority_helpers() {
        let root: Url = "http://example.test/".parse().unwrap();
        assert_eq!(origin_form(&root), "/");
        assert_eq!(authority(&root), "example.test");
        let query: Url = "http://example.test:8080/a/b?x=1&y=2".parse().unwrap();
        assert_eq!(origin_form(&query), "/a/b?x=1&y=2");
        assert_eq!(authority(&query), "example.test:8080");
    }
}
