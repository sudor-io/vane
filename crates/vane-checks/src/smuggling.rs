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
//! - `smuggling.tete` repeats both timing probes with `Transfer-Encoding`
//!   headers written in ways only one of two servers may recognise.
//! - `smuggling.cl0` puts the start of a request into the body of a `POST`,
//!   followed by an ordinary request on the same connection. A server that
//!   ignores the body answers the hidden address instead of the second request.
//! - `smuggling.h2` sends HTTP/2 requests whose headers contradict their body.
//!   A front end that turns them into HTTP/1.1 unchecked leaves the server
//!   behind it waiting.
//!
//! Timing checks report `Firm` confidence only after a control request to the
//! same URL completes within the same timeout, rejecting generic slowness or
//! unreachable targets.

use std::time::Duration;

use bytes::Bytes;
use url::Url;

use crate::active_logic::identification_lines;
use vane_core::active::{ActiveCheck, ActiveCheckContext, H2Probe, RawProbeOutcome};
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
        Box::new(SmugglingTete),
        Box::new(SmugglingCl0),
        Box::new(SmugglingH2),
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

fn clte_probe(origin: &str, authority: &str, who: &str) -> Vec<u8> {
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 4\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         1\r\nA\r\n0\r\n\r\n"
    )
    .into_bytes()
}

fn tecl_probe(origin: &str, authority: &str, who: &str) -> Vec<u8> {
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 6\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         0\r\n\r\nG"
    )
    .into_bytes()
}

fn control_probe(origin: &str, authority: &str, who: &str) -> Vec<u8> {
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         \r\n"
    )
    .into_bytes()
}

fn desync_probe(origin: &str, authority: &str, who: &str) -> Vec<u8> {
    let embedded = format!(
        "GET /vane-desync-probe HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
         Connection: close\r\n\
         \r\n"
    );
    format!(
        "POST {origin} HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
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
    let control_bytes = control_probe(
        &origin_form(&url),
        &authority(&url),
        &identification_lines(ctx, &url),
    );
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
            let probe = clte_probe(
                &origin_form(url),
                &authority(url),
                &identification_lines(ctx, url),
            );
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
            let probe = tecl_probe(
                &origin_form(url),
                &authority(url),
                &identification_lines(ctx, url),
            );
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
            let probe = desync_probe(
                &origin_form(&url),
                &authority(&url),
                &identification_lines(ctx, &url),
            );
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

/// Ways to write `Transfer-Encoding: chunked` that some servers accept and
/// others ignore.
const DISGUISES: &[(&str, &str)] = &[
    ("a space before the colon", "Transfer-Encoding : chunked"),
    ("a tab before the value", "Transfer-Encoding:\tchunked"),
    ("an unknown value", "Transfer-Encoding: xchunked"),
    (
        "a second, unknown value",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
    ),
    (
        "a line break without a carriage return",
        "X-Vane: a\nTransfer-Encoding: chunked",
    ),
    ("quotes", "Transfer-Encoding: \"chunked\""),
];

fn disguised(probe: &[u8], header: &str) -> Vec<u8> {
    String::from_utf8_lossy(probe)
        .replacen("Transfer-Encoding: chunked", header, 1)
        .into_bytes()
}

macro_rules! host_check {
    ($id:literal, $def:literal) => {
        fn id(&self) -> &str {
            $id
        }
        fn phase(&self) -> Phase {
            Phase::A5
        }
        fn scope(&self) -> CheckScope {
            CheckScope::Host
        }
        fn issue_def_id(&self) -> u32 {
            $def
        }
    };
}

struct SmugglingTete;

impl ActiveCheck for SmugglingTete {
    host_check!("smuggling.tete", 9000203);

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = &ctx.exchange.request.url;
            let (origin, authority) = (origin_form(url), authority(url));
            let who = identification_lines(ctx, url);
            for (order, plain) in [
                ("CL.TE", clte_probe(&origin, &authority, &who)),
                ("TE.CL", tecl_probe(&origin, &authority, &who)),
            ] {
                for (how, header) in DISGUISES {
                    let found = run_timing_probe(
                        ctx,
                        self.issue_def_id(),
                        disguised(&plain, header),
                        &format!(
                            "A {order} timing probe whose Transfer-Encoding header is disguised with {how} stalled."
                        ),
                    )
                    .await;
                    if found.is_empty() {
                        continue;
                    }
                    // If the undisguised probe stalls as well, the disguise
                    // has no part in it, and the check for it reports this.
                    let undisguised = ctx
                        .http
                        .send_raw(url.clone(), plain.clone(), probe_timeout(ctx))
                        .await;
                    match undisguised {
                        Ok(o) if !o.timed_out => return found,
                        _ => break,
                    }
                }
            }
            vec![]
        })
    }
}

/// A `POST` to `path` with `body`, then a `GET` of `follow`, on one connection.
fn two_requests(path: &str, body: &str, follow: &str, authority: &str, who: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         {body}\
         GET {follow} HTTP/1.1\r\n\
         Host: {authority}\r\n{who}\
         Connection: close\r\n\
         \r\n",
        body.len()
    )
    .into_bytes()
}

/// The status of the second of two answers.
fn second_status(outcome: &RawProbeOutcome) -> Option<u16> {
    let mut answers = outcome.statuses.iter().filter(|s| !(100..200).contains(*s));
    answers.nth(1).copied()
}

struct SmugglingCl0;

impl ActiveCheck for SmugglingCl0 {
    host_check!("smuggling.cl0", 9000204);

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = ctx.exchange.request.url.clone();
            let (page, authority) = (origin_form(&url), authority(&url));
            let who = identification_lines(ctx, &url);
            let timeout = probe_timeout(ctx);
            let send = |bytes: Vec<u8>| ctx.http.send_raw(url.clone(), bytes, timeout);
            let mut paths = vec![page.as_str(), "/", "/favicon.ico", "/robots.txt"];
            paths.dedup();
            const HIDDEN: &str = "GET /vane-cl0-probe HTTP/1.1\r\nX-Vane: ";
            for path in paths {
                // What the second answer looks like when the body is read...
                let control = two_requests(path, "vane=1", &page, &authority, &who);
                // ...and what the hidden address answers when asked openly.
                let open = two_requests(path, "vane=1", "/vane-cl0-probe", &authority, &who);
                let probe = two_requests(path, HIDDEN, &page, &authority, &who);
                let mut rounds = Vec::new();
                for _ in 0..SMUGGLING_ROUNDS {
                    let (Ok(normal), Ok(missing)) =
                        (send(control.clone()).await, send(open.clone()).await)
                    else {
                        break;
                    };
                    let (Some(page_status), Some(hidden_status)) =
                        (second_status(&normal), second_status(&missing))
                    else {
                        break; // answers one request per connection
                    };
                    if page_status == hidden_status {
                        break;
                    }
                    let Ok(outcome) = send(probe.clone()).await else {
                        break;
                    };
                    if second_status(&outcome) != Some(hidden_status) {
                        break;
                    }
                    rounds.push((page_status, hidden_status, normal, outcome));
                }
                if rounds.len() < SMUGGLING_ROUNDS {
                    continue;
                }
                let Some((page_status, hidden_status, normal, outcome)) = rounds.pop() else {
                    continue;
                };
                let mut finding = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "The body of a POST request to {path} is taken for the start of the next request (CL.0). It contained 'GET /vane-cl0-probe', and the ordinary request for {page} sent after it on the same connection was answered with status {hidden_status}, as the hidden address is, instead of {page_status}. A control with a harmless body got {page_status}. Reproduced {SMUGGLING_ROUNDS} times."
                    ),
                    Confidence::Firm,
                );
                finding.parameter = None;
                finding.evidence = vec![
                    raw_exchange(&url, &probe, &outcome),
                    raw_exchange(&url, &control, &normal),
                ];
                return vec![finding];
            }
            vec![]
        })
    }
}

/// HTTP/2 requests an HTTP/1.1 server behind the front end would wait on, and
/// the same requests without the contradiction.
fn h2_probes() -> [(&'static str, H2Probe, H2Probe); 2] {
    let form = (
        "content-type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    );
    let probe = |name: &str, value: &str, body: &str| H2Probe {
        headers: vec![form.clone(), (name.into(), value.into())],
        body: body.into(),
    };
    [
        (
            "a Transfer-Encoding header with an unfinished chunked body (H2.TE)",
            probe("transfer-encoding", "chunked", "1\r\nA\r\n"),
            probe("transfer-encoding", "chunked", "0\r\n\r\n"),
        ),
        (
            "a Content-Length larger than the body (H2.CL)",
            probe("content-length", "20", "vane=1"),
            probe("content-length", "6", "vane=1"),
        ),
    ]
}

struct SmugglingH2;

impl ActiveCheck for SmugglingH2 {
    host_check!("smuggling.h2", 9000205);

    fn run<'a>(
        &'a self,
        ctx: &'a ActiveCheckContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>> {
        Box::pin(async move {
            let url = ctx.exchange.request.url.clone();
            let timeout = probe_timeout(ctx).max(Duration::from_secs(3));
            let who = ctx.http.identification(&url);
            for (what, mut probe, mut control) in h2_probes() {
                for request in [&mut probe, &mut control] {
                    let lower = who.iter().map(|(n, v)| (n.to_ascii_lowercase(), v.clone()));
                    request.headers.extend(lower);
                }
                let mut stalled = 0;
                let mut answered_in = Duration::ZERO;
                for _ in 0..SMUGGLING_ROUNDS {
                    let Ok(o) = ctx.http.send_h2(url.clone(), probe.clone(), timeout).await else {
                        break;
                    };
                    if !o.supported {
                        return vec![];
                    }
                    if !o.timed_out {
                        break;
                    }
                    match ctx
                        .http
                        .send_h2(url.clone(), control.clone(), timeout)
                        .await
                    {
                        Ok(c) if c.answered => answered_in = c.elapsed,
                        _ => break,
                    }
                    stalled += 1;
                }
                if stalled < SMUGGLING_ROUNDS {
                    continue;
                }
                let mut finding = ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "An HTTP/2 request with {what} got no answer within {} ms, while the same request without the contradiction was answered in {} ms. Reproduced {SMUGGLING_ROUNDS} times. The front end passes the contradiction on when it rewrites the request as HTTP/1.1, and the server behind it waits for the rest.",
                        timeout.as_millis(),
                        answered_in.as_millis()
                    ),
                    Confidence::Firm,
                );
                finding.parameter = None;
                return vec![finding];
            }
            vec![]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHO: &str = "X-Tester: me\r\n";

    #[test]
    fn smuggling_checks_declare_metadata() {
        let checks = smuggling_checks();
        assert_eq!(checks.len(), 6);
        let ids: Vec<(&str, u32)> = checks.iter().map(|c| (c.id(), c.issue_def_id())).collect();
        assert_eq!(
            ids,
            [
                ("smuggling.clte", 9000200),
                ("smuggling.tecl", 9000201),
                ("desync.client", 9000202),
                ("smuggling.tete", 9000203),
                ("smuggling.cl0", 9000204),
                ("smuggling.h2", 9000205),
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

        let clte = String::from_utf8(clte_probe(origin, authority, WHO)).unwrap();
        assert!(clte.starts_with("POST /search?q=1 HTTP/1.1\r\n"));
        assert!(clte.contains("Host: example.test:8080\r\n"));
        assert!(clte.contains("Content-Length: 4\r\n"));
        assert!(clte.contains("Transfer-Encoding: chunked\r\n"));
        assert!(clte.ends_with("\r\n\r\n1\r\nA\r\n0\r\n\r\n"));

        let tecl = String::from_utf8(tecl_probe(origin, authority, WHO)).unwrap();
        assert!(tecl.contains("Content-Length: 6\r\n"));
        assert!(tecl.contains("Transfer-Encoding: chunked\r\n"));
        assert!(tecl.ends_with("\r\n\r\n0\r\n\r\nG"));

        let control = String::from_utf8(control_probe(origin, authority, WHO)).unwrap();
        assert!(control.contains("Content-Length: 0\r\n"));
        assert!(control.contains("Connection: close\r\n"));
        assert!(!control.contains("Transfer-Encoding"));

        let desync = String::from_utf8(desync_probe(origin, authority, WHO)).unwrap();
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
        assert_eq!(desync.matches(WHO).count(), 2, "the hidden request as well");
        assert!([&clte, &tecl, &control].iter().all(|r| r.contains(WHO)));
    }

    #[test]
    fn disguised_and_paired_requests_are_well_formed() {
        for (_, header) in DISGUISES {
            let probe = disguised(&clte_probe("/", "t.test", WHO), header);
            let text = String::from_utf8(probe).unwrap();
            assert!(text.contains(header), "{header}");
            assert!(text.ends_with("\r\n\r\n1\r\nA\r\n0\r\n\r\n"));
        }
        let pair = String::from_utf8(two_requests("/a", "vane=1", "/b", "t.test", WHO)).unwrap();
        assert_eq!(
            pair.matches(WHO).count(),
            2,
            "both requests say who sends them"
        );
        assert!(pair.contains("Content-Length: 6\r\n"));
        assert!(pair.contains("\r\n\r\nvane=1GET /b HTTP/1.1\r\n"));
        let outcome = |statuses: &[u16]| RawProbeOutcome {
            statuses: statuses.to_vec(),
            raw: Vec::new(),
            first_byte_elapsed: None,
            elapsed: Duration::ZERO,
            timed_out: false,
        };
        assert_eq!(second_status(&outcome(&[100, 200, 404])), Some(404));
        assert_eq!(second_status(&outcome(&[200])), None);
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
