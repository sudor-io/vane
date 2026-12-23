//! Time-delay confirmation shared by inference checks (SQL injection, OS
//! command injection, …).
//!
//! A delay is attributed to injected code only when it *scales with the
//! requested delay*: a short-delay probe, a zero-delay control, and a
//! long-delay probe must each land where the baseline jitter says they
//! should. A single slow response (network spike, cold cache, GC pause)
//! cannot satisfy all three.
//!
//! Screening runs concurrently with the rest of the audit: load can make a
//! response slower but never faster, so a probe that returns early is ruled
//! out at once. Only a probe that *was* slow is measured again, from the
//! baseline up, on a quiet connection with all other audit traffic paused.

use std::time::Duration;

use vane_core::active::{ActiveCheckContext, AuditHttp};
use vane_core::http::{HttpExchange, Request};
use vane_core::InsertionPoint;

use crate::helpers::encode_splice;

/// Short and long probe delays in seconds.
pub const TIME_SHORT: u32 = 2;
pub const TIME_LONG: u32 = 4;

/// Baseline response-time statistics from repeated fresh loads.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub max: Duration,
    pub samples: usize,
}

/// Measure the unmodified request three times. `None` when the endpoint is
/// unreachable or already slower than the long delay (not measurable).
async fn baseline(http: &dyn AuditHttp, base: &Request) -> Option<Timing> {
    let mut times = Vec::new();
    for _ in 0..3 {
        if let Ok(resp) = http.send(base.clone()).await {
            if let Some(e) = resp.meta.elapsed {
                times.push(e);
            }
        }
    }
    let max = times.iter().copied().max()?;
    if max >= Duration::from_secs(TIME_LONG as u64) {
        return None;
    }
    Some(Timing {
        max,
        samples: times.len(),
    })
}

/// Does `elapsed` prove a server-side sleep of `delay` seconds over `timing`?
/// At least ~95% of the delay, and clearly above baseline jitter.
pub fn delayed_by(elapsed: Duration, delay: u32, timing: Timing) -> bool {
    let d = Duration::from_secs(delay as u64);
    elapsed >= d.mul_f64(0.95) && elapsed >= timing.max + d.mul_f64(0.8)
}

/// Evidence of a scaling delay.
pub struct DelayProof {
    pub short: (String, Duration),
    pub control: (String, Duration),
    pub long: (String, Duration),
    pub evidence: Vec<HttpExchange>,
}

impl DelayProof {
    pub fn describe(&self, timing: Timing) -> String {
        format!(
            "'{}' responded in {} ms, the zero-delay control '{}' in {} ms, and '{}' in {} ms (baseline max {} ms over {} loads); the response time scaled with the injected delay",
            self.short.0,
            self.short.1.as_millis(),
            self.control.0,
            self.control.1.as_millis(),
            self.long.0,
            self.long.1.as_millis(),
            timing.max.as_millis(),
            timing.samples
        )
    }
}

/// Try each payload template in turn; the first one whose delay is proven is
/// returned with its index and the baseline it was measured against.
pub async fn find_delay<T>(
    ctx: &ActiveCheckContext<'_>,
    ip: &InsertionPoint,
    templates: &[T],
    build: impl Fn(&T, u32) -> String,
) -> Option<(usize, DelayProof, Timing)> {
    let base = &ctx.exchange.request;
    let short = Duration::from_secs(TIME_SHORT as u64).mul_f64(0.95);
    // Known only once something looked slow and was measured quietly.
    let mut known: Option<Timing> = None;
    for (index, template) in templates.iter().enumerate() {
        let payload = build(template, TIME_SHORT);
        let request = ip.build_request(base, &encode_splice(ip, &payload));
        let Ok(resp) = ctx.http.send(request).await else {
            continue;
        };
        let suspicious = resp.status() < 500
            && resp.meta.elapsed.is_some_and(|e| match known {
                Some(timing) => delayed_by(e, TIME_SHORT, timing),
                None => e >= short,
            });
        if !suspicious {
            continue;
        }
        // An injected delay is there every time; load comes and goes. Asking
        // again is far cheaper than pausing the scan for a measurement.
        let request = ip.build_request(base, &encode_splice(ip, &payload));
        let again = ctx.http.send(request).await;
        if !again.is_ok_and(|r| r.meta.elapsed.is_some_and(|e| e >= short)) {
            continue;
        }
        let quiet = ctx.http.quiet().await;
        let timing = baseline(quiet.as_ref(), base).await?;
        known = Some(timing);
        if let Some(proof) =
            prove_delay(quiet.as_ref(), ctx, ip, timing, |d| build(template, d)).await
        {
            return Some((index, proof, timing));
        }
    }
    None
}

/// Run the short / zero / long sequence for one payload template.
async fn prove_delay(
    http: &dyn AuditHttp,
    ctx: &ActiveCheckContext<'_>,
    ip: &InsertionPoint,
    timing: Timing,
    build: impl Fn(u32) -> String,
) -> Option<DelayProof> {
    let base = &ctx.exchange.request;
    let send = |delay: u32| {
        let payload = build(delay);
        let request = ip.build_request(base, &encode_splice(ip, &payload));
        async move {
            let resp = http.send(request.clone()).await.ok()?;
            let elapsed = resp.meta.elapsed?;
            Some((payload, request, resp, elapsed))
        }
    };
    let (p1, r1, resp1, e1) = send(TIME_SHORT).await?;
    if !delayed_by(e1, TIME_SHORT, timing) || resp1.status() >= 500 {
        return None;
    }
    let (p0, r0, resp0, e0) = send(0).await?;
    if e0 >= timing.max + Duration::from_secs(TIME_SHORT as u64).mul_f64(0.5) {
        return None;
    }
    let (p2, r2, resp2, e2) = send(TIME_LONG).await?;
    let spread = Duration::from_secs((TIME_LONG - TIME_SHORT) as u64);
    if !delayed_by(e2, TIME_LONG, timing) || e2 < e1 + spread.mul_f64(0.7) {
        return None;
    }
    Some(DelayProof {
        short: (p1, e1),
        control: (p0, e0),
        long: (p2, e2),
        evidence: vec![
            ctx.exchange.clone(),
            HttpExchange::observed(r1, resp1),
            HttpExchange::observed(r0, resp0),
            HttpExchange::observed(r2, resp2),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_requires_margin_over_baseline() {
        let t = Timing {
            max: Duration::from_millis(300),
            samples: 3,
        };
        assert!(delayed_by(Duration::from_millis(2_000), 2, t));
        assert!(!delayed_by(Duration::from_millis(1_500), 2, t));
        let slow = Timing {
            max: Duration::from_millis(1_500),
            samples: 3,
        };
        assert!(!delayed_by(Duration::from_millis(2_100), 2, slow));
    }
}
