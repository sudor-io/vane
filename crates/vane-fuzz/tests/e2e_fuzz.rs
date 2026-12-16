//! End-to-end fuzzer tests against a live local fixture: insertion-point
//! selection, sniper scanning, matcher evaluation, and multi-position attack
//! composition through the real HTTP stack.

use std::collections::BTreeMap;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use vane_core::http::Request;
use vane_core::{RedirectPolicy, ScanConfig};
use vane_fuzz::{discover_positions, fuzz, AttackType, FuzzOptions, MatchRules, PositionFilter};

fn resp(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(body);
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn fixture() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    total += n;
                    if n == 0
                        || total == buf.len()
                        || buf[..total].windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/");
                let param = |name: &str| -> String {
                    target
                        .split_once('?')
                        .map(|(_, q)| q)
                        .unwrap_or("")
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(k, _)| *k == name)
                        .map(|(_, v)| percent_decode(v))
                        .unwrap_or_default()
                };
                let out = match path {
                    "/search" => {
                        let q = param("q");
                        let lang = param("lang");
                        if q.contains('\'') {
                            if lang == "en" {
                                resp(
                                    500,
                                    "Internal Server Error",
                                    &[],
                                    "VANE_SQL_ERROR: unclosed quotation",
                                )
                            } else {
                                resp(400, "Bad Request", &[], "unexpected lang")
                            }
                        } else {
                            resp(200, "OK", &[], &format!("results for {q}"))
                        }
                    }
                    "/both" => {
                        let a = param("a");
                        let b = param("b");
                        if a == "hit" && b == "hit" {
                            resp(500, "Internal Server Error", &[], "BOTH_HIT")
                        } else {
                            resp(200, "OK", &[], &format!("a={a} b={b}"))
                        }
                    }
                    "/probe" => resp(200, "OK", &[("X-Fuzz", "ready-42")], "alpha 123"),
                    _ => resp(404, "Not Found", &[], ""),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

fn request(base: &str, raw: &str) -> Request {
    let url: url::Url = base.parse().unwrap();
    Request::from_raw(url, Bytes::from(raw.as_bytes().to_vec()))
}

fn fast_config() -> ScanConfig {
    let mut cfg = ScanConfig::default();
    cfg.execution.max_requests_per_second = None;
    cfg.execution.redirect = RedirectPolicy::Never;
    cfg
}

#[tokio::test]
async fn sniper_fuzz_matches_status_and_body_and_preserves_other_params() {
    let base = fixture().await;
    let cfg = fast_config();
    let base_request = request(
        &base,
        "GET /search?q=hello&lang=en HTTP/1.1\r\nHost: fixture\r\n\r\n",
    );
    let points = discover_positions(&base_request, &cfg);
    let labels: Vec<String> = points
        .iter()
        .map(|p| format!("{}:{}", p.kind.as_str(), p.name))
        .collect();
    assert!(labels.contains(&"param_url:q".to_string()), "{labels:?}");
    assert!(labels.contains(&"param_url:lang".to_string()), "{labels:?}");

    let selected = PositionFilter {
        selectors: vec!["param_url:q".into()],
        ..Default::default()
    }
    .apply(&points)
    .unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name, "q");

    let output = fuzz(
        base_request,
        cfg,
        FuzzOptions {
            positions: selected,
            attack: AttackType::Sniper,
            payload_sets: vec![vec!["hello".into(), "'".into(), "admin".into()]],
            processors: Vec::new(),
            matchers: MatchRules {
                status: vec![500],
                body_contains: vec!["VANE_SQL_ERROR".into()],
                ..Default::default()
            },
            max_cases: None,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(output.target, base);
    assert_eq!(output.attack, AttackType::Sniper);
    assert_eq!(output.positions.len(), 1);
    assert_eq!(output.positions[0].kind, "param_url");
    assert_eq!(output.positions[0].name, "q");
    assert_eq!(output.request_count, 3);
    assert_eq!(output.matched_count, 1);
    assert!(!output.cancelled);
    assert_eq!(
        output.results.iter().map(|r| r.index).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    let matched = &output.results[1];
    assert!(matched.matched);
    assert_eq!(matched.status, Some(500));
    assert_eq!(matched.body_len, Some(34));
    assert!(matched.elapsed_ms.is_some());
    assert_eq!(matched.error, None);
    assert_eq!(
        matched.assignments,
        vec![vane_fuzz::AppliedPayload {
            position: "q".into(),
            kind: "param_url".into(),
            payload: "'".into(),
        }]
    );

    for (idx, payload) in [(0usize, "hello"), (2usize, "admin")] {
        let row = &output.results[idx];
        assert!(!row.matched, "payload {payload} must not match");
        assert_eq!(row.status, Some(200));
        assert_eq!(row.error, None);
        assert_eq!(row.assignments[0].payload, payload);
    }
}

#[tokio::test]
async fn multi_position_attacks_compose_requests_through_the_stack() {
    let base = fixture().await;
    let make_positions = |cfg: &ScanConfig| {
        let base_request = request(&base, "GET /both?a=1&b=2 HTTP/1.1\r\nHost: fixture\r\n\r\n");
        let points = discover_positions(&base_request, cfg);
        let selected = PositionFilter {
            selectors: vec!["param_url:a".into(), "param_url:b".into()],
            ..Default::default()
        }
        .apply(&points)
        .unwrap();
        (base_request, selected)
    };
    let cfg = fast_config();

    // Battering ram: the same payload goes into both positions.
    let (base_request, selected) = make_positions(&cfg);
    let ram = fuzz(
        base_request,
        cfg.clone(),
        FuzzOptions {
            positions: selected,
            attack: AttackType::BatteringRam,
            payload_sets: vec![vec!["hit".into(), "miss".into()]],
            processors: Vec::new(),
            matchers: MatchRules {
                status: vec![500],
                body_contains: vec!["BOTH_HIT".into()],
                ..Default::default()
            },
            max_cases: None,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(ram.request_count, 2);
    assert_eq!(ram.matched_count, 1);
    assert!(ram.results[0].matched);
    assert_eq!(ram.results[0].assignments.len(), 2);
    assert_eq!(ram.results[0].assignments[0].payload, "hit");
    assert_eq!(ram.results[0].assignments[1].payload, "hit");
    assert!(!ram.results[1].matched);
    assert_eq!(ram.results[1].status, Some(200));

    // Pitchfork: one payload set per position in lockstep.
    let (base_request, selected) = make_positions(&cfg);
    let pitchfork = fuzz(
        base_request,
        cfg.clone(),
        FuzzOptions {
            positions: selected,
            attack: AttackType::Pitchfork,
            payload_sets: vec![vec!["hit".into()], vec!["hit".into()]],
            processors: Vec::new(),
            matchers: MatchRules {
                status: vec![500],
                ..Default::default()
            },
            max_cases: None,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(pitchfork.request_count, 1);
    assert_eq!(pitchfork.matched_count, 1);
    assert_eq!(pitchfork.results[0].status, Some(500));

    // Cluster bomb: single shared set reused at every position (2x2 = 4).
    let (base_request, selected) = make_positions(&cfg);
    let cluster = fuzz(
        base_request,
        cfg,
        FuzzOptions {
            positions: selected,
            attack: AttackType::ClusterBomb,
            payload_sets: vec![vec!["hit".into(), "miss".into()]],
            processors: Vec::new(),
            matchers: MatchRules {
                status: vec![500],
                ..Default::default()
            },
            max_cases: Some(10),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(cluster.request_count, 4);
    assert_eq!(cluster.matched_count, 1);
    assert!(cluster.results[0].matched);
    assert_eq!(cluster.results[0].assignments[0].payload, "hit");
    assert_eq!(cluster.results[0].assignments[1].payload, "hit");
    for row in &cluster.results[1..] {
        assert!(!row.matched);
    }
}

#[tokio::test]
async fn matchers_handle_headers_regex_any_not_and_size() {
    let base = fixture().await;
    let cfg = fast_config();
    let base_request = request(
        &base,
        "GET /probe?q=hello HTTP/1.1\r\nHost: fixture\r\n\r\n",
    );
    let points = discover_positions(&base_request, &cfg);
    let selected = PositionFilter {
        selectors: vec!["q".into()],
        ..Default::default()
    }
    .apply(&points)
    .unwrap();
    let rules = MatchRules {
        status: vec![200],
        body_size: vec![9],
        body_contains_any: vec!["missing".into(), "alpha".into()],
        body_not_contains: vec!["denied".into()],
        body_regex: vec![r"alpha \d+".into()],
        header_contains: BTreeMap::from([("x-fuzz".to_string(), vec!["ready".to_string()])]),
        ..Default::default()
    };
    let output = fuzz(
        base_request,
        cfg,
        FuzzOptions {
            positions: selected,
            attack: AttackType::Sniper,
            payload_sets: vec![vec!["x".into()]],
            processors: Vec::new(),
            matchers: rules,
            max_cases: None,
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(output.request_count, 1);
    assert_eq!(output.matched_count, 1);
    assert!(output.results[0].matched);
    assert_eq!(output.results[0].body_len, Some(9));
}
