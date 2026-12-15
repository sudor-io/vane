//! End-to-end MCP tests: a real rmcp client talks to `VaneMcp` over an
//! in-memory duplex transport, exercising tool discovery, background scan
//! tasks, cancellation, finding queries, DSL validation/execution, and the
//! shared OAST listener.

use std::time::Duration;

use rmcp::model::{CallToolRequestParams, CallToolResult, ClientConfig};
use rmcp::service::{RoleClient, RunningService};
use rmcp::{ClientHandler, ServiceExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

use vane_core::ScanConfig;
use vane_mcp::{TaskStatus, VaneMcp};

#[derive(Debug, Clone, Default)]
struct TestClient;

impl ClientHandler for TestClient {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::default()
    }
}

struct Harness {
    client: RunningService<RoleClient, TestClient>,
    server_task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Harness {
    async fn start(server: VaneMcp) -> Self {
        let (server_transport, client_transport) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            server.serve(server_transport).await?.waiting().await?;
            anyhow::Ok(())
        });
        let client = TestClient
            .serve(client_transport)
            .await
            .expect("client handshake");
        Self {
            client,
            server_task,
        }
    }

    async fn call(&self, name: &str, args: Value) -> CallToolResult {
        let arguments = args.as_object().cloned().unwrap_or_default();
        self.client
            .call_tool(CallToolRequestParams::new(name.to_string()).with_arguments(arguments))
            .await
            .unwrap_or_else(|e| panic!("calling tool {name}: {e}"))
    }

    async fn call_ok(&self, name: &str, args: Value) -> Value {
        let result = self.call(name, args).await;
        assert_ne!(
            result.is_error,
            Some(true),
            "tool {name} failed: {}",
            result_text(&result)
        );
        tool_json(&result)
    }

    async fn shutdown(self) {
        self.client.cancel().await.expect("client cancel");
        timeout(Duration::from_secs(5), self.server_task)
            .await
            .expect("server shutdown timed out")
            .expect("server task join")
            .expect("server task result");
    }
}

fn tool_json(result: &CallToolResult) -> Value {
    if let Some(value) = &result.structured_content {
        return value.clone();
    }
    let text = result_text(result);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("tool result is not JSON ({e}): {text}"))
}

fn result_text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text())
        .map(|t| t.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn error_text(result: &CallToolResult) -> String {
    assert_eq!(result.is_error, Some(true), "expected a tool error");
    result_text(result)
}

fn fast_server() -> VaneMcp {
    let mut cfg = ScanConfig::default();
    cfg.execution.max_requests_per_second = None;
    VaneMcp::with_config(cfg, None)
}

fn resp_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn fetch(url: &str) {
    let Some(rest) = url.strip_prefix("http://") else {
        return;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h, port),
            Err(_) => return,
        },
        None => (authority, 80),
    };
    let Ok(mut stream) = tokio::net::TcpStream::connect((host, port)).await else {
        return;
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(req.as_bytes()).await;
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf).await;
}

/// Fixture mirroring the DSL demo: reflected XSS on `/vuln`, SQL signature on
/// `/sqli`, escaped echo on `/echo`, and a loopback fetcher on `/proxy`.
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
                    "/" => resp_ok(
                        "<html>\
                         <a href='/vuln?q=hello'>vuln</a>\
                         <a href='/sqli?q=hello'>sqli</a>\
                         <a href='/echo?token=hello'>echo</a>\
                         <a href='/proxy?endpoint=hello'>proxy</a>\
                         </html>",
                    ),
                    "/vuln" => {
                        let q = param("q");
                        resp_ok(&format!("<html><p>{q}</p></html>"))
                    }
                    "/sqli" => {
                        let q = param("q");
                        if q.contains('\'') {
                            resp_ok("<html><p>VANE_SQL_SIGNATURE: syntax failure</p></html>")
                        } else {
                            resp_ok("<html><p>ok</p></html>")
                        }
                    }
                    "/echo" => {
                        let token = param("token");
                        resp_ok(&format!("<html><p>{}</p></html>", html_escape(&token)))
                    }
                    "/proxy" => {
                        let endpoint = param("endpoint");
                        if endpoint.starts_with("http://127.0.0.1:") {
                            fetch(&endpoint).await;
                            resp_ok("<html><p>fetched</p></html>")
                        } else {
                            resp_ok("<html><p>ok</p></html>")
                        }
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

/// Slow fixture: the linked page takes 500ms so a stop request lands while the
/// scan is still running.
async fn slow_fixture() -> String {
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
                let out = match path {
                    "/" => resp_ok("<html><a href='/slow?q=hello'>slow</a></html>"),
                    "/slow" => {
                        sleep(Duration::from_millis(500)).await;
                        resp_ok("<html><p>ok</p></html>")
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                };
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    format!("http://{}:{}/", addr.ip(), addr.port())
}

async fn wait_for_task(h: &Harness, task_id: u64, want: TaskStatus) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let want_label = serde_json::to_value(want).unwrap();
    loop {
        let detail = h.call_ok("get_task", json!({"task_id": task_id})).await;
        if detail["task"]["status"] == want_label {
            return detail;
        }
        let status = detail["task"]["status"].as_str().unwrap_or_default();
        if matches!(status, "failed" | "cancelled" | "completed") {
            panic!("task {task_id} reached {status}, expected {want:?}: {detail}");
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for task {task_id} to reach {want:?}; last: {detail}"
        );
        sleep(Duration::from_millis(25)).await;
    }
}

const DSL: &str = r#"
id: dsl.sqli-signature
issue_def_id: 1049088
phase: A2
confidence: firm
insertion_kinds: [param_url]
probes:
  - payload: "'"
    detail: "Single quote on '{param}' triggered the synthetic SQL error signature."
    match:
      status: [200]
      body_contains: ["VANE_SQL_SIGNATURE"]
---
id: dsl.marker-echo
issue_def_id: 9000001
phase: A2
confidence: firm
name: "Reflected marker (declarative)"
severity: medium
remediation: "Escape or reject reflected marker input."
cwe: ["CWE-74"]
skip_parameters: [q, endpoint]
probes:
  - payload: "{marker}"
    match:
      body_contains_marker: true
---
id: dsl.ssrf-callback
issue_def_id: 3146256
phase: A2
confidence: certain
insertion_kinds: [param_url]
skip_parameters: [q, token]
detail: "Callback received for parameter '{param}' from the injected URL."
probes:
  - payload: "{oast}"
    match:
      oast: true
"#;

#[tokio::test]
async fn tools_discovered_and_dsl_validated() {
    let h = Harness::start(fast_server()).await;

    let tools = h.client.list_tools(None).await.unwrap().tools;
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            "get_task",
            "list_oast_interactions",
            "list_presets",
            "list_tasks",
            "mint_oast_payload",
            "query_findings",
            "run_dsl_checks",
            "start_scan",
            "stop_task",
            "validate_dsl_checks",
        ],
        "unexpected MCP tool surface"
    );
    let start = tools.iter().find(|t| t.name == "start_scan").unwrap();
    let schema = &start.input_schema;
    assert_eq!(schema["required"], json!(["url"]));
    assert!(schema["properties"]["checks"].is_object());

    let presets = h.call_ok("list_presets", json!({})).await;
    assert_eq!(presets["count"], 6);
    let preset_list = presets["presets"].as_array().unwrap();
    let ids: Vec<&str> = preset_list
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["passive", "light", "medium", "intrusive", "ci", "deep"]
    );
    let light = preset_list.iter().find(|p| p["id"] == "light").unwrap();
    assert_eq!(light["default"], true);
    assert_eq!(light["featured"], true);
    assert_eq!(light["name"], "Light active");
    assert!(light["uuid"].as_str().unwrap().len() == 36);
    assert!(light["phases"].as_array().unwrap().contains(&json!("A2")));
    let deep = preset_list.iter().find(|p| p["id"] == "deep").unwrap();
    assert!(deep["phases"].as_array().unwrap().contains(&json!("A5")));
    let bad_preset = h
        .call(
            "start_scan",
            json!({"url": "http://127.0.0.1:1/", "preset": "nope"}),
        )
        .await;
    assert!(
        error_text(&bad_preset).contains("unknown preset 'nope'"),
        "{}",
        error_text(&bad_preset)
    );

    let validated = h.call_ok("validate_dsl_checks", json!({"yaml": DSL})).await;
    assert_eq!(validated["count"], 3);
    let checks = validated["checks"].as_array().unwrap();
    assert_eq!(checks[0]["id"], "dsl.sqli-signature");
    assert_eq!(checks[0]["issue_def_id"], 1049088);
    assert_eq!(checks[0]["phase"], "A2");
    assert_eq!(checks[0]["uses_oast"], false);
    assert_eq!(checks[2]["id"], "dsl.ssrf-callback");
    assert_eq!(checks[2]["uses_oast"], true);

    let bad = h
        .call("validate_dsl_checks", json!({"yaml": "id: nope\nissue_def_id: 1049088\nphase: A2\nprobes:\n  - payload: x\n    match:\n      status: [200]\n"}))
        .await;
    assert!(error_text(&bad).contains("dsl."), "{}", error_text(&bad));

    let unknown = h
        .call(
            "validate_dsl_checks",
            json!({"yaml": "id: dsl.unknown\nissue_def_id: 9999999\nphase: A2\nprobes:\n  - payload: x\n    match:\n      status: [200]\n"}),
        )
        .await;
    assert!(
        error_text(&unknown).contains("unknown issue_def_id 9999999"),
        "{}",
        error_text(&unknown)
    );

    let empty = h.call("validate_dsl_checks", json!({})).await;
    assert!(
        error_text(&empty).contains("at least one check"),
        "{}",
        error_text(&empty)
    );

    let listed = h.call_ok("list_tasks", json!({})).await;
    assert_eq!(listed["count"], 0);

    h.shutdown().await;
}

#[tokio::test]
async fn start_scan_poll_and_query_findings() {
    let base = fixture().await;
    let h = Harness::start(fast_server()).await;

    let started = h.call_ok("start_scan", json!({"url": base})).await;
    let task_id = started["task_id"].as_u64().expect("task id");
    assert_eq!(started["status"], "running");
    assert_eq!(started["target"], base);
    assert!(started["started_at_ms"].as_u64().unwrap() > 0);

    let detail = wait_for_task(&h, task_id, TaskStatus::Completed).await;
    let task = &detail["task"];
    assert_eq!(task["status"], "completed");
    assert!(task["pages"].as_u64().unwrap() >= 4, "pages: {task}");
    assert!(task["findings_count"].as_u64().unwrap() >= 1);
    assert!(task["finished_at_ms"].as_u64().is_some());
    assert!(task["error"].is_null());
    let progress = detail["progress"].as_array().unwrap();
    assert!(!progress.is_empty());
    assert!(
        progress.iter().any(|p| p
            .as_str()
            .unwrap_or("")
            .contains("findings after consolidation")),
        "progress missing: {progress:?}"
    );

    let all = h
        .call_ok("query_findings", json!({"task_id": task_id}))
        .await;
    assert_eq!(all["task_id"], task_id);
    assert_eq!(all["status"], "completed");
    let total = all["total"].as_u64().unwrap();
    assert!(total >= 1);
    assert_eq!(all["count"].as_u64().unwrap(), total);
    let xss = all["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["issue_def_id"] == 2097920)
        .unwrap_or_else(|| panic!("missing reflected-XSS finding: {all}"));
    assert_eq!(xss["url"], format!("{base}vuln?q=hello"));
    assert_eq!(xss["parameter"], "q");
    assert_eq!(xss["severity"], "high");
    assert_eq!(xss["confidence"], "certain");
    assert!(xss["evidence_count"].as_u64().unwrap() >= 2);
    assert!(xss["detail"].as_str().unwrap().contains("q"));
    assert!(!xss["remediation"].as_str().unwrap().is_empty());

    // Default task selection uses the most recently completed task.
    let defaulted = h.call_ok("query_findings", json!({})).await;
    assert_eq!(defaulted["task_id"], task_id);
    assert_eq!(defaulted["count"], total);

    // Filters: severity, confidence, issue id, URL substring, parameter.
    let filtered = h
        .call_ok(
            "query_findings",
            json!({
                "severity": "high",
                "confidence": "certain",
                "issue_def_id": 2097920,
                "url_contains": "/VULN",
                "parameter": "Q"
            }),
        )
        .await;
    assert_eq!(filtered["count"], 1);
    assert_eq!(filtered["findings"][0]["issue_def_id"], 2097920);

    let none = h
        .call_ok(
            "query_findings",
            json!({"issue_def_id": 2097920, "severity": "low"}),
        )
        .await;
    assert_eq!(none["count"], 0);
    assert_eq!(none["total"], total);

    let no_match = h
        .call_ok(
            "query_findings",
            json!({"url_contains": "/does-not-exist", "parameter": "zzz"}),
        )
        .await;
    assert_eq!(no_match["count"], 0);

    // Task views and status filters.
    let listed = h.call_ok("list_tasks", json!({})).await;
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["tasks"][0]["task_id"], task_id);
    let completed = h
        .call_ok("list_tasks", json!({"status": "completed"}))
        .await;
    assert_eq!(completed["count"], 1);
    let running = h.call_ok("list_tasks", json!({"status": "running"})).await;
    assert_eq!(running["count"], 0);

    // Stopping a finished task is idempotent and returns its current state.
    let stopped = h.call_ok("stop_task", json!({"task_id": task_id})).await;
    assert_eq!(stopped["status"], "completed");

    // Invalid arguments produce readable tool errors.
    let bad = h.call("get_task", json!({"task_id": 999})).await;
    assert!(error_text(&bad).contains("unknown task_id 999"));
    let bad = h.call("list_tasks", json!({"status": "bogus"})).await;
    assert!(error_text(&bad).contains("invalid status 'bogus'"));
    let bad = h
        .call("query_findings", json!({"severity": "critical"}))
        .await;
    assert!(error_text(&bad).contains("invalid severity 'critical'"));
    let bad = h
        .call("query_findings", json!({"confidence": "maybe"}))
        .await;
    assert!(error_text(&bad).contains("invalid confidence 'maybe'"));
    let bad = h.call("start_scan", json!({"url": "not a url"})).await;
    assert!(error_text(&bad).contains("invalid url"));

    h.shutdown().await;
}

#[tokio::test]
async fn stop_task_cancels_running_scan() {
    let base = slow_fixture().await;
    let h = Harness::start(fast_server()).await;

    let started = h.call_ok("start_scan", json!({"url": base})).await;
    let task_id = started["task_id"].as_u64().unwrap();

    let stop = h.call_ok("stop_task", json!({"task_id": task_id})).await;
    assert!(
        stop["status"] == "cancelling" || stop["status"] == "cancelled",
        "unexpected immediate stop status: {stop}"
    );

    let detail = wait_for_task(&h, task_id, TaskStatus::Cancelled).await;
    assert_eq!(detail["task"]["status"], "cancelled");
    assert!(detail["task"]["finished_at_ms"].as_u64().is_some());
    assert!(
        detail["progress"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str() == Some("cancelled")),
        "missing cancellation progress: {}",
        detail["progress"]
    );

    // Cancelled tasks are visible under the cancelled filter.
    let cancelled = h
        .call_ok("list_tasks", json!({"status": "cancelled"}))
        .await;
    assert_eq!(cancelled["count"], 1);
    assert_eq!(cancelled["tasks"][0]["task_id"], task_id);

    h.shutdown().await;
}

#[tokio::test]
async fn run_dsl_checks_end_to_end_with_oast() {
    let base = fixture().await;
    let h = Harness::start(fast_server()).await;

    let started = h
        .call_ok(
            "run_dsl_checks",
            json!({"url": base, "yaml": DSL, "oast_enabled": true}),
        )
        .await;
    let task_id = started["task_id"].as_u64().unwrap();
    assert_eq!(started["status"], "running");
    let checks = started["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 3);
    assert_eq!(checks[2]["id"], "dsl.ssrf-callback");
    assert_eq!(checks[2]["phase"], "A2");
    assert_eq!(checks[2]["uses_oast"], true);

    wait_for_task(&h, task_id, TaskStatus::Completed).await;

    let sqli = h
        .call_ok(
            "query_findings",
            json!({"task_id": task_id, "issue_def_id": 1049088}),
        )
        .await;
    let sqli = sqli["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["url"].as_str().unwrap().contains("/sqli"))
        .unwrap_or_else(|| panic!("missing DSL SQLi finding: {sqli}"));
    assert_eq!(sqli["parameter"], "q");
    assert!(
        sqli["detail"]
            .as_str()
            .unwrap()
            .contains("Single quote on 'q' triggered the synthetic SQL error signature."),
        "detail template not expanded: {sqli}"
    );

    let marker = h
        .call_ok(
            "query_findings",
            json!({"task_id": task_id, "issue_def_id": 9000001}),
        )
        .await;
    let marker = &marker["findings"][0];
    assert_eq!(marker["name"], "Reflected marker (declarative)");
    assert_eq!(marker["severity"], "medium");
    assert_eq!(marker["parameter"], "token");
    assert_eq!(
        marker["remediation"],
        "Escape or reject reflected marker input."
    );
    assert!(marker["cwe"].as_array().unwrap().contains(&json!("CWE-74")));
    assert!(marker["detail"].as_str().unwrap().contains("vaneDsl"));

    let oast = h
        .call_ok(
            "query_findings",
            json!({"task_id": task_id, "issue_def_id": 3146256}),
        )
        .await;
    let oast = oast["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["url"].as_str().unwrap().contains("/proxy"))
        .unwrap_or_else(|| panic!("missing DSL OAST finding: {oast}"));
    assert_eq!(oast["parameter"], "endpoint");
    assert_eq!(oast["confidence"], "certain");
    assert!(oast["oast_count"].as_u64().unwrap() >= 1);
    let interactions = oast["oast"].as_array().unwrap();
    assert!(interactions.iter().any(|i| i["protocol"] == "http"));
    assert!(!interactions[0]["payload_id"].as_str().unwrap().is_empty());
    assert!(!interactions[0]["detail"].as_str().unwrap().is_empty());

    // Invalid DSL paths surface a validation error before spawning a task.
    let bad = h
        .call(
            "run_dsl_checks",
            json!({"url": base, "paths": ["/definitely/not/a/check.yaml"]}),
        )
        .await;
    assert!(
        error_text(&bad).contains("reading") || error_text(&bad).contains("No such file"),
        "{}",
        error_text(&bad)
    );
    let tasks = h.call_ok("list_tasks", json!({})).await;
    assert_eq!(
        tasks["count"], 1,
        "failed DSL invocation must not create a task"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn mint_oast_payload_and_observe_interactions() {
    let h = Harness::start(fast_server()).await;

    let before = h.call_ok("list_oast_interactions", json!({})).await;
    assert_eq!(before["active"], false);
    assert_eq!(before["count"], 0);

    let minted = h
        .call_ok("mint_oast_payload", json!({"count": 2, "label": "probe"}))
        .await;
    assert_eq!(minted["zone"], "oast.vane.test");
    assert_eq!(minted["count"], 2);
    let payloads = minted["payloads"].as_array().unwrap();
    assert_eq!(payloads.len(), 2);
    let id0 = payloads[0]["id"].as_str().unwrap().to_string();
    let id1 = payloads[1]["id"].as_str().unwrap().to_string();
    assert_ne!(id0, id1);
    assert!(payloads[0]["domain"]
        .as_str()
        .unwrap()
        .starts_with(&format!("{id0}.")));
    assert!(payloads[0]["url"]
        .as_str()
        .unwrap()
        .starts_with("http://127.0.0.1:"));

    let active = h.call_ok("list_oast_interactions", json!({})).await;
    assert_eq!(active["active"], true);
    assert_eq!(active["zone"], "oast.vane.test");
    assert_eq!(active["count"], 0);

    // Trigger one minted payload: the loopback URL carries the id in the path.
    let url: url::Url = payloads[0]["url"].as_str().unwrap().parse().unwrap();
    let host = url.host_str().unwrap().to_string();
    let port = url.port().unwrap();
    let path = url.path().to_string();
    let mut stream = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let seen = h.call_ok("list_oast_interactions", json!({})).await;
        let interactions = seen["interactions"].as_array().unwrap();
        if let Some(row) = interactions
            .iter()
            .find(|i| i["payload_id"].as_str() == Some(id0.as_str()))
        {
            assert_eq!(row["protocol"], "http");
            assert!(!row["remote"].as_str().unwrap().is_empty());
            assert_eq!(row["detail"], format!("GET {path}"));
            assert!(
                interactions
                    .iter()
                    .all(|i| i["payload_id"].as_str() != Some(id1.as_str())),
                "unrelated payload id recorded: {seen}"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "callback not observed: {seen}"
        );
        sleep(Duration::from_millis(25)).await;
    }

    let bad = h.call("mint_oast_payload", json!({"count": 0})).await;
    assert!(error_text(&bad).contains("count must be between 1 and 32"));
    let bad = h.call("mint_oast_payload", json!({"count": 33})).await;
    assert!(error_text(&bad).contains("count must be between 1 and 32"));

    h.shutdown().await;
}
