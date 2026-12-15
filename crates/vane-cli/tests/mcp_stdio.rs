//! CLI smoke test for `vane mcp`: spawns the real binary over stdio, completes
//! the MCP handshake with raw newline-delimited JSON-RPC, and proves stdout
//! stays pure JSON-RPC (startup logging goes to stderr).

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

struct LineReader {
    rx: mpsc::Receiver<String>,
}

impl LineReader {
    fn spawn(stdout: impl Read + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.trim_end().to_string()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Self { rx }
    }

    fn reply(&self, id: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self
                .rx
                .recv_timeout(remaining)
                .unwrap_or_else(|_| panic!("timed out waiting for JSON-RPC reply id {id}"));
            let value: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("non-JSON line on MCP stdout: {line:?} ({e})"));
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                return value;
            }
            // Notifications (e.g. logging/progress) are allowed and ignored.
        }
    }
}

fn send(stdin: &mut impl Write, message: Value) {
    writeln!(stdin, "{}", serde_json::to_string(&message).unwrap()).unwrap();
    stdin.flush().unwrap();
}

fn wait_with_timeout(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("vane mcp did not exit after stdin closed");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn mcp_stdio_handshake_lists_tools_and_calls_one() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vane"))
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning vane mcp");
    let mut stdin = child.stdin.take().unwrap();
    let reader = LineReader::spawn(child.stdout.take().unwrap());
    let mut stderr = child.stderr.take().unwrap();

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "vane-cli-test", "version": "0.1"}
            }
        }),
    );
    let init = reader.reply(1);
    assert_eq!(init["result"]["serverInfo"]["name"], "vane", "{init}");
    assert!(
        init["result"]["capabilities"]["tools"].is_object(),
        "{init}"
    );
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap_or("")
            .contains("start_scan"),
        "{init}"
    );

    send(
        &mut stdin,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    );

    send(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    );
    let listed = reader.reply(2);
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "start_scan",
        "stop_task",
        "list_tasks",
        "list_presets",
        "get_task",
        "query_findings",
        "validate_dsl_checks",
        "run_dsl_checks",
        "mint_oast_payload",
        "list_oast_interactions",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected}: {names:?}"
        );
    }

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "list_tasks", "arguments": {}}
        }),
    );
    let called = reader.reply(3);
    assert_ne!(called["result"]["isError"], true, "{called}");
    assert_eq!(
        called["result"]["structuredContent"]["count"], 0,
        "{called}"
    );

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "list_presets", "arguments": {}}
        }),
    );
    let presets = reader.reply(4);
    assert_ne!(presets["result"]["isError"], true, "{presets}");
    let content = &presets["result"]["structuredContent"];
    assert_eq!(content["count"], 6, "{presets}");
    assert_eq!(content["presets"][0]["id"], "passive", "{presets}");
    assert_eq!(content["presets"][1]["id"], "light", "{presets}");
    assert_eq!(content["presets"][1]["default"], true, "{presets}");

    drop(stdin);
    let status = wait_with_timeout(&mut child);
    let mut err = String::new();
    stderr.read_to_string(&mut err).unwrap();
    assert!(status.success(), "vane mcp exited with {status}: {err}");
    assert!(
        err.contains("vane MCP server on stdio"),
        "startup line should be on stderr: {err}"
    );
}
