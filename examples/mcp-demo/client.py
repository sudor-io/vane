#!/usr/bin/env python3
"""Drive `vane mcp` over stdio against the demo target.

Usage:
    python3 examples/mcp-demo/client.py http://127.0.0.1:18092/ [vane-binary]

The client speaks newline-delimited JSON-RPC directly (stdlib only):
initialize -> tools/list -> validate_dsl_checks -> run_dsl_checks ->
get_task poll -> query_findings -> mint_oast_payload -> list_oast_interactions.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

CHECKS = """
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
"""


class McpClient:
    def __init__(self, vane, preset):
        self.proc = subprocess.Popen(
            [vane, "mcp", "--preset", preset],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.next_id = 1

    def _send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def rpc(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read()
                raise SystemExit(f"vane mcp closed stdout unexpectedly:\n{err}")
            reply = json.loads(line)
            if reply.get("id") != rid:
                continue
            if "error" in reply:
                raise SystemExit(f"{method} failed: {reply['error']}")
            return reply["result"]

    def call(self, name, arguments=None):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments or {}})
        if result.get("isError"):
            text = "\n".join(c.get("text", "") for c in result.get("content", []))
            raise SystemExit(f"tool {name} failed: {text}")
        if "structuredContent" in result:
            return result["structuredContent"]
        text = "\n".join(c.get("text", "") for c in result.get("content", []))
        return json.loads(text)

    def close(self):
        self.proc.stdin.close()
        try:
            rc = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        stderr = self.proc.stderr.read()
        return rc, stderr


def main():
    if len(sys.argv) < 2:
        print(
            "usage: client.py <target-url> [vane-binary]",
            file=sys.stderr,
        )
        sys.exit(2)
    target = sys.argv[1]
    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(os.path.dirname(here))
    vane = sys.argv[2] if len(sys.argv) > 2 else os.environ.get(
        "VANE_BIN", os.path.join(repo_root, "target", "release", "vane")
    )
    preset = os.path.join(here, "preset.toml")

    client = McpClient(vane, preset)
    try:
        init = client.rpc(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "vane-mcp-demo", "version": "0.1"},
            },
        )
        server = init["serverInfo"]
        print(f"connected to {server['name']} {server['version']}")
        client.notify("notifications/initialized")

        tools = client.rpc("tools/list", {})["tools"]
        print("tools:", ", ".join(sorted(t["name"] for t in tools)))

        presets = client.call("list_presets", {})
        print("presets:", ", ".join(p["id"] for p in presets["presets"]))

        validated = client.call("validate_dsl_checks", {"yaml": CHECKS})
        print(
            f"validated {validated['count']} DSL check(s):",
            ", ".join(c["id"] for c in validated["checks"]),
        )

        started = client.call(
            "run_dsl_checks",
            {"url": target, "yaml": CHECKS, "preset": "ci", "oast_enabled": True},
        )
        task_id = started["task_id"]
        print(f"started task #{task_id} ({started['status']})")

        deadline = time.time() + 30
        while True:
            detail = client.call("get_task", {"task_id": task_id})
            status = detail["task"]["status"]
            if status in ("completed", "cancelled", "failed"):
                break
            if time.time() > deadline:
                raise SystemExit(f"timed out waiting for task #{task_id}")
            time.sleep(0.1)
        task = detail["task"]
        print(
            f"task #{task_id} {status}: {task['pages']} page(s), "
            f"{task['findings_count']} finding(s)"
        )
        if status != "completed":
            raise SystemExit(f"scan ended {status}: {task.get('error')}")

        found = client.call("query_findings", {"task_id": task_id})
        print(f"findings ({found['count']}):")
        for f in found["findings"]:
            print(
                f"  [{f['severity']}] {f['name']} ({f['issue_def_id']}) — "
                f"{f['url']} param={f['parameter']}"
            )
        ids = {f["issue_def_id"] for f in found["findings"]}
        for expected in (2097920, 1049088, 9000001, 3146256):
            if expected not in ids:
                raise SystemExit(f"expected finding {expected} was not reported")
        high = client.call(
            "query_findings", {"task_id": task_id, "severity": "high"}
        )
        print(f"high-severity findings: {high['count']}")

        minted = client.call("mint_oast_payload", {"count": 1, "label": "mcp-demo"})
        payload = minted["payloads"][0]
        print(f"minted OAST payload {payload['id']} -> {payload['url']}")
        with urllib.request.urlopen(payload["url"], timeout=2) as resp:
            resp.read()
        deadline = time.time() + 5
        while True:
            seen = client.call("list_oast_interactions")
            if seen["count"] >= 1:
                row = seen["interactions"][0]
                print(
                    f"observed callback: {row['protocol']} {row['payload_id']} "
                    f"from {row['remote']} ({row['detail']})"
                )
                break
            if time.time() > deadline:
                raise SystemExit("OAST callback was not observed")
            time.sleep(0.05)

        tasks = client.call("list_tasks", {})
        print(f"tasks: {tasks['count']}")
    finally:
        rc, stderr = client.close()
    if rc != 0:
        raise SystemExit(f"vane mcp exited {rc}:\n{stderr}")
    print("ok")


if __name__ == "__main__":
    main()
