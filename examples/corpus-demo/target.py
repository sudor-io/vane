#!/usr/bin/env python3
"""Demo target for the Phase 5e check-corpus expansion.

Planted issues:
- / (HTML) malformed CSP, missing nosniff/frame protection, cookies without
  SameSite and a __Secure- cookie missing Secure
- /mismatch HTML body served as text/plain
- /cors reflects an arbitrary Origin with credentials
- /jwt accepts a token signed with the weak secret "secret" but rejects forgeries
- /search boolean SQL injection in `id`
- /app.js has a readable /app.js.bak backup
- /graphql exposes introspection and field suggestions
- /upload advertises PUT via OPTIONS
- /.env is publicly readable source/config disclosure
"""
import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEAK_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZGEiLCJyb2xlIjoidXNlciJ9.EhhGbGwT199D9Eogv2IjkrgfO0yvPJWo1sbLoc2v6ho"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/plain", headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for name, value in (headers or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
        self.close_connection = True

    def do_OPTIONS(self):
        if urllib.parse.urlparse(self.path).path == "/upload":
            self._send(200, "", headers=[("Allow", "GET, PUT")])
        else:
            self._send(204, "")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if path == "/graphql":
            if "__schema" in body:
                self._send(
                    200,
                    json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "User"}]}}}),
                    "application/json",
                )
            elif "vaneUnknownField" in body:
                self._send(
                    200,
                    json.dumps({"errors": [{"message": "Cannot query field 'vaneUnknownField'. Did you mean 'user'?"}]}),
                    "application/json",
                )
            else:
                self._send(200, json.dumps({"data": {}}), "application/json")
        else:
            self._send(404, "")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        q = urllib.parse.parse_qs(parsed.query)
        if path == "/":
            body = (
                "<html><body>"
                "<a href='/mismatch'>mismatch</a>"
                "<a href='/cors?x=1'>cors</a>"
                f"<a href='/jwt?t={WEAK_JWT}'>jwt</a>"
                "<a href='/search?id=1'>search</a>"
                "<a href='/app.js'>app.js</a>"
                "<a href='/graphql'>graphql</a>"
                "<a href='/upload'>upload</a>"
                "</body></html>"
            )
            self._send(
                200,
                body,
                "text/html",
                headers=[
                    ("Content-Security-Policy", "default-src 'self"),
                    ("Set-Cookie", "sessionid=demo123456; HttpOnly; Secure"),
                    ("Set-Cookie", "__Secure-sid=abc; Path=/"),
                ],
            )
        elif path == "/mismatch":
            self._send(200, "<!doctype html><html><body>mislabeled</body></html>", "text/plain")
        elif path == "/cors":
            origin = self.headers.get("Origin", "")
            headers = []
            if origin == "https://vane-cors-probe.invalid":
                headers = [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
            self._send(200, "{}", "application/json", headers=headers)
        elif path == "/jwt":
            token = q.get("t", [""])[0]
            if token == WEAK_JWT:
                self._send(200, "ok")
            else:
                self._send(401, "invalid token")
        elif path == "/search":
            ident = q.get("id", [""])[0]
            if "AND 1=2" in ident or "AND '1'='2" in ident:
                self._send(200, "rows: 0")
            else:
                self._send(200, "rows: 1")
        elif path == "/app.js":
            self._send(
                200,
                "console.log('ok');",
                "application/javascript",
                headers=[("X-Content-Type-Options", "nosniff")],
            )
        elif path == "/app.js.bak":
            self._send(200, "const API_KEY = 'demo-secret';", "application/javascript")
        elif path == "/.env":
            self._send(200, "DB_PASSWORD=hunter2\n", "text/plain")
        elif path == "/graphql":
            self._send(200, json.dumps({"data": {}}), "application/json")
        elif path == "/upload":
            self._send(200, "ok")
        else:
            self._send(404, "")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18097
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    print(f"corpus demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
