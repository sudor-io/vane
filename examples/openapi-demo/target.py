#!/usr/bin/env python3
"""OpenAPI API-scanning demo fixture.

The front page links nowhere. Two unlinked API operations are described only
in openapi.yaml:

  GET  /api/v1/users?search=...   (SQL error on quote-bearing search)
  POST /api/v1/notes              (JSON body {"title": ...}; SQL error on
                                   quote-bearing title)

Without --openapi the scan only sees `/`; with --openapi the spec seeds both
operations and the active checks confirm the SQL errors in query and JSON body
parameters.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18310
SQL_ERROR = (
    '{"error":"you have an error in your sql syntax near \'1\'"}'
)


def suspicious(value):
    return "'" in value or '"' in value or "OR 1=1" in value.upper()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("[target] " + (fmt % args) + "\n")

    def send_json(self, status, body):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = "<html><body>API docs are not linked from here</body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path == "/api/v1/users":
            search = parse_qs(parsed.query).get("search", [""])[0]
            if suspicious(search):
                self.send_json(500, SQL_ERROR)
            else:
                self.send_json(200, '{"users":[]}')
            return
        if parsed.path == "/robots.txt":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_json(404, '{"error":"not found"}')

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        if parsed.path == "/api/v1/notes":
            try:
                title = json.loads(raw.decode("utf-8") or "{}").get("title", "")
            except (ValueError, AttributeError):
                title = ""
            if suspicious(title):
                self.send_json(500, SQL_ERROR)
            else:
                self.send_json(200, '{"ok":true}')
            return
        self.send_json(404, '{"error":"not found"}')


if __name__ == "__main__":
    print(f"OpenAPI API demo target on http://127.0.0.1:{PORT}/")
    print("  spec: examples/openapi-demo/openapi.yaml")
    print("  unlinked API: GET /api/v1/users?search=... and POST /api/v1/notes")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
