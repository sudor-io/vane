#!/usr/bin/env python3
"""Rewrite-rule demo fixture.

Serves a small site behind an `X-Rewrite-Demo: enabled` header gate:
  /                 link to /portal; reports gate open/closed
  /portal           requires X-Rewrite-Demo: enabled; links to /vuln?q=hello
  /vuln?q=...       reflects q (planted reflected XSS once discovered)

Every response also carries `X-Demo-Response: raw` and an HTML body comment
containing RAW_BODY_MARKER so response rewrite rules are easy to observe.
"""

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18300


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("[target] " + (fmt % args) + "\n")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        gate_open = self.headers.get("X-Rewrite-Demo") == "enabled"

        if path == "/":
            state = "open" if gate_open else "closed"
            body = (
                f"<html><p>gate: {state}</p>"
                "<a href='/portal'>portal</a><!-- RAW_BODY_MARKER --></html>"
            )
            status = 200
        elif path == "/portal":
            if gate_open:
                body = (
                    "<html><a href='/vuln?q=hello'>vuln</a>"
                    "<!-- RAW_BODY_MARKER --></html>"
                )
                status = 200
            else:
                body = "<html>denied<!-- RAW_BODY_MARKER --></html>"
                status = 403
        elif path == "/vuln":
            q = query.get("q", [""])[0]
            body = f"<html><p>{q}</p><!-- RAW_BODY_MARKER --></html>"
            status = 200
        else:
            body = "<html>not found<!-- RAW_BODY_MARKER --></html>"
            status = 404

        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Demo-Response", "raw")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


if __name__ == "__main__":
    print(f"rewrite demo target on http://127.0.0.1:{PORT}/")
    print("  gate: /portal requires header X-Rewrite-Demo: enabled")
    print("  planted reflected XSS: /vuln?q=hello (behind /portal)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
