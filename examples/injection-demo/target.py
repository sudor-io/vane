#!/usr/bin/env python3
"""Demo target that renders user input as a server-side template.

The `/render` endpoint evaluates arithmetic expressions in the syntaxes the
scanner probes; `/reflect` echoes input without evaluating it (negative
control). This is a planted bug, not a real engine.
"""
import re
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXPRESSIONS = [
    re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}"),
    re.compile(r"<%=\s*(\d+)\s*\*\s*(\d+)\s*%>"),
    re.compile(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),
    re.compile(r"\*\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),
    re.compile(r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),
    re.compile(r"\[\[\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}\]\]"),
    re.compile(r"#set\(\$vane=(\d+)\*(\d+)\)\$\{vane\}"),
]


def render(value):
    for pattern in EXPRESSIONS:
        value = pattern.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), value)
    return value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/":
            self._send(
                "<html><a href='/render?name=hello'>render</a>"
                "<a href='/reflect?text=hello'>reflect</a></html>"
            )
        elif parsed.path == "/render":
            self._send(f"<html><p>{render(q.get('name', [''])[0])}</p></html>")
        elif parsed.path == "/reflect":
            self._send(f"<html><p>{q.get('text', [''])[0]}</p></html>")
        else:
            self._send("", status=404)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18083
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"injection demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
