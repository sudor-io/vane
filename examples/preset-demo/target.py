#!/usr/bin/env python3
"""Tiny reflected-XSS target for the preset-registry demo.

`/` links to `/vuln?q=hello`; `/vuln` echoes `q` unescaped. A passive-only
preset never finds the active XSS; light/ci presets do.
"""
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
        if parsed.path == "/":
            self._send(200, "<html><a href='/vuln?q=hello'>vuln</a></html>")
        elif parsed.path == "/vuln":
            self._send(200, f"<html><p>{q}</p></html>")
        else:
            self._send(404, "")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18093
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"preset demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
