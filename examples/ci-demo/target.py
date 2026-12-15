#!/usr/bin/env python3
"""Demo target for CI mode: one reflected-XSS parameter on `/vuln`."""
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
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18090
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"CI demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
