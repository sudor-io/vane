#!/usr/bin/env python3
"""Demo target for scan resume.

`/` links two query-reflecting pages (`/vuln?q=hello`, `/notes?q=hello`).
Interrupting a store-backed scan leaves phase checkpoints behind; re-running
with `--resume` skips completed crawl/passive work and finishes the audit.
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

    def _page(self, path, q):
        if path == "/":
            self._send(
                200,
                "<html>"
                "<a href='/vuln?q=hello'>vuln</a>"
                "<a href='/notes?q=hello'>notes</a>"
                "</html>",
            )
        elif path in ("/vuln", "/notes"):
            self._send(200, f"<html><p>{q}</p></html>")
        else:
            self._send(404, "")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
        self._page(parsed.path, q)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18089
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"resume demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
