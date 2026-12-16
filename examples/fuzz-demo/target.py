#!/usr/bin/env python3
"""Fuzzer demo target.

`/search?q=` returns 500 with `VANE_SQL_ERROR` when the value contains a single
quote; otherwise it returns 200.
"""
import html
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
        if parsed.path == "/search":
            if "'" in q:
                self._send(500, "VANE_SQL_ERROR: unclosed quotation")
            else:
                self._send(200, f"<html><p>results for {html.escape(q)}</p></html>")
        else:
            self._send(404, "")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18094
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"fuzz demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
