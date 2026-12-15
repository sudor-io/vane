#!/usr/bin/env python3
"""Demo target with a planted stored-XSS sink.

`/save?comment=` persists the value and `/` renders it raw, so a payload
submitted once detonates for every visitor. `/safe` persists but HTML-escapes
the value, and `/echo` only reflects without storing — neither should produce a
stored-XSS finding.
"""
import html
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RAW_STORE = []
SAFE_STORE = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ct="text/html"):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/":
            items = "".join(f"<li>{c}</li>" for c in RAW_STORE)
            items += "".join(f"<li>{c}</li>" for c in SAFE_STORE)
            links = (
                "<a href='/save?comment=seed'>save</a>"
                "<a href='/safe?comment=seed'>safe</a>"
                "<a href='/echo?text=seed'>echo</a>"
            )
            self._send(f"<html><body>{links}<ul>{items}</ul></body></html>")
        elif parsed.path == "/save":
            RAW_STORE.append(q.get("comment", [""])[0])
            self._send("<html><p>saved</p></html>")
        elif parsed.path == "/safe":
            SAFE_STORE.append(html.escape(q.get("comment", [""])[0]))
            self._send("<html><p>saved</p></html>")
        elif parsed.path == "/echo":
            text = q.get("text", [""])[0]
            self._send(f"<html><p>{text}</p></html>")
        else:
            self._send("", "text/plain")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18086
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"stored-XSS demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
