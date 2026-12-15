#!/usr/bin/env python3
"""Demo target for delta scans.

Three endpoints reflect `q` on purpose:

- `/stable` always reflects raw (persists across runs)
- `/flaky` reflects raw in `vulnerable` mode, escapes in `fixed` mode (resolved)
- `/fresh` escapes in `vulnerable` mode, reflects raw in `fixed` mode (new)

Run with `vulnerable` (default) first, then restart with `fixed` and rescan
into the same `--store` database.
"""
import html
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def make_handler(fixed):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            if parsed.path == "/":
                self._send(
                    "<html>"
                    "<a href='/stable?q=hello'>stable</a>"
                    "<a href='/flaky?q=hello'>flaky</a>"
                    "<a href='/fresh?q=hello'>fresh</a>"
                    "</html>"
                )
            elif parsed.path == "/stable":
                self._send(f"<html><p>{q}</p></html>")
            elif parsed.path == "/flaky":
                body = html.escape(q) if fixed else q
                self._send(f"<html><p>{body}</p></html>")
            elif parsed.path == "/fresh":
                body = q if fixed else html.escape(q)
                self._send(f"<html><p>{body}</p></html>")
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    return Handler


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18088
    fixed = len(sys.argv) > 2 and sys.argv[2] == "fixed"
    mode = "fixed" if fixed else "vulnerable"
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(fixed))
    print(f"delta demo target ({mode}) on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
