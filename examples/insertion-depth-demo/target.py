#!/usr/bin/env python3
"""Demo target with two sinks that flat scanning cannot reach.

`/proxy` decodes its `next` parameter and renders the `q` inside that
forwarded URL — a nested parameter. `/profile` reads `tenant` only from a
Cookie header and ignores the query string — a parameter that has to be moved
between locations to be tested.
"""
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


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
        q = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/":
            self._send(
                "<html>"
                "<a href='/proxy?next=%2Fsearch%3Fq%3Dhello'>proxy</a>"
                "<a href='/profile?tenant=guest'>profile</a>"
                "</html>"
            )
        elif parsed.path == "/proxy":
            next_url = q.get("next", [""])[0]
            if "/search?q=" in next_url:
                inner = urllib.parse.parse_qs(
                    urllib.parse.urlparse(next_url).query
                ).get("q", [""])[0]
                self._send(f"<html><p>{inner}</p></html>")
            else:
                self._send("<html><p>ok</p></html>")
        elif parsed.path == "/profile":
            cookies = {}
            for part in self.headers.get("Cookie", "").split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    cookies[k.strip()] = v.strip()
            tenant = cookies.get("tenant")
            self._send(f"<html><p>{tenant}</p></html>" if tenant else "<html><p>ok</p></html>")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18087
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"insertion-depth demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
