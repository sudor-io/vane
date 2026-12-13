#!/usr/bin/env python3
"""Demo target with a login form and an authenticated-only search page."""
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def is_authed(handler):
    for part in handler.headers.get("Cookie", "").split(";"):
        if part.strip() == "sid=ok":
            return True
    return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, status=200, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if path == "/":
            if is_authed(self):
                self._send("Welcome, ada\n<a href='/account?q=hello'>account</a>")
            else:
                self._send("Public\n<a href='/login'>login</a>")
        elif path == "/login":
            self._send("<form method='post' action='/login'>login</form>")
        elif path == "/account":
            if not is_authed(self):
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            value = q.get("q", [""])[0]
            self._send(f"You searched for {value}")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        fields = urllib.parse.parse_qs(body)
        if path == "/login" and fields.get("username") == ["ada"] \
                and fields.get("password") == ["selene"]:
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", "sid=ok; Path=/; HttpOnly")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send("bad credentials", status=401)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18082
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"session demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
