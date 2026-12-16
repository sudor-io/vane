#!/usr/bin/env python3
"""Demo target with planted A5 smuggling / client-side desync behavior.

- POST with Content-Length 4 or 6 + Transfer-Encoding: chunked stalls without a
  response (emulates CL.TE / TE.CL parser disagreement).
- POST whose Content-Length body starts with a GET request receives two
  responses on one connection (emulates response-early client-side desync).
"""
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()
        self.close_connection = True

    def do_GET(self):
        if self.path.split("?")[0] == "/":
            self._send(200, "<html><body><h1>smuggling demo</h1></body></html>")
        else:
            self._send(404, "")

    def do_POST(self):
        cl = int(self.headers.get("Content-Length", "0") or 0)
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te and cl in (4, 6):
            # Emulate a front-end/back-end framing disagreement: the request
            # wedges without a response past the scanner's probe deadline.
            self.close_connection = True
            time.sleep(3.0)
            return
        body = self.rfile.read(cl) if cl else b""
        if body.startswith(b"GET /vane-desync-probe "):
            # Respond to the outer request, then emit a response for the body
            # as if it had been parsed as a second request on this connection.
            first = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            second = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
            try:
                self.wfile.write(first + second)
                self.wfile.flush()
            except OSError:
                pass
            self.close_connection = True
            return
        self._send(200, "ok", "text/plain")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18096
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    print(f"smuggling demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
