#!/usr/bin/env python3
"""Demo target for Nuclei HTTP template compatibility.

- `/sqli?q=` returns a synthetic SQL error signature when `q` contains a quote
- `/token` issues a CSRF token; `/verify?token=` accepts only the issued value
- `/proxy?endpoint=` fetches a loopback URL (proves an interactsh OAST callback)
"""
import sys
import urllib.parse
import urllib.request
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
        endpoint = urllib.parse.parse_qs(parsed.query).get("endpoint", [""])[0]
        token = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
        if parsed.path == "/":
            self._send(
                200,
                "<html>"
                "<a href='/sqli?q=hello'>sqli</a>"
                "<a href='/token?user=hello'>token</a>"
                "<a href='/proxy?endpoint=hello'>proxy</a>"
                "</html>",
            )
        elif parsed.path == "/sqli":
            if "'" in q:
                self._send(200, "<html><p>VANE_NUCLEI_SQLI: syntax failure</p></html>")
            else:
                self._send(200, "<html><p>ok</p></html>")
        elif parsed.path == "/token":
            self._send(200, "csrf=abc123\n")
        elif parsed.path == "/verify":
            if token == "abc123":
                self._send(200, "<html>verified</html>")
            else:
                self._send(200, "<html>denied</html>")
        elif parsed.path == "/proxy":
            if endpoint.startswith("http://127.0.0.1:"):
                try:
                    urllib.request.urlopen(endpoint, timeout=1).read()
                except Exception:
                    pass
                self._send(200, "<html><p>fetched</p></html>")
            else:
                self._send(200, "<html><p>ok</p></html>")
        else:
            self._send(404, "")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18098
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Nuclei demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
