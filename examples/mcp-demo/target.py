#!/usr/bin/env python3
"""Demo target for the MCP server.

- `/vuln?q=` reflects raw (built-in reflected-XSS check finds it)
- `/sqli?q=` returns a synthetic SQL error signature when `q` contains a quote
- `/echo?token=` HTML-escapes the value (declarative marker check)
- `/proxy?endpoint=` fetches a loopback URL (proves an OAST callback)
"""
import html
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
        token = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
        endpoint = urllib.parse.parse_qs(parsed.query).get("endpoint", [""])[0]
        if parsed.path == "/":
            self._send(
                200,
                "<html>"
                "<a href='/vuln?q=hello'>vuln</a>"
                "<a href='/sqli?q=hello'>sqli</a>"
                "<a href='/echo?token=hello'>echo</a>"
                "<a href='/proxy?endpoint=hello'>proxy</a>"
                "</html>",
            )
        elif parsed.path == "/vuln":
            self._send(200, f"<html><p>{q}</p></html>")
        elif parsed.path == "/sqli":
            if "'" in q:
                self._send(200, "<html><p>VANE_SQL_SIGNATURE: syntax failure</p></html>")
            else:
                self._send(200, "<html><p>ok</p></html>")
        elif parsed.path == "/echo":
            self._send(200, f"<html><p>{html.escape(token)}</p></html>")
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
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18092
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"MCP demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
