#!/usr/bin/env python3
"""Demo target with planted blind vulnerabilities (SSRF, cmdi, JNDI)."""
import socket
import struct
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DNS_PORT = 15353
HTTP = "http://127.0.0.1:18080"


def dns_query(name):
    txid = 0x4242
    q = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for label in name.strip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.0)
    try:
        s.sendto(q, ("127.0.0.1", DNS_PORT))
        s.recvfrom(512)
    except OSError:
        pass
    finally:
        s.close()


def fetch(url):
    try:
        urllib.request.urlopen(url, timeout=2).read(64)
    except Exception:
        pass


def qs(path):
    return urllib.parse.parse_qs(urllib.parse.urlparse(path).query)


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
        path = urllib.parse.urlparse(self.path).path
        q = qs(self.path)
        if path == "/":
            self._send("<html><body>"
                       "<a href='/ssrf?url=http://example.com/'>ssrf</a>"
                       "<a href='/cmd?c=ping'>cmd</a>"
                       "<a href='/log?msg=hello'>log</a>"
                       "</body></html>")
        elif path == "/ssrf":
            url = q.get("url", [""])[0]
            if url.startswith("http://"):
                fetch(url)
            self._send("fetched", "text/plain")
        elif path == "/cmd":
            c = q.get("c", [""])[0]
            i = c.find("curl ")
            if i >= 0:
                url = c[i + 5:].split(";")[0].split("|")[0].split("&")[0].strip()
                fetch(url)
            self._send("ran", "text/plain")
        elif path == "/log":
            msg = q.get("msg", [""])[0]
            needle = "jndi:ldap://"
            i = msg.find(needle)
            if i >= 0:
                host = msg[i + len(needle):].split("/")[0].split("}")[0]
                dns_query(host)
            self._send("logged", "text/plain")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18081
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
