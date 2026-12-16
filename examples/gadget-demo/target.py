#!/usr/bin/env python3
"""Demo target with planted JNDI / OGNL / SpEL gadget-chain sinks.

Each endpoint only "evaluates" expressions matching its own family and makes a
real callback against the demo OAST listener's fixed loopback ports.
"""
import socket
import struct
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DNS_PORT = 15353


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


def quoted_after(text, marker):
    i = text.find(marker)
    if i < 0:
        return None
    return text[i + len(marker):].split("'", 1)[0]


def embedded_url(text):
    i = text.find("http://")
    if i < 0:
        return None
    out = []
    for ch in text[i:]:
        if ch in "'\")` ;}]":
            break
        out.append(ch)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ct="text/plain"):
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
            self._send(
                "<html><body>"
                "<a href='/ognl?expr=hello'>ognl</a>"
                "<a href='/spel?expr=hello'>spel</a>"
                "<a href='/log?msg=hello'>log</a>"
                "</body></html>",
                "text/html",
            )
        elif parsed.path == "/ognl":
            expr = q.get("expr", [""])[0]
            if "@java.net.InetAddress@getByName" in expr:
                host = quoted_after(expr, "getByName('")
                if host:
                    dns_query(host)
            if (
                "@java.lang.Runtime@getRuntime" in expr
                or "@java.net.URL@" in expr
            ):
                url = embedded_url(expr)
                if url:
                    fetch(url)
            self._send("evaluated")
        elif parsed.path == "/spel":
            expr = q.get("expr", [""])[0]
            if "T(java.net.InetAddress).getByName" in expr:
                host = quoted_after(expr, "getByName('")
                if host:
                    dns_query(host)
            if (
                "T(java.lang.Runtime).getRuntime" in expr
                or "new java.net.URL" in expr
            ):
                url = embedded_url(expr)
                if url:
                    fetch(url)
            self._send("evaluated")
        elif parsed.path == "/log":
            msg = q.get("msg", [""])[0]
            if "jndi" in msg or "ndi:" in msg:
                if "://" in msg:
                    host = msg.split("://", 1)[1].split("/")[0].split("}")[0]
                    if host:
                        dns_query(host)
            self._send("logged")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18095
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"gadget demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
