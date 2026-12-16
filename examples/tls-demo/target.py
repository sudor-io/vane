#!/usr/bin/env python3
"""TLS controls demo target: HTTPS + mutual TLS behind a private CA.

Generates a throwaway CA, a server certificate for 127.0.0.1, and a client
certificate with `openssl`, then serves the reflected-XSS fixture while
requiring the client certificate. Point Vane at it with `--ca-file`,
`--client-cert`, and `--client-key` (or use `--insecure` for the server-side
trust check only).

Usage: python3 examples/tls-demo/target.py [port] [certs-dir]
"""
import os
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ensure_certs(certs_dir):
    os.makedirs(certs_dir, exist_ok=True)
    ca = os.path.join(certs_dir, "ca.pem")
    ca_key = os.path.join(certs_dir, "ca-key.pem")
    server = os.path.join(certs_dir, "server.pem")
    server_key = os.path.join(certs_dir, "server-key.pem")
    client = os.path.join(certs_dir, "client.pem")
    client_key = os.path.join(certs_dir, "client-key.pem")
    if all(os.path.exists(p) for p in (ca, ca_key, server, server_key, client, client_key)):
        return ca, server, server_key, client, client_key

    run(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key, "-out", ca, "-days", "2",
        "-subj", "/CN=vane tls demo CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )

    server_ext = os.path.join(certs_dir, "server.ext")
    with open(server_ext, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=IP:127.0.0.1\n"
        )
    server_csr = os.path.join(certs_dir, "server.csr")
    run(
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", server_key, "-out", server_csr, "-subj", "/CN=127.0.0.1",
    )
    run(
        "openssl", "x509", "-req", "-in", server_csr, "-CA", ca,
        "-CAkey", ca_key, "-CAcreateserial", "-out", server, "-days", "2",
        "-extfile", server_ext,
    )

    client_ext = os.path.join(certs_dir, "client.ext")
    with open(client_ext, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=clientAuth\n"
        )
    client_csr = os.path.join(certs_dir, "client.csr")
    run(
        "openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", client_key, "-out", client_csr, "-subj", "/CN=vane tls demo client",
    )
    run(
        "openssl", "x509", "-req", "-in", client_csr, "-CA", ca,
        "-CAkey", ca_key, "-CAcreateserial", "-out", client, "-days", "2",
        "-extfile", client_ext,
    )
    return ca, server, server_key, client, client_key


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
        if parsed.path == "/":
            self._send(200, "<html><a href='/vuln?q=hello'>vuln</a></html>")
        elif parsed.path == "/vuln":
            self._send(200, f"<html><p>{q}</p></html>")
        else:
            self._send(404, "")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18099
    certs_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        tempfile.gettempdir(), "vane-tls-demo-certs"
    )
    ca, server, server_key, client, client_key = ensure_certs(certs_dir)

    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=server, keyfile=server_key)
    context.load_verify_locations(cafile=ca)
    context.verify_mode = ssl.CERT_REQUIRED
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    print(f"TLS demo target on https://127.0.0.1:{port}/ (mTLS required)", flush=True)
    print(f"certs in {certs_dir}", flush=True)
    print(f"  ca={ca}", flush=True)
    print(f"  client={client}", flush=True)
    print(f"  client-key={client_key}", flush=True)
    httpd.serve_forever()
