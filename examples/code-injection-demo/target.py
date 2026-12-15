#!/usr/bin/env python3
"""Demo target with planted code-injection sinks for five language runtimes.

Each endpoint only "executes" its own language's payload shape, so a scan
shows one finding per endpoint rather than five findings on every page.
"""
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGES = ["php", "node", "perl", "ruby", "python"]


def should_execute(page, code):
    return {
        "php": "<?php" in code,
        "node": "child_process" in code,
        "perl": "open(my $vane" in code or "qx{" in code,
        "ruby": "`" in code or "%x(" in code,
        "python": "__import__('os')" in code,
    }.get(page, False)


def embedded_url(code):
    start = code.find("http://")
    if start < 0:
        return None
    url = []
    for ch in code[start:]:
        if ch in "'\")` ;}":
            break
        url.append(ch)
    return "".join(url)


def execute(url):
    try:
        urllib.request.urlopen(url, timeout=2).read(64)
    except Exception:
        pass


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
            links = "".join(
                f"<a href='/{p}?code=hello'>{p}</a>" for p in PAGES
            )
            self._send(f"<html><body>{links}</body></html>")
        elif parsed.path.strip("/") in PAGES:
            page = parsed.path.strip("/")
            code = q.get("code", [""])[0]
            if should_execute(page, code):
                url = embedded_url(code)
                if url:
                    execute(url)
            self._send("handled", "text/plain")
        else:
            self._send("", "text/plain")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18085
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"code-injection demo target on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
