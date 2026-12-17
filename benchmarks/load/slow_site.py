"""A small, deliberately slow website to scan in rehearsals: --pages pages that link to each other, each answered after
--delay seconds, so a scan of it runs long enough to kill a worker mid-scan.

    python benchmarks/load/slow_site.py --port 8080 --pages 40 --delay 1
"""
from __future__ import annotations

import argparse
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

a = argparse.ArgumentParser()
a.add_argument("--port", type=int, default=8080)
a.add_argument("--pages", type=int, default=40)
a.add_argument("--delay", type=float, default=1.0)
args = a.parse_args()


class Page(BaseHTTPRequestHandler):
    def do_GET(self, head: bool = False):
        time.sleep(args.delay)
        path = self.path.split("?")[0]
        n = int(path[3:]) if path.startswith("/p/") and path[3:].isdigit() else 0
        links = "".join(f'<a href="/p/{(n * 3 + i) % args.pages}">page {(n * 3 + i) % args.pages}</a> ' for i in range(1, 4))
        body = (f"<!doctype html><html><head><title>Page {n}</title></head><body><h1>Page {n}</h1>{links}"
                f'<form action="/p/{n}" method="get"><input name="q"><button>Search</button></form></body></html>').encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET(head=True)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("0.0.0.0", args.port), Page).serve_forever()
