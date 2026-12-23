"""Isolated staging workload. The failure toggle is never exposed by ARGUS."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from time import time_ns
from uuid import uuid4

failed = False
counts = {200: 0, 503: 0}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        global failed
        if self.path != "/__lab/controlled-failure":
            self.send_error(404)
            return
        failed = True
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        started = time_ns()
        if self.path == "/health":
            status, body = 200, b"ok"
        elif self.path == "/metrics":
            status = 200
            body = ("# TYPE http_requests_total counter\n" + "".join(
                f'http_requests_total{{namespace="staging",service="checkout",status="{key}"}} {count}\n'
                for key, count in counts.items()
            )).encode()
        elif self.path == "/work":
            status = 503 if failed else 200
            counts[status] += 1
            body = b"checkout unavailable" if failed else b"checkout healthy"
        else:
            status, body = 404, b"not found"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/work":
            self.send_header("X-Trace-ID", uuid4().hex)
            self.send_header("X-Span-ID", uuid4().hex[:16])
            self.send_header("X-Started-Ns", str(started))
            self.send_header("X-Ended-Ns", str(time_ns()))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
