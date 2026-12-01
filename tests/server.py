"""A small local HTTP server for tests: serves files, optionally with Range support,
and can misbehave on purpose (dropped connections, failures, redirects)."""

from __future__ import annotations

import os
import re
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Behavior:
    def __init__(self) -> None:
        self.ranges = True  # honour Range headers
        self.content_length = True  # send Content-Length
        self.drop_after: int | None = None  # cut responses longer than this many bytes...
        self.drops_left = 0  # ...this many times
        self.fail_after: int | None = None  # after this many requests, answer 503 to everything
        self.content_type: str | None = None  # e.g. text/html, to imitate a web page


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args) -> None:
        pass

    def do_GET(self) -> None:
        srv = self.server
        behavior = srv.behavior
        with srv.lock:
            srv.requests += 1
            count = srv.requests
            srv.headers_seen.append(dict(self.headers))
        if behavior.fail_after is not None and count > behavior.fail_after:
            self.send_error(503)
            return

        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).lstrip("/")
        port = srv.server_address[1]
        if path.startswith("redirect/"):
            return self._redirect(f"/{urllib.parse.quote(path[len('redirect/'):])}")
        if path.startswith("redirect-host/"):
            return self._redirect(f"http://localhost:{port}/{urllib.parse.quote(path[len('redirect-host/'):])}")

        full = os.path.join(srv.root, path)
        if not os.path.isfile(full):
            self.send_error(404)
            return
        with open(full, "rb") as f:
            data = f.read()

        start, end, partial = 0, len(data), False
        header = self.headers.get("Range")
        if header and behavior.ranges:
            match = re.fullmatch(r"bytes=(\d+)-(\d*)", header.strip())
            if match:
                start = int(match.group(1))
                end = min(len(data), int(match.group(2)) + 1) if match.group(2) else len(data)
                if start >= len(data):
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{len(data)}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                partial = True

        body = data[start:end]
        self.send_response(206 if partial else 200)
        if partial:
            self.send_header("Content-Range", f"bytes {start}-{end - 1}/{len(data)}")
        if behavior.content_length:
            self.send_header("Content-Length", str(len(body)))
        if behavior.content_type:
            self.send_header("Content-Type", behavior.content_type)
        self.send_header("Accept-Ranges", "bytes" if behavior.ranges else "none")
        self.end_headers()

        with srv.lock:
            drop = behavior.drop_after is not None and behavior.drops_left > 0 and len(body) > behavior.drop_after
            if drop:
                behavior.drops_left -= 1
        if drop:
            body = body[: behavior.drop_after]
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            return
        with srv.lock:
            srv.bytes_sent += len(body)
        if drop:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.close_connection = True

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()


class TestServer:
    def __init__(self, root: str) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.root = root
        self.httpd.lock = threading.Lock()
        self.reset()
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> "TestServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def reset(self) -> None:
        with self.httpd.lock:
            self.httpd.behavior = Behavior()
            self.httpd.requests = 0
            self.httpd.bytes_sent = 0
            self.httpd.headers_seen = []

    @property
    def behavior(self) -> Behavior:
        return self.httpd.behavior

    @property
    def requests(self) -> int:
        return self.httpd.requests

    @property
    def bytes_sent(self) -> int:
        return self.httpd.bytes_sent

    @property
    def headers_seen(self) -> list[dict]:
        return self.httpd.headers_seen

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/{urllib.parse.quote(name)}"
