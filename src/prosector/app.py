"""`prosector app`: a local server on 127.0.0.1 that shows the report page for a file dropped on it.

Only the browser window the launcher opened may use it: the launch token (single use) is traded for a session
cookie at `POST /hello`; every other route but the home page needs that cookie. Every request must name this
server in `Host` (so a rebinding site is refused); every POST must carry `X-Prosector: 1` and, if the browser
sent an `Origin`, that origin must be this server's own."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

MAX_UPLOAD = 512 * 1024 * 1024
HELLO_MAX = 256  # bytes read for the launch token; a longer body is not one

HOME = b"<!DOCTYPE html><title>prosector</title>"
CSP_NONE = "default-src 'none'"
FORBIDDEN = "forbidden"


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, app: App, port: int) -> None:
        self.app = app
        super().__init__(("127.0.0.1", port), Handler)


class App:
    def __init__(self, lines: int | None = None, time_s: float | None = None, port: int = 0) -> None:
        self.lines = lines
        self.time_s = time_s
        self.launch_token = secrets.token_urlsafe(32)
        self.session = secrets.token_urlsafe(32)
        self.last_seen = time.monotonic()
        self._lock = threading.Lock()
        self._spent = False
        self._server = Server(self, port)
        self.port: int = self._server.server_address[1]

    @property
    def cookie_name(self) -> str:
        return f"prosector-{self.port}"

    def serve_in_thread(self) -> threading.Thread:
        t = threading.Thread(target=self._server.serve_forever, name="prosector-app", daemon=True)
        t.start()
        return t

    def shutdown(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def spend(self, token: str) -> bool:
        """True once, for the right launch token; a wrong one spends nothing."""
        with self._lock:
            if self._spent or not hmac.compare_digest(token.encode(), self.launch_token.encode()):
                return False
            self._spent = True
            return True

    def has_cookie(self, header: str) -> bool:
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == self.cookie_name and hmac.compare_digest(value.encode(), self.session.encode()):
                return True
        return False

    def gate(self, h: Handler, public: bool = False) -> int | None:
        """The status to refuse this request with, or None to let it through."""
        host = h.headers.get("Host", "")
        if host not in (f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
            return 403
        if h.command == "POST":
            if h.headers.get("X-Prosector") != "1":
                return 403
            origin = h.headers.get("Origin")
            if origin is not None and origin != f"http://{host}":
                return 403
        if public:
            return None
        return None if self.has_cookie(h.headers.get("Cookie", "")) else 403


class Handler(BaseHTTPRequestHandler):
    timeout = 30
    server: Server  # pyright: ignore[reportIncompatibleVariableOverride]

    # (method, path) -> (method name, needs no cookie). Task routes are added here.
    routes: ClassVar[dict[tuple[str, str], tuple[str, bool]]] = {
        ("GET", "/"): ("home", True),
        ("POST", "/hello"): ("hello", True),
        ("GET", "/pages"): ("pages", False),
        ("POST", "/alive"): ("alive", False),
    }

    def log_message(self, format: str, *args: object) -> None:
        pass

    @property
    def app(self) -> App:
        return self.server.app

    def _send(self, status: int, body: bytes, ctype: str, csp: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", csp)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _text(self, status: int, text: str) -> None:
        self._send(status, text.encode(), "text/plain; charset=utf-8", CSP_NONE)

    def _dispatch(self) -> None:
        path = self.path.split("?", 1)[0]
        route = self.routes.get((self.command, path))
        # The Host and POST checks come first, for every path, so a foreign page learns nothing.
        refused = self.app.gate(self, public=route is not None and route[1])
        if refused is not None:
            self._text(refused, FORBIDDEN)
            return
        if route is None:
            self._text(404, "not found")
            return
        getattr(self, "do_" + route[0])()

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    # --- routes -------------------------------------------------------------------------------------------

    def do_home(self) -> None:
        self._send(200, HOME, "text/html; charset=utf-8", CSP_NONE)

    def do_hello(self) -> None:
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            n = -1
        if not 0 <= n <= HELLO_MAX:
            self._text(403, FORBIDDEN)
            return
        token = self.rfile.read(n).decode("utf-8", "replace")
        if not self.app.spend(token):
            self._text(403, FORBIDDEN)
            return
        cookie = f"{self.app.cookie_name}={self.app.session}; HttpOnly; SameSite=Strict; Path=/"
        self._send(204, b"", "text/plain", CSP_NONE, {"Set-Cookie": cookie})

    def do_pages(self) -> None:
        body = json.dumps({"pages": [], "problem": None}).encode()
        self._send(200, body, "application/json", CSP_NONE)

    def do_alive(self) -> None:
        self.app.last_seen = time.monotonic()
        self._send(204, b"", "text/plain", CSP_NONE)
