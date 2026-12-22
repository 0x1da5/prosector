"""`prosector app`: a local server on 127.0.0.1 that shows the report page for a file dropped on it.

Only the browser window the launcher opened may use it: the launch token (single use) is traded for a session
secret at `POST /hello`; every other route but the home page needs it in `X-Prosector-Session` (no cookie: cookies
ignore ports, so another local server would receive it). Every request must name this
server in `Host` (so a rebinding site is refused); every POST must carry `X-Prosector: 1` and, if the browser
sent an `Origin`, that origin must be this server's own."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, ClassVar

from disassembler import DEFAULT_TIME_S
from format_inspector import shown

from .app_pages import ID_RE, home_page, wrapper_page
from .report import BundleMissing, bundle_problem, report

if TYPE_CHECKING:
    import subprocess

MAX_UPLOAD = 512 * 1024 * 1024
MAX_PAGES = 8  # report pages held, newest kept
MAX_PAGES_BYTES = 256 * 1024 * 1024  # and at most this much html and file bytes together
MAX_WINDOW = 4096  # bytes of a held file given per read
NAME_MAX = 255
PREFIX_RE = re.compile(r"/r/([^/]*)(/page|/bytes)?")
NUM_RE = re.compile(r"[0-9]{1,15}", re.ASCII)
MEMBER_PAGES = 2  # pages of one member of a universal file (`?slice=N`) kept, newest kept
SLICE_RE = re.compile(r"[0-9]{1,4}", re.ASCII)
HELLO_MAX = 256  # bytes read for the launch token; a longer body is not one

CSP_NONE = "default-src 'none'"
FORBIDDEN = "forbidden"


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, app: App, port: int) -> None:
        self.app = app
        super().__init__(("127.0.0.1", port), Handler)


class App:
    def __init__(self, lines: int | None = None, time_s: float | None = DEFAULT_TIME_S, port: int = 0) -> None:
        self.lines = lines
        self.time_s = time_s
        self.launch_token = secrets.token_urlsafe(32)
        self.session = secrets.token_urlsafe(32)
        self.last_seen = time.monotonic()
        self.lock = threading.Lock()
        self._spent = False
        self._serving = False
        self.on_hello: Callable[[], None] | None = None  # called once, when the launch token is traded
        self.busy = 0  # uploads being handled (the idle stop never fires while any is)
        # id -> (shown name, page html, file bytes; None when the file was too big to keep beside its page)
        self.pages: OrderedDict[str, tuple[str, str, bytes | None]] = OrderedDict()
        self.member_pages: OrderedDict[tuple[str, int], str] = OrderedDict()  # (id, slice) -> page html
        self._work = threading.Semaphore(2)
        self._server = Server(self, port)
        self.port: int = self._server.server_address[1]

    def serve_in_thread(self) -> threading.Thread:
        t = threading.Thread(target=self._server.serve_forever, name="prosector-app", daemon=True)
        self._serving = True
        t.start()
        return t

    def shutdown(self) -> None:
        if self._serving:  # shutdown() waits for a serve_forever that never started
            self._server.shutdown()
        self._server.server_close()

    def spend(self, token: str) -> bool:
        """True once, for the right launch token; a wrong one spends nothing."""
        with self.lock:
            if self._spent or not hmac.compare_digest(token.encode(), self.launch_token.encode()):
                return False
            self._spent = True
            self.last_seen = time.monotonic()
        if self.on_hello:
            self.on_hello()
        return True

    def run_until_idle(self, proc: subprocess.Popen[bytes] | None, idle_s: float = 150, grace_s: float = 120) -> bool:
        """Return when the window's process has exited, when no authorised request came for `idle_s` after the
        first hello, or when no hello came within `grace_s`. Never while an upload is being handled.
        True when the window's process exited before any hello (it never showed the page)."""
        started = time.monotonic()
        while True:
            time.sleep(0.05)
            with self.lock:
                spent = self._spent
                if proc is not None and proc.poll() is not None:
                    return not spent
                if self.busy > 0:
                    continue
            now = time.monotonic()
            if (spent and now - self.last_seen >= idle_s) or (not spent and now - started >= grace_s):
                return False

    def add_page(self, name: str, page: str, data: bytes = b"") -> str:
        pid = secrets.token_urlsafe(9)
        held = data if len(page) + len(data) <= MAX_PAGES_BYTES else None  # one page never exceeds the budget
        with self.lock:
            self.pages[pid] = (name, page, held)
            total = sum(len(p) + len(d or b"") for _, p, d in self.pages.values())
            while len(self.pages) > 1 and (len(self.pages) > MAX_PAGES or total > MAX_PAGES_BYTES):
                _, (_, old, old_data) = self.pages.popitem(last=False)
                total -= len(old) + len(old_data or b"")
        return pid

    def make_page(self, data: bytes, name: str, slice: int | None = None) -> str:
        with self._work:
            return report(data, name, self.lines, self.time_s, slice=slice)

    def member_page(self, pid: str, n: int) -> str | int:
        """The page of member `n` of held page `pid`'s universal file (Ruling Z), made once and kept; else the status
        to answer: 404 (no such page or member), 410 (its bytes are not held)."""
        with self.lock:
            entry = self.pages.get(pid)
            kept = self.member_pages.get((pid, n))
            self.busy += 1  # the idle stop waits for the walk
        try:
            if entry is None:
                return 404
            if kept is not None:
                return kept
            if entry[2] is None:
                return 410
            try:
                page = self.make_page(entry[2], entry[0], n)
            except ValueError:  # no member n, or not a universal file
                return 404
            with self.lock:
                self.member_pages[(pid, n)] = page
                while len(self.member_pages) > MEMBER_PAGES:
                    self.member_pages.popitem(last=False)
            return page
        finally:
            with self.lock:
                self.busy -= 1

    def has_session(self, value: str) -> bool:
        return hmac.compare_digest(value.encode(), self.session.encode())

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
        if not self.has_session(h.headers.get("X-Prosector-Session", "")):
            return 403
        self.last_seen = time.monotonic()
        return None


class Handler(BaseHTTPRequestHandler):
    timeout = 30
    server: Server  # pyright: ignore[reportIncompatibleVariableOverride]

    def log_message(self, format: str, *args: object) -> None:
        pass

    @property
    def app(self) -> App:
        return self.server.app

    def _send(self, status: int, body: bytes, ctype: str, csp: str, extra: dict[str, str] | None = None) -> None:
        try:
            self._write(status, body, ctype, csp, extra)
        except OSError:  # the window went away mid-response
            self.close_connection = True

    def _write(self, status: int, body: bytes, ctype: str, csp: str, extra: dict[str, str] | None) -> None:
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
        self.wfile.write(body)

    def _text(self, status: int, text: str) -> None:
        self._send(status, text.encode(), "text/plain; charset=utf-8", CSP_NONE)

    @staticmethod
    def _html(page: str, csp: str) -> tuple[bytes, str, str]:
        return page.encode(), "text/html; charset=utf-8", csp

    def _json(self, status: int, obj: object) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json", CSP_NONE)

    def _dispatch(self) -> None:
        path = self.path.split("?", 1)[0]
        route = self.routes.get((self.command, path))
        m = PREFIX_RE.fullmatch(path) if self.command == "GET" else None
        # /r/<id> is the public shell, /r/<id>/page and /r/<id>/bytes need the session
        public = m.group(2) is None if m else route is not None and route[1]
        # The Host and POST checks come first, for every path, so a foreign page learns nothing.
        refused = self.app.gate(self, public=public)
        if refused is not None:
            self._text(refused, FORBIDDEN)
        elif m is not None:
            if not ID_RE.fullmatch(m.group(1)):
                self._json(404, {"error": "not found"})
            elif m.group(2) is None:
                self.route_shell(m.group(1))
            elif m.group(2) == "/page":
                self.route_page(m.group(1))
            else:
                self.route_bytes(m.group(1))
        elif route is None:
            self._text(404, "not found")
        else:
            route[0](self)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    # --- routes -------------------------------------------------------------------------------------------

    def route_home(self) -> None:
        self._send(200, *self._html(*home_page()))

    def route_hello(self) -> None:
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            n = -1
        if not 0 <= n <= HELLO_MAX:
            self._text(403, FORBIDDEN)
            return
        try:
            token = self.rfile.read(n).decode("utf-8", "replace")
        except OSError:  # the window went away
            self.close_connection = True
            return
        if not self.app.spend(token):
            self._text(403, FORBIDDEN)
            return
        self._send(200, json.dumps({"session": self.app.session}).encode(), "application/json", CSP_NONE)

    def route_pages(self) -> None:
        with self.app.lock:
            listed = [{"id": k, "name": v[0]} for k, v in reversed(self.app.pages.items())]
        self._json(200, {"pages": listed, "problem": bundle_problem()})

    def route_shell(self, pid: str) -> None:
        self._send(200, *self._html(*wrapper_page(pid)))

    def route_page(self, pid: str) -> None:
        """The report page of `pid`; with `?slice=N`, the page of member N of its universal file."""
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
        if "slice" in q:
            if len(q["slice"]) != 1 or not SLICE_RE.fullmatch(q["slice"][0]):
                self._json(400, {"error": "bad request", "detail": "slice is a whole number"})
                return
            try:
                got = self.app.member_page(pid, int(q["slice"][0]))
            except BundleMissing as e:
                self._json(422, {"error": "report viewer missing", "detail": str(e)})
                return
            except Exception as e:  # a bug must not take the server down
                print(f"prosector app: report failed: {type(e).__name__}: {shown(str(e))}", file=sys.stderr)
                self._json(500, {"error": "report failed", "detail": type(e).__name__})
                return
            if isinstance(got, int):
                self._json(got, {"error": "not found" if got == 404 else "bytes not held"})
            else:
                self._send(200, got.encode(), "text/html; charset=utf-8", "frame-ancestors 'self'")
            return
        with self.app.lock:
            entry = self.app.pages.get(pid)
        if entry is None:
            self._json(404, {"error": "not found"})
            return
        self._send(200, entry[1].encode(), "text/html; charset=utf-8", "frame-ancestors 'self'")

    def route_bytes(self, pid: str) -> None:
        """`data[offset:offset+length]` of a held file: at most MAX_WINDOW bytes; the numbers are plain digits."""
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
        vals = [q.get("offset", []), q.get("length", [])]
        if not all(len(v) == 1 and NUM_RE.fullmatch(v[0]) for v in vals):
            self._json(400, {"error": "bad request", "detail": "offset and length are whole numbers"})
            return
        offset, length = int(vals[0][0]), int(vals[1][0])
        if not 1 <= length <= MAX_WINDOW:
            self._json(400, {"error": "bad request", "detail": f"length is 1 to {MAX_WINDOW}"})
            return
        with self.app.lock:
            entry = self.app.pages.get(pid)
        if entry is None:
            self._json(404, {"error": "not found"})
        elif entry[2] is None:  # the file was too big to keep beside its page
            self._json(410, {"error": "bytes not held"})
        elif offset >= len(entry[2]):
            self._json(416, {"error": "past the end"})
        else:
            self._send(200, entry[2][offset : offset + length], "application/octet-stream", CSP_NONE)

    def route_file(self) -> None:
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            n = -1
        if n < 0:
            self.close_connection = True
            self._json(411, {"error": "length required", "detail": "the upload names no Content-Length"})
            return
        if n > MAX_UPLOAD:
            self.close_connection = True  # the body is not read
            self._json(413, {"error": "too large", "detail": f"at most {MAX_UPLOAD} bytes"})
            return
        raw = urllib.parse.unquote(self.headers.get("X-File-Name", ""), errors="replace")
        name = shown(raw.rsplit("/", 1)[-1])[:NAME_MAX] or "file"
        with self.app.lock:
            self.app.busy += 1
        try:
            data = self.rfile.read(n)
            if len(data) < n:  # the sender went away
                self.close_connection = True
                return
            try:
                page = self.app.make_page(data, name)
            except BundleMissing as e:
                self._json(422, {"error": "report viewer missing", "detail": str(e)})
                return
            except Exception as e:  # a bug must not take the server down
                print(f"prosector app: report failed: {type(e).__name__}: {shown(str(e))}", file=sys.stderr)
                self._json(500, {"error": "report failed", "detail": type(e).__name__})
                return
            self._json(200, {"id": self.app.add_page(name, page, data)})
        except OSError:  # a timeout or reset while reading
            self.close_connection = True
        finally:
            with self.app.lock:
                self.app.busy -= 1

    def route_alive(self) -> None:
        self.app.last_seen = time.monotonic()
        self._send(204, b"", "text/plain", CSP_NONE)

    # (method, path) -> (handler, needs no session). Later tasks add their routes here.
    routes: ClassVar[dict[tuple[str, str], tuple[Callable[[Handler], None], bool]]] = {
        ("GET", "/"): (route_home, True),
        ("POST", "/hello"): (route_hello, True),
        ("GET", "/pages"): (route_pages, False),
        ("POST", "/file"): (route_file, False),
        ("POST", "/alive"): (route_alive, False),
    }
