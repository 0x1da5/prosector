"""The app's gate: only the browser window that was given the launch token may use the server."""

from __future__ import annotations

import http.client
import json
from collections.abc import Iterator

import pytest

from prosector.app import App

MARK = {"X-Prosector": "1"}


@pytest.fixture
def app() -> Iterator[App]:
    a = App(port=0)
    a.serve_in_thread()
    yield a
    a.shutdown()


def call(
    app: App, method: str, path: str, headers: dict[str, str] | None = None, body: bytes = b""
) -> tuple[int, http.client.HTTPMessage, bytes]:
    c = http.client.HTTPConnection("127.0.0.1", app.port, timeout=5)
    try:
        c.request(method, path, body=body or None, headers=headers or {})
        r = c.getresponse()
        return r.status, r.msg, r.read()
    finally:
        c.close()


def hello(app: App, token: str | None = None) -> tuple[int, http.client.HTTPMessage, bytes]:
    return call(app, "POST", "/hello", MARK, (token or app.launch_token).encode())


def session(app: App) -> dict[str, str]:
    status, _, body = hello(app)
    assert status == 200
    return {"X-Prosector-Session": json.loads(body)["session"]}


def test_home_is_public_and_carries_headers(app: App) -> None:
    status, h, _ = call(app, "GET", "/")
    assert status == 200
    assert h["Cache-Control"] == "no-store"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert "default-src 'none'" in h["Content-Security-Policy"]


def test_bad_host_is_refused(app: App) -> None:
    assert call(app, "GET", "/", {"Host": f"evil.example:{app.port}"})[0] == 403
    assert call(app, "GET", "/", {"Host": "127.0.0.1:1"})[0] == 403
    assert call(app, "GET", "/", {"Host": f"localhost:{app.port}"})[0] == 200


def test_no_session_is_refused(app: App) -> None:
    assert call(app, "GET", "/pages")[0] == 403
    assert call(app, "POST", "/alive", MARK)[0] == 403


def test_hello_spends_the_launch_token(app: App) -> None:
    status, h, body = hello(app)
    assert status == 200
    assert json.loads(body) == {"session": app.session}
    assert len(app.session) >= 43
    assert h["Set-Cookie"] is None
    assert hello(app)[0] == 403


def test_wrong_launch_token_is_refused(app: App) -> None:
    assert hello(app, "x" * 43)[0] == 403
    assert hello(app)[0] == 200


def test_post_needs_marker_and_origin(app: App) -> None:
    ck = session(app)
    assert call(app, "POST", "/alive", ck)[0] == 403
    assert call(app, "POST", "/alive", {**ck, **MARK, "Origin": "http://evil.example"})[0] == 403
    ok = {**ck, **MARK, "Origin": f"http://127.0.0.1:{app.port}"}
    before = app.last_seen
    assert call(app, "POST", "/alive", ok)[0] == 204
    assert app.last_seen >= before


def test_session_opens_pages(app: App) -> None:
    status, h, body = call(app, "GET", "/pages", session(app))
    assert status == 200
    assert h["Content-Type"].startswith("application/json")
    data = json.loads(body)
    assert data["pages"] == []
    assert data["problem"] is None or isinstance(data["problem"], str)


def test_wrong_session_is_refused(app: App) -> None:
    assert call(app, "GET", "/pages", {"X-Prosector-Session": "nope"})[0] == 403


@pytest.mark.parametrize("method", ["pages", "alive", "hello", "home", "route_pages", "PAGES"])
def test_route_names_are_not_methods(app: App, method: str) -> None:
    before = app.last_seen
    status, _, body = call(app, method, "/", {"Host": "evil.example"})
    assert not 200 <= status < 300
    assert b"problem" not in body
    assert app.last_seen == before
