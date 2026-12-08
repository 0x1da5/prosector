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


def hello(app: App, token: str | None = None) -> tuple[int, http.client.HTTPMessage]:
    status, headers, _ = call(app, "POST", "/hello", MARK, (token or app.launch_token).encode())
    return status, headers


def cookie(app: App) -> dict[str, str]:
    status, headers = hello(app)
    assert status == 204
    return {"Cookie": headers["Set-Cookie"].split(";")[0]}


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


def test_no_cookie_is_refused(app: App) -> None:
    assert call(app, "GET", "/pages")[0] == 403
    assert call(app, "POST", "/alive", MARK)[0] == 403


def test_hello_spends_the_launch_token(app: App) -> None:
    status, h = hello(app)
    assert status == 204
    c = h["Set-Cookie"]
    assert c.startswith(f"prosector-{app.port}=")
    assert "HttpOnly" in c and "SameSite=Strict" in c and "Path=/" in c
    assert hello(app)[0] == 403


def test_wrong_launch_token_is_refused(app: App) -> None:
    assert hello(app, "x" * 43)[0] == 403
    assert hello(app)[0] == 204


def test_post_needs_marker_and_origin(app: App) -> None:
    ck = cookie(app)
    assert call(app, "POST", "/alive", ck)[0] == 403
    assert call(app, "POST", "/alive", {**ck, **MARK, "Origin": "http://evil.example"})[0] == 403
    ok = {**ck, **MARK, "Origin": f"http://127.0.0.1:{app.port}"}
    before = app.last_seen
    assert call(app, "POST", "/alive", ok)[0] == 204
    assert app.last_seen >= before


def test_cookie_opens_pages(app: App) -> None:
    status, h, body = call(app, "GET", "/pages", cookie(app))
    assert status == 200
    assert h["Content-Type"].startswith("application/json")
    data = json.loads(body)
    assert data["pages"] == []
    assert data["problem"] is None or isinstance(data["problem"], str)


def test_wrong_cookie_is_refused(app: App) -> None:
    assert call(app, "GET", "/pages", {"Cookie": f"prosector-{app.port}=nope"})[0] == 403
