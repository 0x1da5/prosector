"""Helpers for the app's tests: start a server, trade the launch token, call it over HTTP."""

from __future__ import annotations

import http.client
import json
from typing import Any

from prosector.app import App

MARK = {"X-Prosector": "1"}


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


def start_app(**kw: Any) -> tuple[App, dict[str, str]]:
    """A serving app and the headers a page of the window would send (the caller shuts it down)."""
    app = App(**kw)
    app.serve_in_thread()
    status, _, body = call(app, "POST", "/hello", MARK, app.launch_token.encode())
    assert status == 200
    return app, {**MARK, "X-Prosector-Session": json.loads(body)["session"]}
