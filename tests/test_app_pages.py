"""The home page and the frame around a report: hashed inline code, no data in what anyone may fetch."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

import pytest
from app_client import call, start_app
from elfbuild import Spec, build

import prosector.app_pages as pages
import prosector.report as rep
from prosector.app import App

JS, CSS = "window.ok=1", ".x{color:red}"
NAME = "secret-name.elf"


@pytest.fixture(autouse=True)
def stub_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rep, "bundle", lambda: (JS, CSS))


@pytest.fixture
def client() -> Iterator[tuple[App, dict[str, str]]]:
    app, h = start_app()
    yield app, h
    app.shutdown()


def inline(html: str, tag: str) -> str:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", html, re.S)
    assert m
    return m.group(1)


def test_home_csp_hashes_match() -> None:
    html, csp = pages.home_page()
    assert csp == (
        f"default-src 'none'; script-src {rep.inline_hash(inline(html, 'script'))}; "
        f"style-src {rep.inline_hash(inline(html, 'style'))}; connect-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    )


def test_wrapper_csp_hashes_match() -> None:
    html, csp = pages.wrapper_page("abc")
    own_js, own_css = rep.inline_hash(inline(html, "script")), rep.inline_hash(inline(html, "style"))
    assert f"script-src {own_js} {rep.inline_hash(JS)};" in csp
    assert f"style-src {own_css} {rep.inline_hash(CSS)};" in csp
    assert "frame-src 'self'" in csp and "frame-ancestors 'none'" in csp


def test_wrapper_serves_without_a_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing() -> tuple[str, str]:
        raise rep.BundleMissing("no")

    monkeypatch.setattr(rep, "bundle", missing)
    _, csp = pages.wrapper_page("abc")
    assert "script-src 'sha256-" in csp and rep.inline_hash(JS) not in csp


def test_wrapper_refuses_a_bad_id(client: tuple[App, dict[str, str]]) -> None:
    app, _ = client
    assert call(app, "GET", '/r/"><script>')[0] == 404
    with pytest.raises(ValueError):
        pages.wrapper_page('"><script>')


def test_home_has_no_data(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    call(app, "POST", "/file", {**h, "X-File-Name": NAME}, build(Spec(code=b"\xc3")))
    s, hd, body = call(app, "GET", "/")
    text = body.decode()
    assert s == 200 and hd["Content-Type"].startswith("text/html")
    assert NAME not in text and app.launch_token not in text and app.session not in text
    assert "Drop a file here" in text and "512 MiB" in text
    assert hd["Content-Security-Policy"] == pages.home_page()[1]


def test_wrapper_shell_has_no_data(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    pid = json.loads(call(app, "POST", "/file", {**h, "X-File-Name": NAME}, build(Spec(code=b"\xc3")))[2])["id"]
    s, hd, body = call(app, "GET", f"/r/{pid}")
    text = body.decode()
    assert s == 200 and NAME not in text and "ELF" not in text
    assert rep.inline_hash(JS) in hd["Content-Security-Policy"]
    assert 'sandbox="allow-scripts"' in text and "allow-same-origin" not in text
    assert hd["Content-Security-Policy"] == pages.wrapper_page(pid)[1]


def test_home_script_words_and_heartbeat() -> None:
    js = inline(pages.home_page()[0], "script")
    assert "prosector could not finish this file" in js and "This file is larger than 512 MiB" in js
    assert 'addEventListener("visibilitychange"' in js and 'addEventListener("pageshow"' in js
    assert 'addEventListener("visibilitychange"' in inline(pages.wrapper_page("a")[0], "script")


def test_pages_guard_drops_and_unreadable_files() -> None:
    assert "addEventListener(t, (e) => e.preventDefault())" in pages.HOME_JS
    assert "folder, or a file the browser cannot read" in pages.HOME_JS
    assert 'id="save" type="button" disabled' in pages.WRAPPER
