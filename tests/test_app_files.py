"""The app takes a file's bytes in memory and answers with its report page; nothing reaches the disk."""

from __future__ import annotations

import http.client
import json
import socket
import unicodedata
from collections.abc import Iterator
from pathlib import Path

import pytest
from app_client import call, start_app
import machogen as mg
from elfbuild import Spec, build

import prosector.app as appmod
import prosector.report as rep
from prosector.app import App

DATA = build(Spec(code=b"\xe8\x02\x00\x00\x00\xc3\xcc\x90\xc3"))


@pytest.fixture(autouse=True)
def stub_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rep, "bundle", lambda: ("window.ok=1", ".x{color:red}"))


@pytest.fixture
def client() -> Iterator[tuple[App, dict[str, str]]]:
    app, h = start_app()
    yield app, h
    app.shutdown()


def upload(app: App, h: dict[str, str], data: bytes = DATA, name: str = "a.elf") -> tuple[int, dict[str, str]]:
    status, _, body = call(app, "POST", "/file", {**h, "X-File-Name": name}, data)
    return status, json.loads(body)


def names(app: App, h: dict[str, str]) -> list[str]:
    return [p["name"] for p in json.loads(call(app, "GET", "/pages", h)[2])["pages"]]


def test_upload_gives_the_report_page(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    status, out = upload(app, h)
    assert status == 200
    s, hd, body = call(app, "GET", f"/r/{out['id']}/page", h)
    assert s == 200
    assert body.decode() == rep.report(DATA, "a.elf")
    assert "frame-ancestors 'self'" in hd["Content-Security-Policy"]


def test_shell_is_public_and_ids_are_checked(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    out = upload(app, h)[1]
    assert call(app, "GET", f"/r/{out['id']}")[0] == 200
    assert call(app, "GET", "/r/a..b")[0] == 404
    assert call(app, "GET", "/r/" + "a" * 33)[0] == 404
    assert call(app, "GET", "/r/nope/page", h)[0] == 404
    assert call(app, "GET", "/r/a%2fb/page", h)[0] == 404
    assert call(app, "GET", "/r/", h)[0] == 404
    assert call(app, "GET", f"/r/{out['id']}", {"Host": "evil.example"})[0] == 403


def test_page_needs_session(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    out = upload(app, h)[1]
    assert call(app, "GET", f"/r/{out['id']}/page")[0] == 403


def test_pages_lists_newest_first_and_trims_to_8(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    ids = [upload(app, h, name=f"f{i}")[1]["id"] for i in range(10)]
    listed = json.loads(call(app, "GET", "/pages", h)[2])["pages"]
    assert [p["id"] for p in listed] == ids[:1:-1]
    assert call(app, "GET", f"/r/{ids[0]}/page", h)[0] == 404


def test_too_big_refused_before_read(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    status, _, body = call(app, "POST", "/file", {**h, "Content-Length": "536870913"})
    assert status == 413
    assert "error" in json.loads(body)


def test_missing_length_is_411(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    c = http.client.HTTPConnection("127.0.0.1", app.port, timeout=5)
    c.putrequest("POST", "/file")
    for k, v in h.items():
        c.putheader(k, v)
    c.endheaders()
    assert c.getresponse().status == 411
    c.close()


def test_bundle_missing_is_422_and_listed(client: tuple[App, dict[str, str]], monkeypatch: pytest.MonkeyPatch) -> None:
    app, h = client

    def boom() -> tuple[str, str]:
        raise rep.BundleMissing("x")

    monkeypatch.setattr(rep, "bundle", boom)
    status, out = upload(app, h)
    assert status == 422
    assert out["detail"] == "x"
    assert out["error"]
    assert json.loads(call(app, "GET", "/pages", h)[2])["problem"] == "x"


def test_exception_is_500_and_server_lives(
    client: tuple[App, dict[str, str]], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    app, h = client

    def boom(*a: object, **k: object) -> str:
        raise RuntimeError("bad\nline")

    monkeypatch.setattr(appmod, "report", boom)
    status, out = upload(app, h)
    assert status == 500
    assert "error" in out
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert call(app, "GET", "/pages", h)[0] == 200
    assert app.busy == 0


def test_empty_upload_gives_a_report(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    status, out = upload(app, h, b"")
    assert status == 200
    assert "not an ELF" in call(app, "GET", f"/r/{out['id']}/page", h)[2].decode()


@pytest.mark.parametrize("name", ["%1b[31mred", "%E2%80%AEgnp.exe", "%zz", "a" * 10000, "%2F%2e%2e%2Fx%00y", ""])
def test_hostile_file_name(client: tuple[App, dict[str, str]], name: str) -> None:
    app, h = client
    assert upload(app, h, name=name)[0] == 200
    shown_names = names(app, h)
    assert shown_names
    for n in shown_names:
        assert 0 < len(n) <= 255
        assert not any(unicodedata.category(c) in ("Cc", "Cf") for c in n)
    assert "/" not in shown_names[0]


def test_short_body_does_not_kill_server(client: tuple[App, dict[str, str]], monkeypatch: pytest.MonkeyPatch) -> None:
    app, h = client
    monkeypatch.setattr(appmod.Handler, "timeout", 1)
    with socket.create_connection(("127.0.0.1", app.port), timeout=5) as s:
        head = f"POST /file HTTP/1.1\r\nHost: 127.0.0.1:{app.port}\r\nX-Prosector: 1\r\n"
        head += f"X-Prosector-Session: {h['X-Prosector-Session']}\r\nContent-Length: 1000\r\n\r\n"
        s.sendall(head.encode() + b"0123456789")
    assert call(app, "GET", "/pages", h)[0] == 200
    assert names(app, h) == []
    assert app.busy == 0


def test_file_bytes_never_hit_disk(
    client: tuple[App, dict[str, str]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, h = client
    for var in ("TMPDIR", "XDG_RUNTIME_DIR", "TEMP", "TMP"):
        monkeypatch.setenv(var, str(tmp_path))
    monkeypatch.chdir(tmp_path)
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", None)
    assert upload(app, h)[0] == 200
    assert list(tmp_path.iterdir()) == []


def get_bytes(app: App, h: dict[str, str], pid: str, q: str) -> tuple[int, bytes]:
    status, _, body = call(app, "GET", f"/r/{pid}/bytes?{q}", h)
    return status, body


def test_bytes_are_the_uploads_slice(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    pid = upload(app, h)[1]["id"]
    s, hd, body = call(app, "GET", f"/r/{pid}/bytes?offset=3&length=10", h)
    assert (s, body) == (200, DATA[3:13])
    assert hd["Content-Type"] == "application/octet-stream"
    assert get_bytes(app, h, pid, f"offset={len(DATA) - 2}&length=4096") == (200, DATA[-2:])
    assert get_bytes(app, h, pid, "offset=0&length=4096") == (200, DATA[:4096])


@pytest.mark.parametrize(
    "q",
    ["", "offset=0", "length=1", "offset=0&length=0", "offset=0&length=4097", "offset=-1&length=1", "offset=a&length=1",
     "offset=1.5&length=1", "offset=0&length=1&length=2", "offset=0x1&length=1", "offset=%20&length=1", "offset=1&length=+1",
     "offset=" + "9" * 40 + "&length=1", "offset=%D9%A1&length=1"],
)  # fmt: skip
def test_bytes_bad_numbers_are_400(client: tuple[App, dict[str, str]], q: str) -> None:
    app, h = client
    pid = upload(app, h)[1]["id"]
    assert get_bytes(app, h, pid, q)[0] == 400


def test_bytes_past_the_end_is_416(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    pid = upload(app, h)[1]["id"]
    assert get_bytes(app, h, pid, f"offset={len(DATA)}&length=1")[0] == 416
    assert get_bytes(app, h, pid, f"offset={len(DATA) - 1}&length=1")[0] == 200
    empty = upload(app, h, b"")[1]["id"]
    assert get_bytes(app, h, empty, "offset=0&length=1")[0] == 416


def test_bytes_gate_and_unknown_page(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    pid = upload(app, h)[1]["id"]
    assert call(app, "GET", f"/r/{pid}/bytes?offset=0&length=1")[0] == 403
    assert call(app, "GET", f"/r/{pid}/bytes?offset=0&length=1", {"X-Prosector-Session": "nope"})[0] == 403
    assert call(app, "GET", f"/r/{pid}/bytes?offset=0&length=1", {**h, "Host": "evil.example"})[0] == 403
    assert get_bytes(app, h, "nope", "offset=0&length=1")[0] == 404
    assert get_bytes(app, h, "a..b", "offset=0&length=1")[0] == 404
    assert call(app, "POST", f"/r/{pid}/bytes?offset=0&length=1", h)[0] == 404


def test_bytes_count_as_activity(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    pid = upload(app, h)[1]["id"]
    app.last_seen = 0.0
    get_bytes(app, h, pid, "offset=0&length=1")
    assert app.last_seen > 0.0


def test_bytes_evicted_with_page(client: tuple[App, dict[str, str]]) -> None:
    app, h = client
    ids = [upload(app, h, name=f"f{i}")[1]["id"] for i in range(appmod.MAX_PAGES + 1)]
    assert get_bytes(app, h, ids[0], "offset=0&length=1")[0] == 404
    assert get_bytes(app, h, ids[-1], "offset=0&length=1")[0] == 200


def test_budget_counts_html_and_bytes(client: tuple[App, dict[str, str]], monkeypatch: pytest.MonkeyPatch) -> None:
    app, h = client
    cost = len(rep.report(DATA, "a")) + len(DATA)
    monkeypatch.setattr(appmod, "MAX_PAGES_BYTES", 3 * cost)
    ids = [upload(app, h, name="a")[1]["id"] for _ in range(5)]
    assert len(names(app, h)) == 3
    assert get_bytes(app, h, ids[1], "offset=0&length=1")[0] == 404
    assert get_bytes(app, h, ids[2], "offset=0&length=1")[0] == 200


def test_page_over_the_budget_is_held_without_its_bytes(
    client: tuple[App, dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, h = client
    monkeypatch.setattr(appmod, "MAX_PAGES_BYTES", len(rep.report(DATA, "a")) + len(DATA) - 1)
    pid = upload(app, h, name="a")[1]["id"]
    assert call(app, "GET", f"/r/{pid}/page", h)[0] == 200
    assert get_bytes(app, h, pid, "offset=0&length=1")[0] == 410


def test_a_members_page_is_asked_by_its_slice(
    client: tuple[App, dict[str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ruling Z: `/r/<id>/page?slice=N` is the page of member N of a held universal file (walked alone, listed
    first), made once and kept; a bad number is 400, no member N or a file that is not universal 404, both behind the
    session."""
    app, h = client
    fat = mg.universal([mg.minimal(), mg.minimal()])
    pid = upload(app, h, fat, "fat")[1]["id"]
    s, hd, body = call(app, "GET", f"/r/{pid}/page?slice=1", h)
    assert s == 200 and body.decode() == rep.report(fat, "fat", slice=1)
    assert "frame-ancestors 'self'" in hd["Content-Security-Policy"]
    made: list[int | None] = []
    real = rep.report
    monkeypatch.setattr(appmod, "report", lambda *a, **k: made.append(k.get("slice")) or real(*a, **k))  # type: ignore[func-returns-value]
    assert call(app, "GET", f"/r/{pid}/page?slice=1", h)[0] == 200 and made == []  # kept
    for q, status in (("slice=2", 404), ("slice=x", 400), ("slice=1&slice=0", 400), ("slice=" + "9" * 20, 400)):
        assert call(app, "GET", f"/r/{pid}/page?{q}", h)[0] == status, q
    elf = upload(app, h)[1]["id"]
    assert call(app, "GET", f"/r/{elf}/page?slice=0", h)[0] == 404
    assert call(app, "GET", f"/r/{pid}/page?slice=0")[0] == 403
