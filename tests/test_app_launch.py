"""Launch and lifecycle of `prosector app`: a private launch page, no token in argv or on stdout, and the stop signals."""

from __future__ import annotations

import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from prosector import __main__ as cli
from prosector import app as app_mod
from prosector import launch
from prosector.app import App
from app_client import MARK, call, start_app


@pytest.fixture(autouse=True)
def graphical(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DISPLAY", ":0")


def test_launch_page_private_and_holds_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    d = launch.private_dir(launch.folder_choice("app", "", tmp_path, {"XDG_RUNTIME_DIR": str(tmp_path)}))
    assert d.parent == tmp_path and stat.S_IMODE(d.stat().st_mode) == 0o700
    page = launch.write_launch_page(d, 4321, "tok-123")
    assert stat.S_IMODE(page.stat().st_mode) == 0o600
    text = page.read_text()
    assert "tok-123" in text and 'http-equiv="refresh"' in text and "http://127.0.0.1:4321/#tok-123" in text
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    other = launch.private_dir(launch.folder_choice("app", "", tmp_path, {}))
    assert other.parent == Path(tempfile.gettempdir())
    other.rmdir()


def test_folder_choice(tmp_path: Path) -> None:
    (tmp_path / "snap" / "firefox").mkdir(parents=True)
    (tmp_path / ".var" / "app" / "org.x.Y").mkdir(parents=True)
    env = {"XDG_RUNTIME_DIR": "/run/u"}
    fc = launch.folder_choice
    assert fc("default", "firefox_firefox.desktop", tmp_path, env) == tmp_path / "snap" / "firefox" / "common"
    assert fc("default", "org.x.Y.desktop", tmp_path, env) == tmp_path / ".var" / "app" / "org.x.Y" / "cache"
    assert fc("default", "snapx_a.desktop", tmp_path, env) == Path("/run/u")  # no ~/snap/snapx
    assert fc("default", "org.no.Such.desktop", tmp_path, env) == Path("/run/u")
    assert fc("default", "", tmp_path, env) == Path("/run/u")
    assert fc("app", "firefox_firefox.desktop", tmp_path, env) == Path("/run/u")
    assert fc("default", "", tmp_path, {}) == Path(tempfile.gettempdir())


def test_find_app_browser_skips_snap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    snap = tmp_path / "snap"
    snap.mkdir()
    (snap / "chromium").write_text("#!/bin/sh\n")
    (snap / "chromium").chmod(0o755)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "chromium").symlink_to(snap / "chromium")
    (tmp_path / "bin" / "google-chrome").write_text("#!/bin/sh\n")
    (tmp_path / "bin" / "google-chrome").chmod(0o755)
    monkeypatch.setattr(launch, "SNAP_PREFIX", str(snap) + "/")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert launch.find_app_browser() == str(tmp_path / "bin" / "google-chrome")
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    assert launch.find_app_browser() is None


def test_token_not_in_argv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    class Fake:
        def __init__(self, args: list[str], **kw: Any) -> None:
            seen.append((args, kw))

    monkeypatch.setattr(subprocess, "Popen", Fake)
    page = launch.write_launch_page(tmp_path, 1234, "SECRET-TOKEN")
    launch.open_window(page, "chromium", tmp_path)
    args, kw = seen[0]
    assert args[0] == "chromium" and any(a.startswith("--app=file:") for a in args)
    assert not any("SECRET-TOKEN" in a for a in args)
    assert kw["start_new_session"] is True and kw["stdout"] == subprocess.DEVNULL


def test_default_browser_asks_xdg_without_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ran: list[list[str]] = []

    def fake_run(args: list[str], **kw: Any) -> Any:
        ran.append(args)
        return subprocess.CompletedProcess(args, 0, stdout="firefox_firefox.desktop\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert launch.default_browser_desktop() == "firefox_firefox.desktop"
    assert ran == [["xdg-settings", "get", "default-web-browser"]]

    def missing(args: list[str], **kw: Any) -> Any:
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    assert launch.default_browser_desktop() == ""


def _run_main(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> tuple[int, App]:
    """Run main(argv) with the idle loop returning at once; returns (code, the app)."""
    box: list[App] = []

    def stop(self: App, *a: Any, **k: Any) -> None:
        box.append(self)

    monkeypatch.setattr(App, "run_until_idle", stop)
    return cli.main(argv), box[0]


def test_stdout_has_no_token(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[str] = []
    orig = App.__init__

    def init(self: App, *a: Any, **k: Any) -> None:
        orig(self, *a, **k)
        captured.append(self.launch_token)

    monkeypatch.setattr(App, "__init__", init)
    code, _ = _run_main(["app", "--no-browser"], monkeypatch)
    out = capsys.readouterr()
    assert code == 0 and captured[0] not in out.out + out.err
    line = out.out.strip()
    assert line.startswith("prosector app: open ") and line.endswith("launch.html (readable only by you)")


def test_idle_stop_without_hello() -> None:
    app = App()
    try:
        t = time.monotonic()
        app.run_until_idle(None, idle_s=0.3, grace_s=0.3)
        assert time.monotonic() - t < 2
    finally:
        app.shutdown()


def test_idle_stop_after_hello_and_busy() -> None:
    app, h = start_app()
    try:
        assert call(app, "POST", "/alive", h)[0] == 204
        with app.lock:
            app.busy += 1
        done = threading.Event()
        threading.Thread(target=lambda: (app.run_until_idle(None, idle_s=0.3, grace_s=5), done.set())).start()
        assert not done.wait(1.0)  # busy: never stops
        with app.lock:
            app.busy -= 1
            app.last_seen = time.monotonic()
        t = time.monotonic()
        assert done.wait(3.0) and time.monotonic() - t >= 0.25
    finally:
        app.shutdown()


def test_alive_keeps_it_running() -> None:
    app, h = start_app()
    try:
        done = threading.Event()
        threading.Thread(target=lambda: (app.run_until_idle(None, idle_s=0.4, grace_s=5), done.set())).start()
        for _ in range(8):
            call(app, "POST", "/alive", h)
            time.sleep(0.1)
        assert not done.is_set()
        assert done.wait(3.0)
    finally:
        app.shutdown()


def test_stops_when_window_process_exits() -> None:
    app = App()
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        t = time.monotonic()
        app.run_until_idle(proc, idle_s=60, grace_s=60)
        assert time.monotonic() - t < 5
    finally:
        app.shutdown()


def test_no_browser_found_prints_launch_path(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(launch, "find_app_browser", lambda: None)
    monkeypatch.setattr(launch, "default_browser_desktop", lambda: "")
    monkeypatch.setattr(launch.webbrowser, "open", lambda url: False)
    got: list[int] = []

    def stop(self: App, *a: Any, **k: Any) -> None:
        got.append(call(self, "GET", "/", {"Host": f"127.0.0.1:{self.port}"})[0])

    monkeypatch.setattr(App, "run_until_idle", stop)
    assert cli.main(["app"]) == 0
    out = capsys.readouterr()
    assert "no browser could be opened" in out.err
    assert out.out.strip().startswith("prosector app: open ") and got == [200]


def test_opened_in_a_window_line(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch, "find_app_browser", lambda: None)
    monkeypatch.setattr(launch, "default_browser_desktop", lambda: "")
    monkeypatch.setattr(launch.webbrowser, "open", lambda url: True)
    code, app = _run_main(["app"], monkeypatch)
    assert code == 0
    assert capsys.readouterr().out.strip() == f"prosector app: http://127.0.0.1:{app.port}/ (opened in a window)"


def test_port_in_use_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    try:
        assert cli.main(["app", "--no-browser", "--port", str(s.getsockname()[1])]) == 2
    finally:
        s.close()
    assert capsys.readouterr().err.startswith("prosector: cannot listen on 127.0.0.1:")


def test_cleanup_removes_private_dir_and_hello_deletes_page(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def stop(self: App, *a: Any, **k: Any) -> None:
        page = Path(capsys.readouterr().out.split("open ")[1].split(" (readable")[0])
        seen["page"], seen["existed"] = page, page.exists()
        assert call(self, "POST", "/hello", MARK, self.launch_token.encode())[0] == 200
        seen["after_hello"] = page.exists()

    monkeypatch.setattr(App, "run_until_idle", stop)
    assert cli.main(["app", "--no-browser"]) == 0
    assert seen["existed"] and not seen["after_hello"] and not seen["page"].parent.exists()


def test_ctrl_c_exits_0(monkeypatch: pytest.MonkeyPatch) -> None:
    def stop(self: App, *a: Any, **k: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(App, "run_until_idle", stop)
    assert cli.main(["app", "--no-browser"]) == 0


def test_missing_bundle_is_said_once(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_mod, "bundle_problem", lambda: "no bundle here")
    monkeypatch.setattr(cli, "bundle_problem", lambda: "no bundle here")
    code, _ = _run_main(["app", "--no-browser"], monkeypatch)
    assert code == 0 and capsys.readouterr().err.count("no bundle here") == 1


def test_ctrl_c_terminates_the_window_process(monkeypatch: pytest.MonkeyPatch) -> None:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    folders: list[Path] = []
    monkeypatch.setattr(launch, "find_app_browser", lambda: "chromium")
    monkeypatch.setattr(launch, "open_window", lambda page, browser, folder: (folders.append(folder), child)[1])

    def stop(self: App, *a: Any, **k: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(App, "run_until_idle", stop)
    try:
        assert cli.main(["app"]) == 0
        assert child.poll() is not None and not folders[0].exists()
    finally:
        child.kill()
        child.wait()


def test_explicit_app_without_browser_falls_back_to_default(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    folders: list[str] = []
    monkeypatch.setattr(launch, "find_app_browser", lambda: None)
    monkeypatch.setattr(launch, "default_browser_desktop", lambda: "firefox_firefox.desktop")
    monkeypatch.setattr(
        launch, "folder_choice", lambda kind, answer, home, env: (folders.append(f"{kind}:{answer}"), Path("/tmp"))[1]
    )
    monkeypatch.setattr(launch.webbrowser, "open", lambda url: False)
    code, _ = _run_main(["app", "--browser", "app"], monkeypatch)
    out = capsys.readouterr()
    assert code == 0 and folders == ["default:firefox_firefox.desktop"]
    assert "no app-mode browser found" in out.err and "(opened in a window)" not in out.out


def test_script_that_hands_over_to_a_snap_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "bin").mkdir()
    wrap = tmp_path / "bin" / "chromium-browser"
    wrap.write_text('#!/bin/sh\nexec /snap/bin/chromium "$@"\n')
    wrap.chmod(0o755)
    real = tmp_path / "bin" / "google-chrome"
    real.write_bytes(b"\x7fELF" + b"/snap/" * 10)  # a binary that merely mentions it is not a script
    real.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert launch.find_app_browser() == str(real)
    real.unlink()
    assert launch.find_app_browser() is None


def test_no_display_opens_nothing(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DISPLAY")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)

    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("must not open anything")

    monkeypatch.setattr(launch.webbrowser, "open", boom)
    monkeypatch.setattr(launch, "open_window", boom)
    code, _ = _run_main(["app"], monkeypatch)
    out = capsys.readouterr()
    assert code == 0 and "no graphical session" in out.err
    assert out.out.startswith("prosector app: open ") and "launch.html" in out.out


def test_browser_that_ends_at_once_falls_back(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    quick = tmp_path / "quick"
    quick.write_text("#!/bin/sh\nexit 0\n")
    quick.chmod(0o755)
    opened: list[str] = []
    monkeypatch.setattr(launch, "find_app_browser", lambda: str(quick))
    monkeypatch.setattr(launch, "default_browser_desktop", lambda: "")
    monkeypatch.setattr(launch.webbrowser, "open", lambda url: (opened.append(url), True)[1])
    real = App.run_until_idle
    waits: list[Any] = []

    def run(self: App, proc: Any, *a: Any, **k: Any) -> bool:
        waits.append(proc)
        return real(self, proc, *a, **k) if proc is not None else False

    monkeypatch.setattr(App, "run_until_idle", run)
    assert cli.main(["app"]) == 0
    assert "ended at once" in capsys.readouterr().err
    assert len(opened) == 1 and opened[0].startswith("file://") and waits[1] is None


def test_launch_folder_falls_back(tmp_path: Path) -> None:
    (tmp_path / "snap" / "firefox").mkdir(parents=True)  # but no .../common
    run = tmp_path / "run"
    run.mkdir()
    folder, page = launch.make_launch_page(
        "default", "firefox_firefox.desktop", tmp_path, {"XDG_RUNTIME_DIR": str(run)}, 1, "t"
    )
    assert folder.parent == run and page.exists()


def test_no_launch_page_exits_2(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*a: Any) -> Any:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(launch, "make_launch_page", full)
    assert cli.main(["app", "--no-browser"]) == 2
    # the last line: a checkout without a built bundle says that first
    assert capsys.readouterr().err.splitlines()[-1].startswith("prosector: cannot write the launch page")


def test_sigterm_cleans_up(monkeypatch: pytest.MonkeyPatch) -> None:
    folders: list[Path] = []
    orig = launch.make_launch_page

    def spy(*a: Any) -> Any:
        r = orig(*a)
        folders.append(r[0])
        return r

    monkeypatch.setattr(launch, "make_launch_page", spy)

    def stop(self: App, *a: Any, **k: Any) -> None:
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(1)  # the handler raises here

    monkeypatch.setattr(App, "run_until_idle", stop)
    before = signal.getsignal(signal.SIGTERM)
    assert cli.main(["app", "--no-browser"]) == 0
    assert not folders[0].exists() and signal.getsignal(signal.SIGTERM) is before


def test_second_ctrl_c_still_removes_the_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    folders: list[Path] = []
    killed: list[bool] = []

    class Stubborn:
        def poll(self) -> None:
            return None

        def terminate(self) -> None:
            pass

        def wait(self, t: float | None = None) -> None:
            raise KeyboardInterrupt

        def kill(self) -> None:
            killed.append(True)

    monkeypatch.setattr(launch, "find_app_browser", lambda: "chromium")
    monkeypatch.setattr(launch, "open_window", lambda page, browser, folder: (folders.append(folder), Stubborn())[1])
    monkeypatch.setattr(subprocess, "Popen", Stubborn)  # so the isinstance check accepts it

    def stop(self: App, *a: Any, **k: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(App, "run_until_idle", stop)
    assert cli.main(["app"]) == 0
    assert killed and not folders[0].exists()


def test_display_is_named_only_on_x11_and_wayland_systems() -> None:
    assert not launch.has_display({}, platform="linux")
    assert launch.has_display({"WAYLAND_DISPLAY": "wayland-0"}, platform="linux")
    assert launch.has_display({}, platform="darwin")
    assert launch.has_display({}, platform="win32")
