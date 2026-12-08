"""Opening the app's window: a private launch page that holds the launch token, and the browser that shows it.

The token lives only in the 0600 page inside a 0700 folder: never in an argument list, never on stdout."""

from __future__ import annotations

import html
import os
import shutil
import subprocess
import sys
import tempfile
import webbrowser
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "brave-browser", "microsoft-edge")
SNAP_PREFIX = "/snap/"  # a confined browser cannot read the launch page from an ordinary folder


def folder_choice(kind: Literal["app", "default"], xdg_answer: str, home: Path, env: Mapping[str, str]) -> Path:
    """Where the launch page's private folder goes. A confined default browser can only read its own folders."""
    if kind == "default" and xdg_answer.endswith(".desktop"):
        stem = xdg_answer.removesuffix(".desktop")
        snap = stem.split("_", 1)[0]
        if "_" in stem and (home / "snap" / snap).is_dir():
            return home / "snap" / snap / "common"
        if "_" not in stem and (home / ".var" / "app" / stem).is_dir():
            return home / ".var" / "app" / stem / "cache"
    return Path(env.get("XDG_RUNTIME_DIR") or tempfile.gettempdir())


def private_dir(base: Path | None = None) -> Path:
    """A new folder (mode 0700) inside `base`, default the runtime folder or the temporary folder."""
    return Path(tempfile.mkdtemp(prefix="prosector-", dir=base or os.environ.get("XDG_RUNTIME_DIR") or None))


def write_launch_page(folder: Path, port: int, token: str) -> Path:
    url = html.escape(f"http://127.0.0.1:{port}/#{token}")
    page = folder / "launch.html"
    fd = os.open(page, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(
            f'<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={url}">'
            f'<title>prosector</title><p><a href="{url}">Open prosector</a></p>\n'
        )
    return page


def make_launch_page(
    kind: Literal["app", "default"], xdg_answer: str, home: Path, env: Mapping[str, str], port: int, token: str
) -> tuple[Path, Path]:
    """(private folder, launch page). The chosen folder may be missing or full: then the runtime folder, then the
    temporary folder. Raises OSError when none works."""
    first = folder_choice(kind, xdg_answer, home, env)
    tried: list[Path] = []
    last: OSError | None = None
    for base in (
        first,
        Path(env["XDG_RUNTIME_DIR"]) if env.get("XDG_RUNTIME_DIR") else None,
        Path(tempfile.gettempdir()),
    ):
        if base is None or base in tried:
            continue
        tried.append(base)
        folder = None
        try:
            folder = private_dir(base)
            return folder, write_launch_page(folder, port, token)
        except OSError as e:
            last = e
            if folder is not None:
                shutil.rmtree(folder, ignore_errors=True)
    raise last or OSError("no folder for the launch page")


def has_display(env: Mapping[str, str], platform: str = sys.platform) -> bool:
    """Whether a graphical session is named: without one a browser would be a text browser, or nothing.

    Only X11/Wayland systems name their session in the environment; macOS and Windows always have one."""
    if platform in ("darwin", "win32"):
        return True
    return bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))


def _snap(found: str) -> bool:
    """A snap browser, or a small script that hands over to one (read as bytes, never run)."""
    real = os.path.realpath(found)
    if found.startswith(SNAP_PREFIX) or real.startswith(SNAP_PREFIX) or os.path.basename(real) == "snap":
        return True
    try:
        with open(real, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return head.startswith(b"#!") and SNAP_PREFIX.encode() in head


def find_app_browser() -> str | None:
    for name in BROWSERS:
        found = shutil.which(name)
        if found and not _snap(found):
            return found
    return None


def default_browser_desktop() -> str:
    """The desktop file `xdg-settings` names as the default browser, or "" (unknown, or no xdg-settings)."""
    try:
        r = subprocess.run(
            ["xdg-settings", "get", "default-web-browser"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def open_window(page: Path, browser: str | None, folder: Path) -> subprocess.Popen[bytes] | bool:
    """Show `page` in a window: in app mode with `browser` (a process that ends when the window closes), else in
    the default browser (whether it took it)."""
    if browser:
        try:
            return subprocess.Popen(
                [
                    browser,
                    f"--app={page.as_uri()}",
                    f"--user-data-dir={folder / 'profile'}",
                    "--no-first-run",
                    "--no-default-browser-check",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            return False
    return webbrowser.open(page.as_uri())
