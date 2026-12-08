"""A menu entry and icon for the current user (freedesktop): a click runs `prosector app`. It writes only under the
user's data home, never a system folder."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

ENTRY = "applications/prosector.desktop"
ICON = "icons/hicolor/scalable/apps/prosector.svg"


def _data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")


def _quote(exe: str) -> str:
    """The Exec program, quoted per the Desktop Entry spec: `"`, backtick, `$`, `\\` escaped; `%` doubled."""
    out = "".join("\\" + c if c in '"`$\\' else c for c in exe).replace("%", "%%")
    return f'"{out}"'


def _entry(exe: str) -> str:
    # The spec escapes backslashes twice (string value, then Exec quoting), so a literal one becomes four.
    quoted = _quote(exe).replace("\\", "\\\\")
    return (
        "[Desktop Entry]\nType=Application\nName=prosector\n"
        "Comment=Looks at a file's layout and code; never runs it\n"
        f"Exec={quoted} app\nIcon=prosector\nTerminal=false\nCategories=Development;Utility;\n"
    )


def default_exe() -> str:
    return str(Path(shutil.which("prosector") or sys.argv[0]).resolve())


def install(exe: str) -> list[Path]:
    home = _data_home()
    entry, icon = home / ENTRY, home / ICON
    for path in (entry, icon):
        path.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text(_entry(exe), encoding="utf-8")
    icon.write_bytes((resources.files("prosector") / "prosector.svg").read_bytes())
    _update(entry.parent)
    return [entry, icon]


def uninstall() -> list[Path]:
    home = _data_home()
    gone: list[Path] = []
    for path in (home / ENTRY, home / ICON):
        try:
            path.unlink()
            gone.append(path)
        except FileNotFoundError:
            pass
    _update(home / "applications")
    return gone


def _update(apps: Path) -> None:
    tool = shutil.which("update-desktop-database")
    if tool and apps.is_dir():
        try:
            subprocess.run([tool, str(apps)], check=False, capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            pass
