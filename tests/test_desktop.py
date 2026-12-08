import xml.etree.ElementTree as ET
from importlib import resources
from pathlib import Path

import pytest

from prosector import desktop
from prosector.__main__ import main


@pytest.fixture(autouse=True)
def data_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("PATH", "")  # no update-desktop-database
    return tmp_path


def _exec(path: Path) -> str:
    return next(x for x in path.read_text().splitlines() if x.startswith("Exec="))


def test_install_writes_entry_and_icon(data_home):
    entry, icon = desktop.install("/opt/bin/prosector")
    assert entry == data_home / "applications/prosector.desktop" and entry.is_file()
    assert icon == data_home / "icons/hicolor/scalable/apps/prosector.svg"
    assert _exec(entry) == 'Exec="/opt/bin/prosector" app'
    assert "Icon=prosector" in entry.read_text()
    assert ET.parse(icon).getroot().tag.endswith("svg")


def test_exe_with_space_is_quoted(data_home):
    (entry, _) = desktop.install("/my apps/pro$ector")
    assert _exec(entry) == 'Exec="/my apps/pro\\\\$ector" app'


def test_uninstall_removes_both(data_home, capsys):
    desktop.install("/x/prosector")
    assert len(desktop.uninstall()) == 2
    assert not list(data_home.rglob("prosector.*"))
    assert desktop.uninstall() == []


def test_icon_is_packaged():
    assert (resources.files("prosector") / "prosector.svg").read_bytes().startswith(b"<svg")


def test_cli(data_home, capsys):
    assert main(["desktop-install"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2
    assert main(["desktop-install", "--uninstall"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2
