"""CLI: `python -m format_inspector layout <path>` prints the layout model as JSON."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys

from ._meta import __version__
from .layout import layout


def _name(path: str) -> str:
    """A path as it may be shown on a terminal: control and non-ASCII characters as escapes."""
    return path.encode("unicode_escape", "backslashreplace").decode("ascii")


def _read(path: str) -> bytes | None:
    """The file's bytes, or None after a message. Only a regular file is read: a FIFO would block and a device
    such as /dev/zero would never end."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            print(f"format_inspector: cannot read {_name(path)}: not a regular file", file=sys.stderr)
            return None
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as e:
        print(f"format_inspector: cannot read {_name(path)}: {e.strerror or e}", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="format_inspector", description="Static file-format layout inspector.")
    ap.add_argument("--version", action="version", version=f"format-inspector {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("layout", help="print the layout model of a file as JSON")
    lp.add_argument("path")
    args = ap.parse_args(argv)
    data = _read(args.path)
    if data is None:
        return 2
    text = json.dumps(layout(data), sort_keys=True, indent=2) + "\n"
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:  # e.g. `| head`: the reader left, not an error
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
