"""CLI: `python -m format_inspector layout <path> [--slice N]` prints the layout model as JSON (with --slice, member N's
model of a universal file)."""

from __future__ import annotations

import argparse
import json
import os
import sys

from ._meta import __version__
from .files import read_file, shown
from .layout import layout, member


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="format_inspector", description="Static file-format layout inspector.")
    ap.add_argument("--version", action="version", version=f"format-inspector {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("layout", help="print the layout model of a file as JSON")
    lp.add_argument("path")
    lp.add_argument(
        "--schema",
        type=int,
        choices=(1, 2, 3),
        default=None,
        help="layout schema version (default: 1 for an ELF file, 2 for a PE file, 3 for a Mach-O file)",
    )
    lp.add_argument("--slice", type=int, default=None, help="a universal file: print member N's model only")
    args = ap.parse_args(argv)
    try:
        data = read_file(args.path)
    except OSError as e:
        print(f"format_inspector: cannot read {shown(args.path)}: {e.strerror or e}", file=sys.stderr)
        return 2
    model = layout(data, args.schema)
    if args.slice is not None:
        try:
            model = member(data, args.slice, model)
        except ValueError as e:  # not universal, no member N, or member N not read
            print(f"format_inspector: {e}", file=sys.stderr)
            return 2
    text = json.dumps(model, sort_keys=True, indent=2) + "\n"
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:  # e.g. `| head`: the reader left, not an error
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
