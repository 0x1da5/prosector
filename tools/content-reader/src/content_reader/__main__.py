"""CLI: `python -m content_reader hashes|strings <path>` prints the model as JSON."""

from __future__ import annotations

import argparse
import json
import os
import sys

from ._meta import __version__
from .files import read_file, shown
from .hashes import hashes
from .strings import strings


def seconds(text: str) -> float:
    """A `--time-budget`: a finite number of seconds above 0."""
    try:
        s = float(text)
    except ValueError:
        s = 0.0
    if not (0 < s < float("inf")):  # also refuses nan
        raise argparse.ArgumentTypeError(f"must be a number of seconds above 0, not {text!r}")
    return s


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="content-reader", description="Content facts about a file's bytes.")
    ap.add_argument("--version", action="version", version=f"content-reader {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("hashes", help="print the MD5, SHA-1 and SHA-256 digests as JSON").add_argument("path")
    sp = sub.add_parser("strings", help="print the printable ASCII and UTF-16LE strings as JSON")
    sp.add_argument("path")
    sp.add_argument(
        "--time-budget", type=seconds, metavar="S", help="stop scanning after S seconds, above 0 (recorded in limits)"
    )
    args = ap.parse_args(argv)
    try:
        data = read_file(args.path)
    except OSError as e:
        print(f"content-reader: cannot read {shown(args.path)}: {e.strerror or e}", file=sys.stderr)
        return 2
    model = hashes(data) if args.cmd == "hashes" else strings(data, args.time_budget)
    text = json.dumps(model, sort_keys=True, indent=2) + "\n"
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:  # e.g. `| head`: the reader left, not an error
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
