"""CLI: `python -m disassembler listing <path> [--tsv FILE] [--idx FILE] [--time-budget S]`.

Prints the listing@1 model as JSON (sorted keys) on stdout; the instruction listing and its index go to the
files named (they are not printed)."""

from __future__ import annotations

import argparse
import json
import os
import sys

from format_inspector import read_file, shown

from ._meta import __version__
from .listing import disassemble
from .walk import Caps


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="disassembler", description="Static disassembler (walk from the roots).")
    ap.add_argument("--version", action="version", version=f"disassembler {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("listing", help="print the listing model of a file as JSON")
    lp.add_argument("path")
    lp.add_argument("--tsv", help="write the instruction listing here")
    lp.add_argument("--idx", help="write the listing index (JSON) here")
    lp.add_argument("--time-budget", type=float, default=None, help="seconds the walk may take")
    args = ap.parse_args(argv)
    try:
        data = read_file(args.path)
    except OSError as e:
        print(f"disassembler: cannot read {shown(args.path)}: {e.strerror or e}", file=sys.stderr)
        return 2
    result = disassemble(data, caps=Caps(time_s=args.time_budget))
    idx = json.dumps(result.index, sort_keys=True) + "\n"
    for path, body in ((args.tsv, result.tsv), (args.idx, idx.encode())):
        if path:
            try:
                with open(path, "wb") as fh:
                    fh.write(body)
            except OSError as e:
                print(f"disassembler: cannot write {shown(path)}: {e.strerror or e}", file=sys.stderr)
                return 2
    text = json.dumps(result.model, sort_keys=True) + "\n"  # no indent: a capped hostile model stays small
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
