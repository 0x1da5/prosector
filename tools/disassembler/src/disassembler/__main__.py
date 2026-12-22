"""CLI: `python -m disassembler listing <path> [--slice N] [--tsv FILE] [--idx FILE] [--time-budget S]`.

Prints the listing@1 (or, with --schema 2 or for a PE file, listing@2; with --schema 3 or for a Mach-O file, listing@3)
model as JSON (sorted keys) on stdout; the instruction listing and its index go to the files named (they are not
printed). A universal file prints its container listing, or with --slice N member N's listing; --tsv and --idx need
--slice there."""

from __future__ import annotations

import argparse
import json
import os
import sys

from format_inspector import layout, read_file, shown

from ._meta import __version__
from .listing import disassemble
from .walk import DEFAULT_TIME_S, Caps


def seconds(text: str) -> float:
    """A `--time-budget`: a finite number of seconds above 0."""
    try:
        s = float(text)
    except ValueError:
        s = 0.0
    if not (0 < s < float("inf")):  # also refuses nan
        raise argparse.ArgumentTypeError(f"must be a number of seconds above 0, not {text!r}")
    return s


def same_file(a: str, b: str) -> bool:
    """Whether two paths name one file (an output must never be its own input)."""
    try:
        return os.path.samefile(a, b)
    except OSError:  # one of them does not exist (yet)
        return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="disassembler", description="Static disassembler (walk from the roots).")
    ap.add_argument("--version", action="version", version=f"disassembler {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("listing", help="print the listing model of a file as JSON")
    lp.add_argument("path")
    lp.add_argument(
        "--schema",
        type=int,
        choices=(1, 2, 3),
        default=None,
        help="listing schema version (default: 1 for an ELF file, 2 for a PE file, 3 for a Mach-O file)",
    )
    lp.add_argument("--tsv", help="write the instruction listing here")
    lp.add_argument("--idx", help="write the listing index (JSON) here")
    lp.add_argument(
        "--time-budget",
        type=seconds,
        default=DEFAULT_TIME_S,
        help=f"seconds the walk may take (above 0; default {DEFAULT_TIME_S:g})",
    )
    lp.add_argument("--slice", type=int, default=None, help="a universal file: list member N only")
    args = ap.parse_args(argv)
    for out in (args.tsv, args.idx):
        if out and same_file(out, args.path):
            print(f"disassembler: cannot write {shown(out)}: it is the input file", file=sys.stderr)
            return 2
    try:
        data = read_file(args.path)
    except OSError as e:
        print(f"disassembler: cannot read {shown(args.path)}: {e.strerror or e}", file=sys.stderr)
        return 2
    lm = layout(data, args.schema)
    if lm.get("format") == "macho-fat" and args.slice is None and (args.tsv or args.idx):  # checked before the walk
        print("disassembler: a universal file has one listing per member: --tsv and --idx need --slice N",
              file=sys.stderr)  # fmt: skip
        return 2
    try:
        result = disassemble(data, model=lm, caps=Caps(time_s=args.time_budget), slice=args.slice)
    except ValueError as e:  # no member N, member N not read, or not a universal file
        print(f"disassembler: {e}", file=sys.stderr)
        return 2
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
