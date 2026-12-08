"""The `prosector` command: `inspect`, `disasm` and `report` over one file. It reads the file's bytes; it never runs,
loads or emulates them.

`--json` hands the arguments to the tool's own CLI (`python -m format_inspector layout`, `python -m disassembler
listing`), so the JSON is that tool's, byte for byte; the text is rendered from the same model (`text.py`)."""

from __future__ import annotations

import argparse
import os
import stat
import sys
from collections.abc import Iterable

import disassembler.__main__ as disassembler_cli
import format_inspector.__main__ as format_inspector_cli
from disassembler import Caps, disassemble
from format_inspector import layout

from . import __version__
from .text import disasm_text, layout_text, shown

NEVER_RUN = "It reads the file's bytes; it never runs, loads or emulates them."


def _fail(what: str, path: str, why: str) -> None:
    print(f"prosector: cannot {what} {shown(path)}: {why}", file=sys.stderr)


def _read(path: str) -> bytes | None:
    """The bytes of the regular file at `path`, or None (said on stderr). A FIFO, a device or a directory is refused
    before any read: opened non-blocking, so a FIFO cannot hang it, and never read, so /dev/zero cannot fill memory."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        _fail("read", path, e.strerror or str(e))
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        _fail("read", path, "not a regular file")
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            return fh.read()
    except OSError as e:
        _fail("read", path, e.strerror or str(e))
        return None


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:  # one of them does not exist (yet)
        return False


def _write(lines: Iterable[str]) -> None:
    try:
        for line in lines:
            sys.stdout.write(line + "\n")
        sys.stdout.flush()
    except BrokenPipeError:  # e.g. `| head`: the reader left, not an error
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _lines(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        n = -1
    if n < 0:
        raise argparse.ArgumentTypeError(f"must be a whole number, 0 or more, not {text!r}")
    return n


def _seconds(text: str) -> float:
    try:
        s = float(text)
    except ValueError:
        s = 0.0
    if not (0 < s < float("inf")):  # also refuses nan
        raise argparse.ArgumentTypeError(f"must be a number of seconds above 0, not {text!r}")
    return s


def _parser() -> argparse.ArgumentParser:
    import disassembler
    import format_inspector

    ap = argparse.ArgumentParser(prog="prosector", description=f"Looks at a file's layout and code. {NEVER_RUN}")
    ap.add_argument(
        "--version",
        action="version",
        version=f"prosector {__version__} (format-inspector {format_inspector.__version__},"
        f" disassembler {disassembler.__version__})",
    )
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="{inspect,disasm,report}")
    ip = sub.add_parser("inspect", help="how the file sits on disk and how a loader would map it")
    ip.add_argument("path")
    ip.add_argument("--json", action="store_true", help="print the format-inspector/layout@1 model instead")
    dp = sub.add_parser("disasm", help="the instructions a deterministic walk reaches from the file's walk roots")
    dp.add_argument("path")
    dp.add_argument("--json", action="store_true", help="print the disassembler/listing@1 model instead")
    dp.add_argument("--tsv", help="with --json: write the instruction listing here")
    dp.add_argument("--idx", help="with --json: write the listing index (JSON) here")
    dp.add_argument("--time-budget", type=_seconds, default=None, help="seconds the walk may take (above 0)")
    rp = sub.add_parser("report", help="one self-contained HTML page: the layout map and the disassembly")
    rp.add_argument("path")
    rp.add_argument("-o", "--output", required=True, help="the HTML file to write")
    rp.add_argument(
        "--lines", type=_lines, default=None, help="instructions listed on the page (0 or more, default 10,000)"
    )
    rp.add_argument("--time-budget", type=_seconds, default=None, help="seconds the walk may take (above 0)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.cmd == "inspect":
        if args.json:
            return format_inspector_cli.main(["layout", "--", args.path])
        data = _read(args.path)
        if data is None:
            return 2
        _write(layout_text(layout(data), args.path))
        return 0
    if args.cmd == "disasm":
        if args.json:
            extra = [f"--{k}={v}" for k, v in (("tsv", args.tsv), ("idx", args.idx)) if v]
            if args.time_budget is not None:
                extra.append(f"--time-budget={args.time_budget}")
            return disassembler_cli.main(["listing", *extra, "--", args.path])
        if args.tsv or args.idx:
            print("prosector: --tsv and --idx go with --json", file=sys.stderr)
            return 2
        data = _read(args.path)
        if data is None:
            return 2
        r = disassemble(data, caps=Caps(time_s=args.time_budget))
        _write(disasm_text(r.model, r.tsv, args.path))
        return 0
    from .report import BundleMissing, report

    if _same_file(args.output, args.path):
        _fail("write", args.output, "it is the input file")
        return 2
    data = _read(args.path)
    if data is None:
        return 2
    try:
        page = report(data, os.path.basename(args.path), lines=args.lines, time_s=args.time_budget)
    except BundleMissing as e:
        print(f"prosector: {e}", file=sys.stderr)
        return 2
    try:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(page)
    except OSError as e:
        _fail("write", args.output, e.strerror or str(e))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
