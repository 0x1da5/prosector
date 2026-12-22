"""The `prosector` command: `inspect`, `disasm` and `report` over one file. It reads the file's bytes; it never runs,
loads or emulates them.

`--json` hands the arguments to the tool's own CLI (`python -m format_inspector layout`, `python -m disassembler
listing`), so the JSON is that tool's, byte for byte; the text is rendered from the same model (`text.py`)."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import threading
from pathlib import Path
from collections.abc import Iterable

import disassembler.__main__ as disassembler_cli
import format_inspector.__main__ as format_inspector_cli
from content_reader import hashes
from disassembler import DEFAULT_TIME_S, Caps, disassemble
from format_inspector import layout, member, read_file, shown

from . import __version__
from .report import bundle_problem
from .text import disasm_text, layout_text

_STOPS = tuple(getattr(signal, n) for n in ("SIGTERM", "SIGHUP") if hasattr(signal, n))


def _interrupt(signum: int, frame: object) -> None:
    raise KeyboardInterrupt  # SIGTERM and SIGHUP end the app like Ctrl-C: the window and the private folder go too


TIME_HELP = f"seconds the walk may take (above 0; default {DEFAULT_TIME_S:g})"
SLICE_HELP = "a universal file: member N only (from 0)"
NEVER_RUN = "It reads the file's bytes; it never runs, loads or emulates them."


def _fail(what: str, path: str, why: str) -> None:
    print(f"prosector: cannot {what} {shown(path)}: {why}", file=sys.stderr)


def _read(path: str) -> bytes | None:
    """The bytes of the regular file at `path`, or None (said on stderr)."""
    try:
        return read_file(path)
    except OSError as e:
        _fail("read", path, e.strerror or str(e))
        return None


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
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="{inspect,disasm,report,app,desktop-install}")
    ip = sub.add_parser("inspect", help="how the file sits on disk and how a loader would map it")
    ip.add_argument("path")
    ip.add_argument("--json", action="store_true", help="print the format-inspector/layout model instead")
    ip.add_argument(
        "--schema",
        type=int,
        choices=(1, 2, 3),
        default=None,
        help="layout schema version (default: 1 for an ELF file, 2 for a PE file, 3 for a Mach-O file)",
    )
    ip.add_argument("--slice", type=int, default=None, help=SLICE_HELP)
    dp = sub.add_parser("disasm", help="the instructions a deterministic walk reaches from the file's walk roots")
    dp.add_argument("path")
    dp.add_argument("--json", action="store_true", help="print the disassembler/listing model instead")
    dp.add_argument(
        "--schema",
        type=int,
        choices=(1, 2, 3),
        default=None,
        help="listing schema version (default: 1 for an ELF file, 2 for a PE file, 3 for a Mach-O file)",
    )
    dp.add_argument("--slice", type=int, default=None, help=SLICE_HELP)
    dp.add_argument("--tsv", help="with --json: write the instruction listing here (a universal file: with --slice)")
    dp.add_argument("--idx", help="with --json: write the listing index (JSON) here")
    dp.add_argument("--time-budget", type=disassembler_cli.seconds, default=DEFAULT_TIME_S, help=TIME_HELP)
    rp = sub.add_parser("report", help="one self-contained HTML page: the layout map and the disassembly")
    rp.add_argument("path")
    rp.add_argument("-o", "--output", required=True, help="the HTML file to write")
    rp.add_argument(
        "--lines", type=_lines, default=None, help="instructions listed on the page (0 or more, default 10,000)"
    )
    rp.add_argument("--time-budget", type=disassembler_cli.seconds, default=DEFAULT_TIME_S, help=TIME_HELP)
    app = sub.add_parser("app", help="a window that shows the report page for any file dropped on it")
    app.add_argument("--port", type=int, default=0, help="the port on 127.0.0.1 (default: any free one)")
    app.add_argument("--no-browser", action="store_true", help="print the launch page's path instead of opening it")
    app.add_argument("--browser", choices=("auto", "app", "default"), default="auto", help="which window to open")
    app.add_argument("--lines", type=_lines, default=None, help="instructions listed on a page (default 10,000)")
    app.add_argument("--time-budget", type=disassembler_cli.seconds, default=DEFAULT_TIME_S, help=TIME_HELP)
    di = sub.add_parser("desktop-install", help="add prosector to the applications menu (this user only)")
    di.add_argument("--uninstall", action="store_true", help="remove the menu entry and icon")
    return ap


def _desktop(args: argparse.Namespace) -> int:
    from . import desktop

    try:
        paths = desktop.uninstall() if args.uninstall else desktop.install(desktop.default_exe())
    except OSError as e:
        _fail("write", "the menu entry", e.strerror or str(e))
        return 2
    for p in paths:
        print(p)
    return 0


def _app(args: argparse.Namespace) -> int:
    from . import launch
    from .app import App

    try:
        app = App(lines=args.lines, time_s=args.time_budget, port=args.port)
    except (OSError, OverflowError) as e:
        print(
            f"prosector: cannot listen on 127.0.0.1:{args.port}: {getattr(e, 'strerror', None) or e}", file=sys.stderr
        )
        return 2
    folder: Path | None = None
    proc: subprocess.Popen[bytes] | None = None
    env = os.environ
    old = (
        {n: signal.signal(n, _interrupt) for n in _STOPS}
        if threading.current_thread() is threading.main_thread()
        else {}
    )
    try:
        problem = bundle_problem()
        if problem:
            print(f"prosector: {problem}", file=sys.stderr)
        show = not args.no_browser and launch.has_display(env)
        if not args.no_browser and not show:
            print(
                "prosector: no graphical session (DISPLAY and WAYLAND_DISPLAY are unset); not opening a window",
                file=sys.stderr,
            )
        browser = launch.find_app_browser() if show and args.browser != "default" else None
        if args.browser == "app" and not browser and show:
            print("prosector: no app-mode browser found; using the default browser", file=sys.stderr)
        kind = "app" if browser else "default"
        answer = launch.default_browser_desktop() if kind == "default" and show else ""
        try:
            folder, page = launch.make_launch_page(kind, answer, Path.home(), env, app.port, app.launch_token)
        except OSError as e:
            _fail("write", "the launch page", e.strerror or str(e))
            return 2
        app.on_hello = lambda: page.unlink(missing_ok=True)
        app.serve_in_thread()
        opened: subprocess.Popen[bytes] | bool = False
        if show:
            opened = launch.open_window(page, browser, folder)
            if not opened:
                print("prosector: no browser could be opened", file=sys.stderr)
        proc = opened if isinstance(opened, subprocess.Popen) else None
        if opened:
            print(f"prosector app: http://127.0.0.1:{app.port}/ (opened in a window)", flush=True)
        else:
            print(f"prosector app: open {page} (readable only by you)", flush=True)
        if app.run_until_idle(proc):  # the window's process ended before it showed the page
            print("prosector: the app-mode browser ended at once; using the default browser", file=sys.stderr)
            proc = None
            answer = launch.default_browser_desktop()
            shutil.rmtree(folder, ignore_errors=True)
            folder = None
            try:
                folder, page = launch.make_launch_page("default", answer, Path.home(), env, app.port, app.launch_token)
            except OSError as e:
                _fail("write", "the launch page", e.strerror or str(e))
                return 2
            if not launch.open_window(page, None, folder):
                print("prosector: no browser could be opened", file=sys.stderr)
                print(f"prosector app: open {page} (readable only by you)", flush=True)
            app.run_until_idle(None)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if proc is not None and proc.poll() is None:  # its own session: Ctrl-C never reaches it
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        except KeyboardInterrupt:  # a second Ctrl-C: stop waiting, still clean up
            proc.kill()  # pyright: ignore[reportOptionalMemberAccess]
        finally:
            app.shutdown()
            if folder is not None:
                shutil.rmtree(folder, ignore_errors=True)
            for n, h in old.items():
                signal.signal(n, h)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.cmd == "inspect":
        if args.json:
            pick = [f"--{k}={v}" for k, v in (("schema", args.schema), ("slice", args.slice)) if v is not None]
            return format_inspector_cli.main(["layout", *pick, "--", args.path])
        data = _read(args.path)
        if data is None:
            return 2
        model = layout(data, args.schema)
        if args.slice is not None:
            try:
                alone = member(data, args.slice, model)  # read as a separate file: its own table-text budget
            except ValueError as e:  # not universal, no member N, or member N not read
                print(f"prosector: {e}", file=sys.stderr)
                return 2
            slices = list(model["slices"])
            slices[args.slice] = {**slices[args.slice], "layout": alone}
            model = {**model, "slices": slices}
        _write(layout_text(model, args.path, hashes(data), only=args.slice))
        return 0
    if args.cmd == "disasm":
        if args.json:
            given = (("tsv", args.tsv), ("idx", args.idx), ("schema", args.schema), ("slice", args.slice))
            extra = [f"--{k}={v}" for k, v in given if v not in (None, "")]
            extra.append(f"--time-budget={args.time_budget}")
            return disassembler_cli.main(["listing", *extra, "--", args.path])
        if args.tsv or args.idx:
            print("prosector: --tsv and --idx go with --json", file=sys.stderr)
            return 2
        data = _read(args.path)
        if data is None:
            return 2
        lm = layout(data, args.schema)
        try:
            r = disassemble(data, lm, caps=Caps(time_s=args.time_budget), slice=args.slice)
        except ValueError as e:  # no member N, member N not read, or not a universal file
            print(f"prosector: {e}", file=sys.stderr)
            return 2
        walked = [(x.model, x.tsv) if x else None for x in r.members]
        _write(disasm_text(r.model, r.tsv, args.path, walked, lm, args.slice))
        return 0
    if args.cmd == "app":
        return _app(args)
    if args.cmd == "desktop-install":
        return _desktop(args)
    from .report import BundleMissing, report

    if disassembler_cli.same_file(args.output, args.path):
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
