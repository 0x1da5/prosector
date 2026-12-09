"""strings@1: runs of printable ASCII and of printable ASCII as UTF-16LE, at any alignment."""

from __future__ import annotations

import re
import time
from typing import Any

from ._meta import PARSER

SCHEMA = "content-reader/strings@1"
MIN_LENGTH = 4
MAX_STRINGS = 200_000
MAX_VALUE = 4096
WINDOW = 1 << 20  # the scan advances by windows so the clock is read even where nothing matches
CLOCK_EVERY = 4096  # matches between clock reads

_PATTERNS = {
    "ascii": re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LENGTH),
    "utf-16le": re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LENGTH),
}


def _scan(pat: re.Pattern[bytes], data: bytes, deadline: float | None) -> tuple[list[tuple[int, int]], int, bool]:
    """(start, end) of up to MAX_STRINGS + 1 runs in order, how far the scan got (all bytes before it are
    decided), and whether the clock stopped it."""
    out: list[tuple[int, int]] = []
    n, pos = len(data), 0
    while pos < n:
        if deadline is not None and time.monotonic() > deadline:
            return out, pos, True
        end = min(pos + WINDOW, n)
        m = pat.search(data, pos, end)
        if m is None:  # a run that begins in the last bytes of the window may be incomplete: look again from there
            pos = end if end == n else end - 2 * MIN_LENGTH + 1
            continue
        s, e = m.span()
        if e >= end - 1 and end < n:  # touches the window's edge: take the run's true end
            full = pat.match(data, s)
            e = full.end() if full else e
        pos = e
        out.append((s, e))
        if len(out) > MAX_STRINGS:
            return out, n, False
        if deadline is not None and len(out) % CLOCK_EVERY == 0 and time.monotonic() > deadline:
            return out, e, True
    return out, n, False


def strings(data: bytes, time_s: float | None = None) -> dict[str, Any]:
    """The strings of `data` sorted by (offset, encoding). Caps (MAX_STRINGS, MAX_VALUE, `time_s`) are recorded in
    `limits`; a clock stop keeps exactly the strings that lie before the point both scans had reached."""
    deadline = None if time_s is None else time.monotonic() + time_s
    runs: list[tuple[int, str, int]] = []
    reach, timed_out = len(data), False
    for enc, pat in _PATTERNS.items():
        found, upto, cut = _scan(pat, data, deadline)
        runs += [(s, enc, e) for s, e in found]
        if cut:
            reach, timed_out = min(reach, upto), True
    runs.sort()
    if timed_out:
        runs = [r for r in runs if r[0] < reach]
    limits: list[dict[str, Any]] = []
    if len(runs) > MAX_STRINGS:
        del runs[MAX_STRINGS:]
        limits.append({"what": "strings", "shown": MAX_STRINGS, "total": None})
    out: list[dict[str, Any]] = []
    longest = 0
    for s, enc, e in runs:
        size = e - s
        chars = size if enc == "ascii" else size // 2
        longest = max(longest, chars)
        kept = data[s : s + min(chars, MAX_VALUE) * (1 if enc == "ascii" else 2) : 1 if enc == "ascii" else 2]
        out.append({"offset": s, "encoding": enc, "chars": chars, "bytes": size, "value": kept.decode("ascii")})
    if longest > MAX_VALUE:
        limits.append({"what": "value", "shown": MAX_VALUE, "total": longest})
    if timed_out:
        limits.append({"what": "time", "shown": len(out), "total": None})
    return {
        "schema": SCHEMA,
        "parser": dict(PARSER),
        "file_size": len(data),
        "min_length": MIN_LENGTH,
        "encodings": list(_PATTERNS),
        "strings": out,
        "errors": [],
        "limits": limits,
    }
