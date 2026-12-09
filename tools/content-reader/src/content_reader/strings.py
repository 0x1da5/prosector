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
MAX_TEXT = 8 * 1024 * 1024  # characters kept in all, so the page stays bounded
WINDOW = 1 << 20  # the scan advances by windows so the clock is read even where nothing matches

_PATTERNS = {
    "ascii": re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LENGTH),
    "utf-16le": re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LENGTH),
}


class _Scan:
    """One pattern's scan: `pos` is how far it got (every byte before it is decided), `found` the (start, end) runs."""

    def __init__(self, pat: re.Pattern[bytes], data: bytes) -> None:
        self.pat, self.data, self.pos = pat, data, 0
        self.found: list[tuple[int, int]] = []

    def step(self) -> None:
        """Advance by one window, taking at most one run."""
        data, pat, pos = self.data, self.pat, self.pos
        n = len(data)
        end = min(pos + WINDOW, n)
        m = pat.search(data, pos, end)
        if m is None:  # a run that begins in the last bytes of the window may be incomplete: look again from there
            self.pos = end if end == n else end - 2 * MIN_LENGTH + 1
            return
        s, e = m.span()
        if e >= end - 1 and end < n:  # touches the window's edge: take the run's true end
            full = pat.match(data, s)
            e = full.end() if full else e
        self.found.append((s, e))
        self.pos = n if len(self.found) > MAX_STRINGS else e  # past the count cap nothing more is kept


def strings(data: bytes, time_s: float | None = None) -> dict[str, Any]:
    """The strings of `data` sorted by (offset, encoding). Caps (MAX_STRINGS, MAX_TEXT, MAX_VALUE, `time_s`) are
    recorded in `limits`; a clock stop keeps exactly the strings that lie before the point both scans had reached."""
    deadline = None if time_s is None else time.monotonic() + time_s
    scans = {enc: _Scan(pat, data) for enc, pat in _PATTERNS.items()}
    timed_out = False
    while (cur := min(scans.values(), key=lambda sc: sc.pos)).pos < len(data):
        if deadline is not None and time.monotonic() > deadline:
            timed_out = True
            break
        cur.step()
    reach = min(sc.pos for sc in scans.values())
    runs = sorted((s, enc, e) for enc, sc in scans.items() for s, e in sc.found)
    if timed_out:
        runs = [r for r in runs if r[0] < reach]
    limits: list[dict[str, Any]] = []
    capped = len(runs) > MAX_STRINGS
    del runs[MAX_STRINGS:]
    out: list[dict[str, Any]] = []
    longest = text = 0
    for s, enc, e in runs:
        size = e - s
        chars = size if enc == "ascii" else size // 2
        if text + min(chars, MAX_VALUE) > MAX_TEXT:
            capped = True
            break
        text += min(chars, MAX_VALUE)
        longest = max(longest, chars)
        kept = data[s : s + min(chars, MAX_VALUE) * (1 if enc == "ascii" else 2) : 1 if enc == "ascii" else 2]
        out.append({"offset": s, "encoding": enc, "chars": chars, "bytes": size, "value": kept.decode("ascii")})
    if capped:
        limits.append({"what": "strings", "shown": len(out), "total": None})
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
