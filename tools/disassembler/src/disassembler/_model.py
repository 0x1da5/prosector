"""Reads the numbers of a format-inspector layout model: integers, or lowercase hex strings such as "0x1f"."""

from __future__ import annotations

import re
from typing import Any

_HEX = re.compile(r"0x[0-9a-f]+")


def hexint(v: Any) -> int | None:
    """`v` as an int; None when it is neither an int nor a lowercase `0x` hex string (no sign, space or `_`)."""
    if isinstance(v, int):
        return v
    if isinstance(v, str) and _HEX.fullmatch(v):
        return int(v, 16)
    return None
