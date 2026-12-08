"""Reads the numbers of a format-inspector layout model: integers, or lowercase hex strings such as "0x1f"."""

from __future__ import annotations

from typing import Any


def hexint(v: Any) -> int | None:
    """`v` as an int; None when it is neither an int nor a hex string."""
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 16)
        except ValueError:
            return None
    return None
