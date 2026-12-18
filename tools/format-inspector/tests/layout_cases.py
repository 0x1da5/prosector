"""Inputs whose `layout@1` output was recorded from 0.3.0 (golden/layout-v1.json), built with struct only."""

from __future__ import annotations

import elfgen
import test_layout as tl


def cases() -> dict[str, bytes]:
    b0 = elfgen.body_start(32, 1)
    out: dict[str, bytes] = {
        "static_exec": tl.static_exec(),
        "elf32_big_endian": elfgen.build(
            cls=32,
            big=True,
            machine=8,
            segments=[{"type": 1, "flags": 5, "offset": 0, "vaddr": 0x08048000, "filesz": b0 + 8, "memsz": b0 + 8}],
            body=bytes(8),
        ),
        "not_elf": b"MZ" + bytes(100),
        "empty": b"",
        "truncated_header": b"\x7fELF\x02\x01\x01" + bytes(20),
        "bad_class": b"\x7fELF\x09\x01" + bytes(60),
    }
    for i, blob in enumerate(tl.hostile_files()):
        out[f"hostile_{i}"] = blob
    return out
