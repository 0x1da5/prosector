"""Inputs whose `listing@1` output was recorded from 0.3.0 (golden/listing-v1.json), built with struct only."""

from __future__ import annotations

import struct

from elfbuild import Spec, build
from test_walk import X86, x86_spec


def cases() -> dict[str, bytes]:
    a64 = b"".join(
        struct.pack("<I", w)
        for w in [0x94000004, 0x54000040, 0xD61F0000, 0x14000002, 0xD65F03C0, 0xD65F03C0, 0xDEADBEEF]
    )
    return {
        "x86": build(x86_spec()),
        "aarch64": build(Spec(code=a64, machine=183)),
        "x86_short": build(Spec(code=X86[:5])),
        "unknown_machine": build(x86_spec(machine=0xF3)),
        "not_elf": b"not an elf",
        "mz": b"MZ" + bytes(100),
    }
