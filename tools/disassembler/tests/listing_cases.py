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


def pe_cases() -> dict[str, bytes]:
    """PE inputs whose `listing@2` output was recorded from 0.4.0 (golden/listing-v2-pe.json), built with struct only."""
    from pegen import TEXT, build
    from test_pe_walk import TEXT_RVA, X86_TEXT, x64_pe

    text = [{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT}]
    return {
        "x64_dll": x64_pe(tls=[0x140000000 + TEXT_RVA + 0x30, 0], pdata=[TEXT_RVA + 0x40]),
        "i386": build(plus=False, machine=0x14C, sections=text, entry=TEXT_RVA + 0x10, characteristics=0x102),
        "no_code": build(),
        "truncated": build()[:0x90],
    }
