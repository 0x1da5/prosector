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


def pe_cases() -> dict[str, bytes]:
    """PE inputs whose `layout@2` output was recorded from 0.4.0 (golden/layout-v2-pe.json), built with struct only."""
    import pegen

    rdata_va = 0x2000
    imp = pegen.import_blob(rdata_va, [(b"KERNEL32.dll", [b"ExitProcess", 7]), (b"user32.dll", [3])])
    exp = pegen.export_blob(rdata_va + 0x200, 1, [0x1010, b"OTHER.fn\0"], [(b"f1", 0), (b"fwd", 1)])
    rdata = imp.ljust(0x200, b"\0") + exp
    return {
        "pe64_tables": pegen.build(
            sections=[
                {"name": b".text", "data": b"\x90" * 0x20 + b"\xc3", "chars": pegen.TEXT},
                {"name": b".rdata", "data": rdata, "chars": pegen.RDATA},
            ],
            dirs={0: (rdata_va + 0x200, len(exp)), 1: (rdata_va, len(imp))},
            entry=0x1000,
            characteristics=0x2022,
        ),
        "pe32": pegen.build(plus=False, machine=0x14C, entry=0x1000, characteristics=0x102, overlay=b"tail"),
        "pe_truncated": pegen.build()[:0x90],
        "pe_bad_alignment": pegen.build(section_alignment=0x10, file_alignment=0x3),
    }
