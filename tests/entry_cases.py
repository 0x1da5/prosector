"""Mach-O files built with `machogen` and the entry fact the text and the page give each (test_cli, test_report)."""

from __future__ import annotations

import machogen as mg


def entry_cases() -> list[tuple[str, bytes, str]]:
    """Mach-O files and the entry fact the text and the page give them: by `macho.entry_command` / `entry_found` only."""
    g = mg.G()
    bad = [g.cmd(mg.LC_FILESET_ENTRY, g.pack("QQII", 0, 0, 9999, 0)) for _ in range(210)]  # 210 errors: the cap
    filler = [g.cmd(0x7F, b"")] * 10_000  # the load-command walk stops at 10,000
    return [
        ("neither", mg.minimal(entry=False), "none (no LC_MAIN or LC_UNIXTHREAD read)"),
        ("main", mg.minimal(), "0x100000f00 (LC_MAIN) in __TEXT,__text (sect:1.0)"),
        ("A: LC_MAIN at address 0",
         g.file([g.seg("__TEXT", 0x2000, 0x2000, 0x2000, 0x2000, maxprot=5, initprot=5), g.main(0)], size=0x4000),
         "0x0 (LC_MAIN)"),
        ("B2: its error past the error cap",
         g.file([g.seg("__DATA", 0x2000, 0x2000, 0x2000, 0x2000), *bad, g.main(0)], size=0x4000),
         "none (the LC_MAIN gives no address; see the notes)"),
        ("C: LC_MAIN with no __TEXT, LC_UNIXTHREAD with a PC",
         g.file([g.seg("__DATA", 0x2000, 0x2000, 0x2000, 0x2000), g.main(0), g.thread([(4, g.x86_64(0x2010))])],
                size=0x4000),
         "none (the LC_MAIN gives no address; see the notes)"),
        ("LC_UNIXTHREAD with no state of the CPU type", mg.minimal(entry=False, more=[g.thread([(99, bytes(8))])]),
         "none (the LC_UNIXTHREAD gives no address; see the notes)"),
        ("LC_MAIN past the load-command cap", g.file([*filler, g.main(0)], size=0x4000),
         "none (no LC_MAIN or LC_UNIXTHREAD read)"),
    ]  # fmt: skip
