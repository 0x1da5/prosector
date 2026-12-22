"""The walk: decode from the roots, follow direct jumps, branches and calls inside the executable mapped bytes.

A worklist ordered by address (then by when the start was found). Each start is decoded one instruction after
another until an unconditional jump, a return, a trap, a byte that does not decode, the end of its mapped range, or
an address already decoded. An instruction whose bytes overlap one decoded at another start is a conflict: it is
not listed, and its path stops. Indirect branches are recorded, never followed. The same bytes, model and caps
give the same walk, byte for byte; only the time budget can cut it differently, and then `limits` says so.
"""

from __future__ import annotations

import heapq
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

from . import _cs
from .arch import Arch
from .flow import ENDS, Kind, classify
from .roots import Root
from .space import Space, Span

CHUNK_MIN = 64  # bytes handed to Capstone for a new path; doubled while the path runs on
CHUNK_MAX = 4096
CLOCK_EVERY = 1024  # instructions between looks at the clock
IT_BLOCK = 16  # bytes a Thumb IT instruction can govern (four 32-bit instructions)
# a chunk cut before an IT block starts again at the IT; that chunk must then hold the IT (2) and its block
assert CHUNK_MIN >= IT_BLOCK + 2

FREE, START, INSIDE = 0, 1, 2
DEFAULT_TIME_S = 20.0  # the budget the command lines, the page and the app give a walk; `Caps()` itself has none


@dataclass(frozen=True)
class Caps:
    instructions: int = 2_000_000
    roots: int = 200_000
    symbols: int = 100_000
    listing_bytes: int = 48 * 1024 * 1024  # the host keeps one raw file under 64 MiB
    gaps: int = 100_000
    blocks: int = 100_000  # listed in the model; the listing keeps every instruction
    indirect: int = 100_000
    conflicts: int = 100_000
    time_s: float | None = None


@dataclass
class Result:
    # by file offset, the listing line (newline included): its address and size are its second and third fields
    lines: dict[int, str] = field(default_factory=dict[int, str])
    thumb: set[int] = field(default_factory=set[int])  # the offsets of the lines decoded as Thumb
    starts: dict[int, tuple[str, int | None]] = field(default_factory=dict[int, tuple[str, int | None]])
    indirect: list[int] = field(default_factory=list[int])
    conflicts: set[int] = field(default_factory=set[int])
    listing_bytes: int = 0
    stopped: tuple[str, float | int] | None = None  # (what, the cap) when the walk ended at a cap


def _clean(s: str) -> str:
    return s.replace("\t", " ").replace("\n", " ").replace("\r", " ")


def run(data: bytes, arch: Arch, space: Space, roots: list[Root], caps: Caps) -> Result:
    res = Result()
    mark = bytearray(len(data))
    decoders = {False: _cs.Decoder(arch.cs_arch, arch.cs_mode, arch.detail)}
    if arch.thumb_mode is not None:
        decoders[True] = _cs.Decoder(arch.cs_arch, arch.thumb_mode, arch.detail)
    deadline = None if caps.time_s is None else time.monotonic() + caps.time_s
    seq = 0
    work: list[tuple[int, int, bool, str, int | None]] = []
    for r in roots:
        heapq.heappush(work, (r.vaddr, seq, r.thumb, r.kind, None))
        seq += 1
    count = 0
    ahead: tuple[int, int, Span, Iterator[_cs.Insn]] | None = None  # where the last path ended, and what follows

    def push(vaddr: int, thumb: bool, kind: str, src: int) -> None:
        nonlocal seq
        if space.find(vaddr) is not None:
            heapq.heappush(work, (vaddr, seq, thumb, kind, src))
            seq += 1

    while work:
        vaddr, _s, thumb, kind, src = heapq.heappop(work)
        span = space.find(vaddr)
        if span is None:
            continue
        off = span.fstart + (vaddr - span.vstart)
        if mark[off] == START:
            continue
        dec = decoders[thumb]
        stop_after: int | None = None  # instructions left to decode before the path ends (a delay slot)
        chunk = CHUNK_MIN
        first = True
        # A path that starts where the last one ended (same mode and address) reads on in the instructions already
        # decoded past that end, instead of asking Capstone for the same bytes again. Not in Thumb: Capstone's IT
        # state there depends on where a call started.
        insns = None
        if ahead is not None and ahead[0] == off and ahead[1] == vaddr and ahead[2] is span and not thumb:
            insns = ahead[3]
        ahead = None
        start = end = off
        while stop_after != 0:
            limit = span.fstart + (span.vend - span.vstart)
            if off >= limit:
                break
            got = False
            reused = insns is not None
            if insns is None:
                start, end = off, min(off + chunk, limit)
                insns = dec.run(data[start:end], vaddr)
            for i in insns:
                got = True
                o, n = off, i.size
                if thumb and i.id == _cs.ARM_INS_IT and start < o and o + n + IT_BLOCK > end and end < limit:
                    break  # Capstone keeps IT state only within one call: the next chunk starts at the IT
                if mark[o] == START:
                    stop_after = 0
                    break
                if mark[o] == INSIDE or any(mark[o + 1 : o + n]):
                    res.conflicts.add(o)
                    stop_after = 0
                    break
                if count >= caps.instructions:
                    res.stopped = ("instructions", caps.instructions)
                    return res
                if deadline is not None and count % CLOCK_EVERY == 0 and time.monotonic() > deadline:
                    res.stopped = ("time_s", caps.time_s or 0)
                    return res
                f = classify(arch.name, i)
                tthumb = thumb != f.switch
                tgt = f.target
                if tgt is not None and arch.thumb_mode is not None:
                    tthumb = tthumb or bool(tgt & 1)
                    tgt &= ~1
                text = (
                    f"{o:x}\t{i.address:x}\t{n}\t{i.raw.hex()}\t{_clean(i.mnemonic)}\t{_clean(i.op_str)}\t"
                    f"{'-' if tgt is None else format(tgt, 'x')}\n"
                )
                size_b = len(text) if text.isascii() else len(text.encode())
                if res.listing_bytes + size_b > caps.listing_bytes:
                    res.stopped = ("listing_bytes", caps.listing_bytes)
                    return res
                res.listing_bytes += size_b
                mark[o] = START
                mark[o + 1 : o + n] = b"\x02" * (n - 1)
                res.lines[o] = text
                if thumb:
                    res.thumb.add(o)
                if first:
                    res.starts[o] = (kind, src)
                    first = False
                count += 1
                if f.indirect:
                    res.indirect.append(o)
                if tgt is not None and f.kind in (Kind.CALL, Kind.JUMP, Kind.BRANCH):
                    push(tgt, tthumb, "branch" if f.kind is Kind.BRANCH else f.kind.value, o)
                off += n
                vaddr += n
                if stop_after is not None:
                    stop_after -= 1
                elif f.kind in ENDS:
                    stop_after = 1 if arch.delay_slot and not f.no_delay else 0
                if stop_after == 0:
                    if not thumb:
                        ahead = (off, vaddr, span, insns)  # every instruction taken so far was used
                    break
            insns = None
            if reused:
                continue  # the decoded instructions ran out: decode afresh from here
            if not got:
                break  # a byte that does not decode (or too few bytes left for one instruction)
            chunk = min(chunk * 2, CHUNK_MAX)
    return res
