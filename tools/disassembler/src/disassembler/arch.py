"""Which Capstone decoder an ELF or PE machine maps to. Facts of the header only: machine, class, endianness, flags."""

from __future__ import annotations

from dataclasses import dataclass, replace

from . import _cs

EM_SPARC = 2
EM_386 = 3
EM_MIPS = 8
EM_PPC = 20
EM_PPC64 = 21
EM_ARM = 40
EM_SPARCV9 = 43
EM_X86_64 = 62
EM_AARCH64 = 183
EF_ARM_BE8 = 0x00800000  # ARM big-endian data, little-endian code
# [PE §Machine Types]
IMAGE_FILE_MACHINE_I386 = 0x14C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_MACHINE_ARMNT = 0x1C4  # "ARM Thumb-2 little endian"
IMAGE_FILE_MACHINE_ARM64EC = 0xA641  # "interoperability between native ARM64 and emulated x64 code"
IMAGE_FILE_MACHINE_ARM64X = 0xA64E  # "both native ARM64 and ARM64EC code to coexist in the same file"


@dataclass(frozen=True)
class Arch:
    name: str  # x86 | arm | aarch64 | mips | ppc | sparc
    mode: str  # "<variant> <code endianness>", e.g. "64 little"
    cs_arch: int
    cs_mode: int
    thumb_mode: int | None  # ARM only: the Capstone mode for Thumb code
    delay_slot: bool  # the instruction after a branch runs before the branch takes effect (MIPS, SPARC)
    detail: bool  # flow needs Capstone's detail (ARM: conditions and pc writes)


def select(machine: int, cls: int, little: bool, flags: int) -> Arch | str:
    """The decoder for this header, or why there is none."""
    end = _cs.MODE_LITTLE if little else _cs.MODE_BIG
    word = "little" if little else "big"
    if machine == EM_386:
        return Arch("x86", "32 little", _cs.X86, _cs.MODE_32, None, False, False)
    if machine == EM_X86_64:
        return Arch("x86", "64 little", _cs.X86, _cs.MODE_64, None, False, False)
    if machine == EM_ARM:
        # BE8 (ARMv6 and later): data big-endian, instructions little-endian
        code_little = little or bool(flags & EF_ARM_BE8)
        cend = _cs.MODE_LITTLE if code_little else _cs.MODE_BIG
        cword = "little" if code_little else "big"
        return Arch("arm", f"arm {cword}", _cs.ARM, _cs.MODE_ARM | cend, _cs.MODE_THUMB | cend, False, True)
    if machine == EM_AARCH64:
        # AArch64 instructions are little-endian in either data endianness
        return Arch("aarch64", "64 little", _cs.ARM64, _cs.MODE_LITTLE, None, False, False)
    if machine == EM_MIPS:
        bits = _cs.MODE_MIPS64 if cls == 64 else _cs.MODE_MIPS32
        return Arch("mips", f"{cls} {word}", _cs.MIPS, bits | end, None, True, False)
    if machine in (EM_PPC, EM_PPC64):
        bits = _cs.MODE_64 if machine == EM_PPC64 else _cs.MODE_32
        return Arch("ppc", f"{64 if machine == EM_PPC64 else 32} {word}", _cs.PPC, bits | end, None, False, False)
    if machine == EM_SPARC:
        return Arch("sparc", "32 big", _cs.SPARC, _cs.MODE_BIG, None, True, False)
    if machine == EM_SPARCV9:
        return Arch("sparc", "v9 big", _cs.SPARC, _cs.MODE_V9 | _cs.MODE_BIG, None, True, False)
    return f"machine 0x{machine:x} has no decoder"


def select_pe(machine: int) -> Arch | str:
    """The decoder for a PE image's Machine field [PE §Machine Types], or why there is none. Every machine it walks
    is little endian."""
    if machine == IMAGE_FILE_MACHINE_ARM64EC or machine == IMAGE_FILE_MACHINE_ARM64X:
        return "hybrid ARM64EC/ARM64X images are not walked"  # two instruction sets in one image
    elf = {IMAGE_FILE_MACHINE_I386: (EM_386, 32), IMAGE_FILE_MACHINE_AMD64: (EM_X86_64, 64),
           IMAGE_FILE_MACHINE_ARM64: (EM_AARCH64, 64), IMAGE_FILE_MACHINE_ARMNT: (EM_ARM, 32)}.get(machine)  # fmt: skip
    if elf is None:
        return f"machine 0x{machine:x} has no decoder"
    arch = select(elf[0], elf[1], True, 0)
    if machine == IMAGE_FILE_MACHINE_ARMNT and isinstance(arch, Arch):
        return replace(arch, mode="thumb little")  # "ARM Thumb-2 little endian": every root is Thumb (roots.find_pe)
    return arch
