"""Which Capstone decoder an ELF, PE or Mach-O machine maps to. Facts of the header only: machine, class, endianness,
flags."""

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
# [machine.h CPU_TYPE_X86, CPU_TYPE_X86_64, CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_POWERPC,
# CPU_TYPE_POWERPC64]
CPU_TYPE_X86, CPU_TYPE_X86_64, CPU_TYPE_ARM = 7, 0x01000007, 12
CPU_TYPE_ARM64, CPU_TYPE_ARM64_32 = 0x0100000C, 0x0200000C
CPU_TYPE_POWERPC, CPU_TYPE_POWERPC64 = 18, 0x01000012
NOT_WALKED = "32-bit ARM and PowerPC Mach-O files are not walked: "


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


def select_macho(cputype: int) -> Arch | str:
    """The decoder for a Mach-O header's cputype [machine.h CPU_TYPE_*], or why there is none. The subtype does not
    change the decoder: arm64e [machine.h CPU_SUBTYPE_ARM64E] is CPU_TYPE_ARM64 code."""
    if cputype == CPU_TYPE_ARM:
        # design Ruling 6: no header field says whether the code at a root is ARM or Thumb
        return NOT_WALKED + "the headers give no rule for ARM or Thumb at a root"
    if cputype in (CPU_TYPE_POWERPC, CPU_TYPE_POWERPC64):
        return NOT_WALKED + "PowerPC files are read for their layout only"
    # [machine.h CPU_ARCH_ABI64_32]: "ABI for 64-bit hardware with 32-bit types": the 64-bit ARM instruction set
    elf = {CPU_TYPE_X86: (EM_386, 32), CPU_TYPE_X86_64: (EM_X86_64, 64), CPU_TYPE_ARM64: (EM_AARCH64, 64),
           CPU_TYPE_ARM64_32: (EM_AARCH64, 64)}.get(cputype)  # fmt: skip
    if elf is None:
        return f"machine 0x{cputype:x} has no decoder"
    return select(elf[0], elf[1], True, 0)
