"""The one module that touches Capstone: a typed seam over its untyped Python binding.

Every decode goes through `Decoder.run`; nothing else in the package imports capstone.
"""

from __future__ import annotations

import importlib.metadata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import capstone  # pyright: ignore[reportMissingTypeStubs]
from capstone import arm  # pyright: ignore[reportMissingTypeStubs]

_cs: Any = capstone
_arm: Any = arm

X86: int = _cs.CS_ARCH_X86
ARM: int = _cs.CS_ARCH_ARM
ARM64: int = _cs.CS_ARCH_ARM64
MIPS: int = _cs.CS_ARCH_MIPS
PPC: int = _cs.CS_ARCH_PPC
SPARC: int = _cs.CS_ARCH_SPARC

MODE_32: int = _cs.CS_MODE_32
MODE_64: int = _cs.CS_MODE_64
MODE_ARM: int = _cs.CS_MODE_ARM
MODE_THUMB: int = _cs.CS_MODE_THUMB
MODE_MIPS32: int = _cs.CS_MODE_MIPS32
MODE_MIPS64: int = _cs.CS_MODE_MIPS64
MODE_V9: int = _cs.CS_MODE_V9
MODE_BIG: int = _cs.CS_MODE_BIG_ENDIAN
MODE_LITTLE: int = _cs.CS_MODE_LITTLE_ENDIAN

# ARM instruction ids and condition codes (ARM needs detail: any instruction may be conditional or write pc)
ARM_INS_B: int = _arm.ARM_INS_B
ARM_INS_BL: int = _arm.ARM_INS_BL
ARM_INS_BLX: int = _arm.ARM_INS_BLX
ARM_INS_BX: int = _arm.ARM_INS_BX
ARM_INS_BXJ: int = _arm.ARM_INS_BXJ
ARM_INS_CBZ: int = _arm.ARM_INS_CBZ
ARM_INS_CBNZ: int = _arm.ARM_INS_CBNZ
ARM_INS_TBB: int = _arm.ARM_INS_TBB
ARM_INS_TBH: int = _arm.ARM_INS_TBH
ARM_INS_POP: int = _arm.ARM_INS_POP
ARM_INS_LDM: int = _arm.ARM_INS_LDM
ARM_INS_UDF: int = _arm.ARM_INS_UDF
ARM_INS_IT: int = _arm.ARM_INS_IT
ARM_CC_AL: int = _arm.ARM_CC_AL
ARM_CC_INVALID: int = _arm.ARM_CC_INVALID
ARM_REG_PC: int = _arm.ARM_REG_PC


def version() -> str:
    """The installed capstone package version (the binding's own string lags behind its release)."""
    try:
        return importlib.metadata.version("capstone")
    except importlib.metadata.PackageNotFoundError:
        return str(_cs.__version__)


@dataclass(frozen=True, slots=True)
class Insn:
    """One decoded instruction. `cc` and `writes_pc` are filled only by a decoder with detail on (ARM)."""

    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    id: int
    cc: int
    writes_pc: bool


class Decoder:
    """A Capstone handle for one architecture and mode. `detail` is turned on only where flow needs it (ARM)."""

    def __init__(self, arch: int, mode: int, detail: bool) -> None:
        self._md: Any = _cs.Cs(arch, mode)
        self._md.detail = detail
        self._detail = detail

    def run(self, code: bytes, address: int) -> Iterator[Insn]:
        """Instructions from the start of `code`, in order, until the bytes end or one does not decode."""
        detail = self._detail
        for i in self._md.disasm(code, address):
            cc = 0
            wpc = False
            if detail:
                cc = int(i.cc)
                if "pc" in i.op_str:
                    _r, w = i.regs_access()
                    wpc = ARM_REG_PC in w
            yield Insn(int(i.address), int(i.size), bytes(i.bytes), str(i.mnemonic), str(i.op_str), int(i.id), cc, wpc)
