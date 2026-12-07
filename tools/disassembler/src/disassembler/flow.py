"""Where control goes after one instruction, read from its encoding as Capstone prints it.

Per architecture, by mnemonic (and on ARM by instruction id, condition and the registers it writes). A
direct target is the literal address Capstone prints as the last operand; anything else is indirect.
Nothing here guesses: an instruction this table does not name as a branch continues to the next one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from . import _cs


class Kind(Enum):
    SEQ = "seq"  # on to the next instruction
    CALL = "call"  # target (if direct), then on to the next instruction
    JUMP = "jump"  # target (if direct); the path ends
    BRANCH = "branch"  # conditional: target (if direct) and on to the next instruction
    RET = "ret"  # the path ends
    COND_RET = "cond_ret"  # a conditional return: on to the next instruction
    STOP = "stop"  # a trap or undefined instruction: the path ends


ENDS = frozenset({Kind.JUMP, Kind.RET, Kind.STOP})


@dataclass(frozen=True, slots=True)
class Flow:
    kind: Kind
    target: int | None = None  # a direct target, as printed
    indirect: bool = False  # a branch or call whose target is not in the instruction
    switch: bool = False  # ARM: the target runs in the other instruction set (blx #imm)
    no_delay: bool = False  # this branch has no delay slot (annulled or compact) on a delay-slot architecture


SEQ = Flow(Kind.SEQ)
_LITERAL = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)")


def literal(op_str: str) -> int | None:
    """The last operand when it is a plain address literal (`0x401000`, `#0x8000`), else None."""
    tok = op_str.rsplit(",", 1)[-1].strip().lstrip("#")
    if _LITERAL.fullmatch(tok):
        return int(tok, 0) if tok.startswith("0x") else int(tok)
    return None


def _direct(kind: Kind, op_str: str) -> Flow:
    t = literal(op_str)
    return Flow(kind, t, indirect=t is None)


_X86_RET = frozenset({"ret", "retf", "retfq", "iret", "iretd", "iretq", "sysret", "sysretq", "sysexit", "sysexitq"})
_X86_STOP = frozenset({"hlt", "ud0", "ud1", "ud2"})
_X86_LOOP = frozenset({"loop", "loope", "loopne"})


def _x86(i: _cs.Insn) -> Flow:
    m = i.mnemonic.rsplit(" ", 1)[-1]  # drop prefixes: "bnd jmp", "notrack call", "repz ret"
    if m in _X86_RET:
        return Flow(Kind.RET)
    if m in _X86_STOP:
        return Flow(Kind.STOP)
    if m in ("call", "lcall"):
        return _direct(Kind.CALL, i.op_str)
    if m in ("jmp", "ljmp"):
        return _direct(Kind.JUMP, i.op_str)
    if (m.startswith("j") or m in _X86_LOOP) and literal(i.op_str) is not None:
        return _direct(Kind.BRANCH, i.op_str)
    return SEQ


_A64_RET = frozenset({"ret", "retaa", "retab", "eret", "eretaa", "eretab"})
_A64_JUMP_REG = frozenset({"br", "braa", "brab", "braaz", "brabz"})
_A64_CALL_REG = frozenset({"blr", "blraa", "blrab", "blraaz", "blrabz"})
_A64_COND = frozenset({"cbz", "cbnz", "tbz", "tbnz"})


def _aarch64(i: _cs.Insn) -> Flow:
    m = i.mnemonic
    if m in _A64_RET:
        return Flow(Kind.RET)
    if m == "b":
        return _direct(Kind.JUMP, i.op_str)
    if m == "bl":
        return _direct(Kind.CALL, i.op_str)
    if m in _A64_JUMP_REG:
        return Flow(Kind.JUMP, indirect=True)
    if m in _A64_CALL_REG:
        return Flow(Kind.CALL, indirect=True)
    if m.startswith(("b.", "bc.")) or m in _A64_COND:
        return _direct(Kind.BRANCH, i.op_str)
    if m == "udf":
        return Flow(Kind.STOP)
    return SEQ


def _arm(i: _cs.Insn) -> Flow:
    cond = i.cc not in (_cs.ARM_CC_AL, _cs.ARM_CC_INVALID)
    if i.id == _cs.ARM_INS_B:
        return _direct(Kind.BRANCH if cond else Kind.JUMP, i.op_str)
    if i.id == _cs.ARM_INS_BL:
        return _direct(Kind.CALL, i.op_str)
    if i.id == _cs.ARM_INS_BLX:
        t = literal(i.op_str)
        return Flow(Kind.CALL, t, indirect=t is None, switch=t is not None)
    if i.id in (_cs.ARM_INS_BX, _cs.ARM_INS_BXJ):
        if i.op_str == "lr":
            return Flow(Kind.COND_RET if cond else Kind.RET)
        return Flow(Kind.BRANCH if cond else Kind.JUMP, indirect=True)
    if i.id in (_cs.ARM_INS_CBZ, _cs.ARM_INS_CBNZ):
        return _direct(Kind.BRANCH, i.op_str)
    if i.id in (_cs.ARM_INS_TBB, _cs.ARM_INS_TBH):
        return Flow(Kind.JUMP, indirect=True)
    if i.id == _cs.ARM_INS_UDF:
        return Flow(Kind.STOP)
    if i.writes_pc:
        # pc loaded from the stack (pop, ldm sp) is the return idiom; mov pc, lr too; anything else is computed
        if i.id == _cs.ARM_INS_POP or (i.id == _cs.ARM_INS_LDM and i.op_str.startswith("sp")) or i.op_str == "pc, lr":
            return Flow(Kind.COND_RET if cond else Kind.RET)
        return Flow(Kind.BRANCH if cond else Kind.JUMP, indirect=True)
    return SEQ


_MIPS_COND = frozenset(
    {
        "beq", "bne", "beqz", "bnez", "bgez", "bgtz", "blez", "bltz", "beql", "bnel", "beqzl", "bnezl",
        "bgezl", "bgtzl", "blezl", "bltzl", "bc1t", "bc1f", "bc1tl", "bc1fl", "bc2t", "bc2f", "bc2tl", "bc2fl",
        "beqc", "bnec", "bltc", "bgec", "bltuc", "bgeuc", "beqzc", "bnezc", "blezc", "bgezc", "bgtzc", "bltzc",
        "bovc", "bnvc", "bc1eqz", "bc1nez", "bc2eqz", "bc2nez",
    }
)  # fmt: skip
_MIPS_COND_CALL = frozenset(
    {"bgezal", "bltzal", "bgezall", "bltzall", "beqzalc", "bnezalc", "blezalc", "bgezalc", "bgtzalc", "bltzalc"}
)
_MIPS_COMPACT = frozenset({"bc", "balc", "jic", "jialc", "jrc", "jalrc"})  # release 6: no delay slot


def _mips(i: _cs.Insn) -> Flow:
    m = i.mnemonic
    nd = m in _MIPS_COMPACT
    if m in ("jr", "jr.hb", "jrc"):
        if i.op_str == "$ra":
            return Flow(Kind.RET, no_delay=nd)
        return Flow(Kind.JUMP, indirect=True, no_delay=nd)
    if m in ("jalr", "jalr.hb", "jalrc", "jialc"):
        return Flow(Kind.CALL, indirect=True)
    if m in ("j", "b", "bc"):
        f = _direct(Kind.JUMP, i.op_str)
        return Flow(f.kind, f.target, f.indirect, no_delay=nd)
    if m == "jic":
        return Flow(Kind.JUMP, indirect=True, no_delay=True)
    if m in ("jal", "bal", "jalx", "balc") or m in _MIPS_COND_CALL:
        return _direct(Kind.CALL, i.op_str)
    if m in _MIPS_COND:
        return _direct(Kind.BRANCH, i.op_str)
    if m in ("eret", "deret", "eretnc"):
        return Flow(Kind.RET, no_delay=True)
    return SEQ


_PPC_NOT_BRANCH = frozenset({"bpermd", "brinc", "brh", "brw", "brd"})


def _ppc(i: _cs.Insn) -> Flow:
    m = i.mnemonic.rstrip("+-")
    if m in ("rfi", "rfid", "rfci", "rfmci"):
        return Flow(Kind.RET)
    if m == "trap":
        return Flow(Kind.STOP)
    if not m.startswith("b") or m in _PPC_NOT_BRANCH:
        return SEQ
    if m in ("b", "ba"):
        return _direct(Kind.JUMP, i.op_str)
    if m in ("bl", "bla"):
        return _direct(Kind.CALL, i.op_str)
    if m == "blr":
        return Flow(Kind.RET)
    if m == "bctr":
        return Flow(Kind.JUMP, indirect=True)
    if m.endswith(("lrl", "ctrl")):
        return Flow(Kind.CALL, indirect=True)
    if m.endswith("lr"):
        return Flow(Kind.COND_RET)
    if m.endswith("ctr"):
        return Flow(Kind.BRANCH, indirect=True)
    t = literal(i.op_str)
    if t is None:
        return SEQ
    if m.endswith(("l", "la")):
        return Flow(Kind.CALL, t)
    return Flow(Kind.BRANCH, t)


_SPARC_RET = frozenset({"ret", "retl", "rett", "retry", "done"})
_SPARC_NEVER = frozenset({"bn", "fbn", "cbn", "bpn", "fbpn"})
_SPARC_REG_BRANCH = frozenset({"brz", "brlez", "brlz", "brnz", "brgz", "brgez"})
_SPARC_NOT_BRANCH = frozenset({"bmask", "bshuffle"})


def _sparc(i: _cs.Insn) -> Flow:
    parts = i.mnemonic.split(",")
    m, annul = parts[0], "a" in parts[1:]
    if m == "call":
        return _direct(Kind.CALL, i.op_str)
    if m in _SPARC_RET:
        return Flow(Kind.RET)
    if m == "jmp":
        if i.op_str.startswith(("%i7+8", "%o7+8")):
            return Flow(Kind.RET)
        return Flow(Kind.JUMP, indirect=True)
    if m == "jmpl":
        return Flow(Kind.CALL, indirect=True)
    if m in ("illtrap", "unimp"):
        return Flow(Kind.STOP)
    if m in ("ba", "b", "fba", "cba", "bpa", "fbpa"):
        f = _direct(Kind.JUMP, i.op_str)
        return Flow(f.kind, f.target, f.indirect, no_delay=annul)
    if m in _SPARC_NEVER or m in _SPARC_NOT_BRANCH:
        return SEQ
    if m.startswith(("b", "fb", "cb")) or m in _SPARC_REG_BRANCH:
        t = literal(i.op_str)
        return SEQ if t is None else Flow(Kind.BRANCH, t)
    return SEQ


_BY_ARCH = {"x86": _x86, "aarch64": _aarch64, "arm": _arm, "mips": _mips, "ppc": _ppc, "sparc": _sparc}


def classify(arch: str, i: _cs.Insn) -> Flow:
    return _BY_ARCH[arch](i)
