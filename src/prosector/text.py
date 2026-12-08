"""Readable text for the tools' models: the layout (`format-inspector/layout@1`) and the disassembly
(`disassembler/listing@1` plus its listing). Facts only, worded neutrally. The facts lists (`layout_facts`,
`disasm_facts`, `notes`, `disasm_events`) are shared with the HTML report; every string read from the file goes
through `shown` first, so a name can never move the terminal's cursor, change its colours or reverse the text."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

Model = dict[str, Any]
Facts = list[tuple[str, str]]


def shown(text: str) -> str:
    """`text` with every character that is not plainly printable (controls, escapes, bidi and other format
    characters, line breaks, other whitespace than the space) written as a `\\x..`/`\\u....` escape."""
    out: list[str] = []
    for ch in text:
        if ch == " " or (ch.isprintable() and not ch.isspace()):
            out.append(ch)
        elif ord(ch) < 0x100:
            out.append(f"\\x{ord(ch):02x}")
        elif ord(ch) < 0x10000:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(f"\\U{ord(ch):08x}")
    return "".join(out)


def _n(v: int) -> str:
    return f"{v:,}"


def _count(model: Model, key: str, one: str, many: str = "") -> str:
    """How many items the model's list `key` holds, with the noun in the right number."""
    n = len(model.get(key) or [])
    return f"{_n(n)} {one if n == 1 else many or one + 's'}"


def _dash(v: Any) -> str:
    return "-" if v is None or v == "" else shown(str(v))


def layout_facts(model: Model) -> Facts:
    """What the file is, by the layout model: size, format, entry, schema."""
    parser: dict[str, Any] = model.get("parser") or {}
    out: Facts = [("size", f"{_n(model['file_size'])} bytes")]
    if model.get("format") is None:
        out.append(("format", "not recognised (format-inspector reads ELF)"))
    else:
        machine = shown(model.get("machine_name") or "unknown machine")
        out.append(
            (
                "format",
                f"{_dash(model.get('class'))} {_dash(model.get('endian'))} endian, type {_dash(model.get('type'))},"
                f" {machine} ({_dash(model.get('machine'))})",
            )
        )
        rid = model.get("entry_region")
        regions: list[dict[str, Any]] = model.get("regions") or []
        names = {str(r["id"]): str(r["name"]) for r in regions}
        where = f" in {shown(names.get(rid) or '?')} ({shown(rid)})" if rid else ""
        out.append(("entry", f"{_dash(model.get('entry'))}{where}"))
    by = f" ({shown(str(parser.get('name')))} {shown(str(parser.get('version')))})" if parser else ""
    out.append(("schema", f"{shown(model['schema'])}{by}"))
    return out


def disasm_facts(model: Model) -> Facts:
    """What the walk covered: architecture (and the reason when nothing was walked), walk roots by kind, instructions
    and bytes, structure, schema."""
    tool: dict[str, Any] = model.get("tool") or {}
    roots: list[dict[str, Any]] = model.get("roots") or []
    kinds: dict[str, int] = {}
    for r in roots:
        kinds[str(r["kind"])] = kinds.get(str(r["kind"]), 0) + 1
    by_kind = ", ".join(f"{k} {_n(v)}" for k, v in sorted(kinds.items()))
    reason: Facts = []
    if model.get("arch") is None:
        arch = f"none: {shown(model.get('reason') or 'not walked')}"
    else:
        arch = f"{shown(model['arch'])} ({shown(model.get('mode') or '')})"
        if model.get("reason"):  # a known machine, but nothing to walk (e.g. no executable loader mapping)
            reason = [("reason", shown(model["reason"]))]
    return [
        ("arch", arch),
        *reason,
        ("walk roots", f"{_n(sum(kinds.values()))}" + (f" ({by_kind})" if by_kind else "")),
        (
            "instructions",
            f"{_n(model.get('instructions', 0))} decoded; {_n(model.get('walked_bytes', 0))} of"
            f" {_n(model.get('executable_bytes', 0))} executable bytes walked",
        ),
        (
            "structure",
            f"{_count(model, 'blocks', 'block')}, {_count(model, 'gaps', 'gap')} not walked,"
            f" {_count(model, 'indirect', 'indirect branch', 'indirect branches')},"
            f" {_count(model, 'conflicts', 'conflict')}",
        ),
        (
            "schema",
            f"{model['schema']} ({tool.get('name', 'disassembler')} {tool.get('version', '?')},"
            f" capstone {model.get('capstone') or '?'})",
        ),
    ]


def notes(model: Model) -> list[tuple[str, list[str]]]:
    """The model's own limits (what it capped) and errors (what the reader noticed in the headers), each a heading
    and its items; empty parts left out."""
    out: list[tuple[str, list[str]]] = []
    limits: list[dict[str, Any]] = model.get("limits") or []
    if limits:
        out.append(
            (
                f"limits ({len(limits)})",
                [
                    f"{shown(str(lim['what']))}: {_n(lim['shown'])} "
                    + ("shown, total not counted" if lim.get("total") is None else f"of {_n(lim['total'])} shown")
                    for lim in limits
                ],
            )
        )
    errors: list[str] = model.get("errors") or []
    if errors:
        out.append((f"notes from the headers ({len(errors)})", [shown(e) for e in errors]))
    return out


def _facts_text(facts: Facts) -> Iterator[str]:
    w = max(len(k) for k, _ in facts) + 2
    for k, v in facts:
        yield f"{k:<{w}}{v}"


def _notes_text(model: Model) -> Iterator[str]:
    for head, items in notes(model):
        yield ""
        yield head
        for item in items:
            yield f"  {item}"


def table(head: list[str], rows: Iterable[list[str]], indent: str = "  ") -> Iterator[str]:
    """Columns padded to their widest cell; the last column is not padded."""
    rows = [head, *rows]
    widths = [max(len(r[i]) for r in rows) for i in range(len(head) - 1)]
    for r in rows:
        cells = [c.ljust(w) for c, w in zip(r, widths)] + [r[-1]]
        yield (indent + "  ".join(cells)).rstrip()


def layout_text(model: Model, name: str) -> Iterator[str]:
    """The layout model as text: what the file is, then its regions and its loader mappings."""
    yield from _facts_text([("file", shown(name)), *layout_facts(model)])
    regions: list[dict[str, Any]] = model.get("regions") or []
    if regions:
        yield ""
        yield f"regions ({len(regions)}, by file offset)"
        yield from table(
            ["id", "kind", "name", "file offset", "file size", "mem addr", "mem size", "perms"],
            (
                [
                    shown(r["id"]),
                    shown(r["kind"]),
                    shown(r["name"]) or "-",
                    hex(r["file"]["offset"]) if r.get("file") else "-",
                    _n(r["file"]["size"]) if r.get("file") else "-",
                    r["mem"]["addr"] if r.get("mem") else "-",
                    r["mem"]["size"] if r.get("mem") else "-",
                    _dash(r.get("perms")),
                ]
                for r in regions
            ),
        )
    mappings: list[dict[str, Any]] = model.get("mappings") or []
    if mappings:
        yield ""
        yield f"loader mappings ({len(mappings)})"
        yield from table(
            ["segment", "file offset", "file size", "mem addr", "mem size", "zero fill"],
            (
                [
                    shown(m["segment"]),
                    hex(m["file"]["offset"]),
                    _n(m["file"]["size"]),
                    m["mem"]["addr"],
                    m["mem"]["size"],
                    m["zero_fill"],
                ]
                for m in mappings
            ),
        )
    yield from _notes_text(model)


class Line:
    """One listing line (the disassembler's tab-separated format, `disassembler/README.md` → The listing)."""

    __slots__ = ("offset", "vaddr", "raw", "mnemonic", "op_str", "target")

    def __init__(self, line: str) -> None:
        f = line.split("\t")
        self.offset = int(f[0], 16)
        self.vaddr, self.raw, self.mnemonic, self.op_str = f[1], f[3], f[4], f[5]
        self.target = None if f[6] == "-" else f[6]

    @property
    def bytes_spaced(self) -> str:
        return " ".join(self.raw[i : i + 2] for i in range(0, len(self.raw), 2))

    @property
    def instruction(self) -> str:
        return shown(f"{self.mnemonic} {self.op_str}".rstrip())


def tsv_lines(tsv: bytes) -> Iterator[str]:
    """The listing's lines one at a time, so a reader that stops early (the report's cap) never decodes or holds the
    rest; empty lines are skipped."""
    start, end = 0, len(tsv)
    while start < end:
        stop = tsv.find(b"\n", start)
        stop = end if stop < 0 else stop
        if stop > start:
            yield tsv[start:stop].decode("utf-8", "replace")
        start = stop + 1


def disasm_events(model: Model, tsv: bytes) -> Iterator[tuple[str, Any]]:
    """The listing in file-offset order, with a ("label", root) before the line the entry point or a named walk root
    starts at and a ("gap", gap) where executable bytes were not walked; ("line", Line) otherwise."""
    labels: dict[int, list[dict[str, Any]]] = {}
    roots: list[dict[str, Any]] = model.get("roots") or []
    for r in roots:
        if r.get("name") or r["kind"] == "entry":
            labels.setdefault(r["offset"], []).append(r)
    gaps = sorted(model.get("gaps") or [], key=lambda g: g["offset"])
    gi = 0
    for raw in tsv_lines(tsv):
        ln = Line(raw)
        while gi < len(gaps) and gaps[gi]["offset"] < ln.offset:
            yield "gap", gaps[gi]
            gi += 1
        for r in labels.get(ln.offset, ()):
            yield "label", r
        yield "line", ln
    for g in gaps[gi:]:
        yield "gap", g


def gap_text(gap: dict[str, Any]) -> str:
    return f"... {_n(gap['size'])} executable {'byte' if gap['size'] == 1 else 'bytes'} not walked"


def label_text(root: dict[str, Any]) -> str:
    """`<name> (kind)` for a named walk root; `<entry>` for the entry point, which has no name."""
    kind = shown(str(root["kind"]))
    return f"<{shown(root['name'])}> ({kind})" if root.get("name") else f"<{kind}>"


def disasm_text(model: Model, tsv: bytes, name: str) -> Iterator[str]:
    """The summary, then every decoded instruction by file offset: offset, address, bytes, instruction, target."""
    yield from _facts_text([("file", shown(name)), *disasm_facts(model)])
    yield from _notes_text(model)
    if not tsv:
        return
    yield ""
    yield "listing (file offset, address, bytes, instruction; -> a direct target)"
    for kind, item in disasm_events(model, tsv):
        if kind == "gap":
            yield f"  {item['offset']:>8x}  {gap_text(item)}"
        elif kind == "label":
            yield f"  {item['offset']:>8x}  {label_text(item)}"
        else:
            ln: Line = item
            to = f"  -> {ln.target}" if ln.target else ""
            yield f"  {ln.offset:>8x}  {ln.vaddr:>8}  {ln.bytes_spaced:<30} {ln.instruction}{to}".rstrip()
