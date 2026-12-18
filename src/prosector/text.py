"""Readable text for the tools' models: the layout (`format-inspector/layout@1`) and the disassembly
(`disassembler/listing@1` plus its listing). Facts only, worded neutrally. The facts lists (`layout_facts`,
`disasm_facts`, `notes`, `disasm_events`) are shared with the HTML report; every string read from the file goes
through `shown` first, so a name can never move the terminal's cursor, change its colours or reverse the text."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from format_inspector import shown

Model = dict[str, Any]
Facts = list[tuple[str, str]]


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
        out.append(("format", "not recognised (format-inspector reads ELF and PE)"))
    else:
        machine = shown(model.get("machine_name") or "unknown machine")
        pe: dict[str, Any] = model.get("pe") or {}
        kind = f"type {_dash(model.get('type'))}" if model["format"] == "elf" else _dash(model.get("type"))
        sub = f", subsystem {_dash(pe.get('subsystem'))}" if model["format"] == "pe" else ""
        out.append(
            (
                "format",
                f"{_dash(model.get('class'))} {_dash(model.get('endian'))} endian, {kind},"
                f" {machine} ({_dash(model.get('machine'))}){sub}",
            )
        )
        rid = model.get("entry_region")
        regions: list[dict[str, Any]] = model.get("regions") or []
        names = {str(r["id"]): str(r["name"]) for r in regions}
        where = f" in {shown(names.get(rid) or '?')} ({shown(rid)})" if rid else ""
        out.append(("entry", f"{_dash(model.get('entry'))}{where}"))
        if model["format"] == "pe":
            dlls: list[dict[str, Any]] = model.get("imports") or []
            entries = sum(len(d.get("entries") or []) for d in dlls)
            out.append(
                (
                    "imports",
                    f"{_count(model, 'imports', 'DLL')}, {_n(entries)} {'entry' if entries == 1 else 'entries'}",
                )
            )
            out.append(("exports", _count(model, "exports", "entry", "entries")))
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


def layout_text(model: Model, name: str, digests: Model | None = None) -> Iterator[str]:
    """The layout model as text: what the file is (with its digests, if given), then its regions and mappings."""
    facts = layout_facts(model)
    sums: Facts = [(k, str(digests[k])) for k in ("md5", "sha1", "sha256")] if digests else []
    yield from _facts_text([("file", shown(name)), *facts[:1], *sums, *facts[1:]])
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
    yield from _tables_text(model)
    yield from _notes_text(model)


LISTED = 20  # imports and exports printed by `inspect`; `--json` has them all


def _entry(e: dict[str, Any]) -> str:
    """An import's name, else `#ordinal`, else `-` (a model with neither)."""
    if e.get("name") is not None:
        return shown(e["name"]) or '""'
    return "-" if e.get("ordinal") is None else f"#{e['ordinal']}"


def _tables_text(model: Model) -> Iterator[str]:
    """A PE's import and export entries, the first `LISTED` of each (an import by name or `#ordinal`)."""
    dlls: list[dict[str, Any]] = model.get("imports") or []
    imports: list[list[str]] = []
    for d in dlls:
        entries: list[dict[str, Any]] = d.get("entries") or []
        dll = shown(d["dll"]) + (" (delay)" if d.get("kind") == "delay" else "")
        imports += [[dll, _entry(e)] for e in entries]
    exports: list[dict[str, Any]] = model.get("exports") or []
    for head, rows, cols in (
        (
            "imports",
            imports,
            ["dll", "entry"],
        ),
        (
            "exports",
            [
                [
                    str(e["ordinal"]),
                    shown(e["name"]) if e.get("name") else "-",
                    str(e["rva"]),
                    "forwarded to " + (shown(e["forwarder"]) or '""') if e.get("forwarder") is not None else "-",
                ]
                for e in exports
            ],
            ["ordinal", "name", "rva", "forwarder"],
        ),
    ):
        if rows:
            yield ""
            yield f"{head} ({len(rows)})" if len(rows) <= LISTED else f"{head} (first {LISTED} of {_n(len(rows))})"
            yield from table(cols, rows[:LISTED])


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
