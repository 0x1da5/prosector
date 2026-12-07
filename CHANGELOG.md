# Changelog

One version for the whole repository (the Python packages format-inspector, disassembler and prosector, and the
viewer); the tag is `v<version>`. Schema changes follow `CONTRACT.md`.

## 0.1.0 (2026-12-07)
First release.
- **format-inspector 0.1.0**, schema `format-inspector/layout@1`: the layout of an ELF file (32/64-bit, little and big
  endian) from its bytes alone: header tables, segments, sections, gaps, overlay, page slack, zero fill, loader
  mappings, entry; the parser's notes in `errors[]`, every cap in `limits[]`. Standard library only.
- **disassembler 0.1.0**, schemas `disassembler/listing@1` and `disassembler/listing-index@1`: the instructions a
  deterministic walk reaches from the entry point, FUNC symbols, init/fini arrays and code sections (Capstone 5.0.9;
  x86, x86-64, ARM/Thumb, AArch64, MIPS, PowerPC, SPARC), the executable bytes it never reached, indirect branches and
  conflicts; a tab-separated listing with a seek index.
- **prosector 0.1.0**, the command: `prosector inspect` and `disasm` (readable text, or the tool's own JSON with
  `--json`), and `prosector report` (one self-contained HTML page: the layout map and the listing; loads nothing,
  runs only its own script).
- **The viewer**: the layout map as a React component, with the TypeScript mirror of `format-inspector/layout@1` and a
  theming contract of `--lm-*` CSS variables (light and dark defaults).
