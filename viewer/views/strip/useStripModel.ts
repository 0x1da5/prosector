/** What the file-offset strip (the kit's FileStrip) draws in every view: the layout's sections and segments, and as
 * marks the entry point (through the mapping that holds it) and the picked place. Views add their own filter hits
 * (`hit`). Facts only: a layout without an entry or mappings marks nothing. */
import { useMemo } from 'react'
import type { BlockSummary, HexSource, MarkStyle, StripMark, StripModel } from '../../kit'
import type { StripRegion } from '../../kit/geometry'
import type { AnyLayoutModel } from '../../model'
import { entryAddress, hex as big, toHex } from '../../scale'
import { fmtCount } from '../format'

export type MarkKind = 'entry' | 'pick' | 'hit'

/** How the strip draws each mark kind; each kind's colour is in views.css (`.k-<kind>`). All facts or the reader's own. */
export const MARK_STYLES: Record<MarkKind, MarkStyle> = {
  entry: { glyph: '▶', word: 'entry point (layout fact)', inference: false },
  pick: { glyph: '▌', word: 'picked place', inference: false, keep: true, bar: true },
  hit: { glyph: '●', word: 'filter hit', inference: false, point: true },
}

/** Sections and segments with bytes in the file. */
export function regionsOf(layout: AnyLayoutModel | null | undefined): StripRegion[] {
  const out: StripRegion[] = []
  for (const r of layout?.regions ?? []) {
    if (!r.file?.size) continue
    const { offset: off, size } = r.file
    const name = r.name || r.kind
    if (r.kind === 'section') out.push({ off, size, name, kind: 'section' })
    // an ELF segment by its type and program header index ("LOAD #0"); a PE section by its name
    else if (r.kind === 'segment') out.push({ off, size, name: r.id.startsWith('phdr:') ? `${name} ${r.id.replace('phdr:', '#')}` : name, kind: 'segment' })
  }
  return out
}

/** The entry point's file offset: its address through the mapping that holds it (both facts); null when none does. */
export function entryOffset(layout: AnyLayoutModel | null | undefined): number | null {
  const va = entryAddress(layout)
  if (va === null) return null
  for (const m of layout?.mappings ?? []) {
    const base = big(m.mem.addr)
    if (base === null || !m.file.size) continue
    if (va >= base && va < base + BigInt(m.file.size)) return m.file.offset + Number(va - base)
  }
  return null
}

/** The picked place (`at`, `len` bytes), clamped into the file; none when `at` is missing or past the end. */
export function pickMark(at: number | undefined, len: number | undefined, size: number): StripMark | null {
  if (at === undefined || at < 0 || at >= size) return null
  const end = Math.min(size, at + Math.max(1, len ?? 1))
  return { kind: 'pick', off: at, end, label: end - at > 1 ? `picked ${toHex(at)}–${toHex(end - 1)} (${fmtCount(end - at)} bytes)` : `picked ${toHex(at)}` }
}

export interface StripInputs {
  size: number
  /** the bytes, for the readout's peek; none: no peek */
  source?: HexSource | null
  layout?: AnyLayoutModel | null
  /** a block summary (none in this version: the strip has no minimap painting) */
  blocks?: BlockSummary | null
  pick?: { at?: number; len?: number }
}

/** The strip's model for one file, the same in every view that shows it. */
export function useStripModel({ size, source = null, layout, blocks = null, pick }: StripInputs): StripModel {
  const regions = useMemo(() => regionsOf(layout), [layout])
  const at = pick?.at
  const len = pick?.len
  return useMemo(() => {
    const marks: StripMark[] = []
    const entry = entryOffset(layout)
    if (entry !== null && entry < size) marks.push({ kind: 'entry', off: entry, label: `entry ${layout?.entry ?? ''} (file ${toHex(entry)})` })
    const p = pickMark(at, len, size)
    if (p) marks.push(p)
    return { source, size, blocks, regions, marks, styles: MARK_STYLES, entropyAt: () => null }
  }, [layout, regions, source, size, blocks, at, len])
}
