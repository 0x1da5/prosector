import { showInvisible } from '../invisible'
import type { BlockSummary, HexSource } from './source'

/** The file-offset strip's arithmetic (pure; no React, no DOM): offset ↔ pixel within the shown range (the whole file or
 * a zoomed section), the mark lane's overlap layout, which section labels fit, and the rule lines capped per pixel row.
 * Every function is bounded by the strip's height, not by the file's size or the number of sections. */

/** A byte range [start, end) of the file: what the strip shows (the whole file, or a section it is zoomed to). */
export interface Range {
  start: number
  end: number
}

const span = (r: Range) => Math.max(1, r.end - r.start)

/** The pixel row of `off` in a strip `h` pixels tall showing `r` (may fall outside [0, h) for an offset outside `r`). */
export const offToY = (off: number, r: Range, h: number): number => ((off - r.start) / span(r)) * h

/** The offset under pixel row `y`, clamped into `r`. */
export function yToOff(y: number, r: Range, h: number): number {
  const off = Math.floor(r.start + (y / Math.max(1, h)) * span(r))
  return Math.max(r.start, Math.min(r.end - 1, off))
}

/** How the lane draws one kind of mark. The host names its kinds and their styles; the kit draws any kind it is given
 * (a kind without a style gets a plain dot). Filled glyphs are facts or the reader's own actions; an inference is drawn
 * hollow, its rule on hover and in the readout, so the two are never confused. The CSS colours of a kind are the
 * host's (`.k-<kind>`). */
export interface MarkStyle {
  glyph: string
  /** the legend's words */
  word: string
  /** an inference: hollow glyph, its rule and version on hover and in the readout */
  inference: boolean
  /** a point even when the mark has an `end` (a bin of hits): never a bar */
  point?: boolean
  /** a range bar kept findable however small (6 px), inside the strip (a picked range) */
  keep?: boolean
  /** the legend draws it as a bar, not as its glyph */
  bar?: boolean
}
export type MarkStyles = Readonly<Record<string, MarkStyle>>

const PLAIN: MarkStyle = { glyph: '•', word: '', inference: false }
/** The style of `kind`, or a plain dot for a kind the host did not style. */
export const styleOf = (styles: MarkStyles, kind: string): MarkStyle => styles[kind] ?? { ...PLAIN, word: kind }

/** A mark's hover text: its words, and for an inference the rule and version that said it. */
export const markTitle = (m: StripMark, styles: MarkStyles): string => {
  const s = styleOf(styles, m.kind)
  return `${s.glyph} ${showInvisible(m.label)}${m.rule ? ` · ${m.rule}` : ''}${s.inference ? ' (inference)' : ''}`
}

/** One mark at a file offset; `end` makes it a range (a bar in the lane). `rule` names the rule and version of an
 * inference (shown with it); `label` is the readout's line. */
export interface StripMark {
  kind: string
  off: number
  end?: number
  label: string
  rule?: string
  /** how many marks this one stands for (a bin of filter hits); default 1 */
  count?: number
}

/** A glyph in the lane: `y` where it is drawn, `realY` where its first mark belongs (a dotted leader joins them when
 * they differ). More than `maxStack` glyphs in one spot become one glyph standing for all of them (`marks`). */
export interface LaneGlyph {
  y: number
  realY: number
  marks: StripMark[]
}
export interface LaneBar {
  y: number
  h: number
  mark: StripMark
}

const isBar = (m: StripMark, styles: MarkStyles) => m.end !== undefined && !styleOf(styles, m.kind).point

/** The lane's layout. Point marks (by offset) that would overlap are nudged down `gap` px apart, each keeping a leader
 * to its place; when a spot stacks more than `maxStack` (or a glyph would land more than `maxStack - 1` gaps below its
 * place) the whole stack merges into one glyph at the stack's place, standing for all of its marks. Range marks become
 * bars. Only marks inside `r` are laid out; the result is bounded by `h / gap` glyphs. */
export function layoutLane(marks: readonly StripMark[], styles: MarkStyles, r: Range, h: number, gap = 10, maxStack = 3): { glyphs: LaneGlyph[]; bars: LaneBar[] } {
  const bars: LaneBar[] = []
  const pts: { m: StripMark; y: number }[] = []
  for (const m of marks) {
    if (isBar(m, styles)) {
      const a = Math.max(r.start, m.off)
      const b = Math.min(r.end, m.end!)
      if (b <= a) continue
      const y = offToY(a, r, h)
      // a kept range (a picked one) stays findable however small (6 px), inside the strip
      const keep = !!styleOf(styles, m.kind).keep
      const bh = Math.max(keep ? 6 : 3, offToY(b, r, h) - y)
      bars.push({ y: keep ? Math.max(0, Math.min(y, h - bh)) : y, h: bh, mark: m })
    } else if (m.off >= r.start && m.off < r.end) pts.push({ m, y: offToY(m.off, r, h) })
  }
  pts.sort((a, b) => a.y - b.y)
  const glyphs: LaneGlyph[] = []
  let stack = 0 // glyphs in the current stack (the last ones in `glyphs`); maxStack + 1 once merged
  for (const p of pts) {
    const last = glyphs.at(-1)
    const y = last ? Math.max(p.y, last.y + gap) : p.y
    if (!last || y === p.y) {
      glyphs.push({ y: p.y, realY: p.y, marks: [p.m] })
      stack = 1
    } else if (stack > maxStack) last.marks.push(p.m)
    else if (stack === maxStack || y - p.y > (maxStack - 1) * gap) {
      const head = glyphs[glyphs.length - stack]
      for (const g of glyphs.splice(glyphs.length - stack + 1)) head.marks.push(...g.marks)
      head.marks.push(p.m)
      head.y = head.realY
      stack = maxStack + 1
    } else {
      glyphs.push({ y, realY: p.y, marks: [p.m] })
      stack++
    }
  }
  for (const g of glyphs) g.y = Math.min(g.y, Math.max(0, h - gap / 2))
  return { glyphs, bars }
}

/** How many marks a glyph stands for (a hit bin counts its hits). */
export const countOf = (g: { marks: StripMark[] }) => g.marks.reduce((n, m) => n + (m.count ?? 1), 0)

/** The marks within `px` pixels of `off` in a strip `h` tall showing `r` (a range mark: when `off` is in it or near). */
export function marksNear(marks: readonly StripMark[], styles: MarkStyles, off: number, r: Range, h: number, px = 4): StripMark[] {
  const near = Math.max(1, (span(r) / Math.max(1, h)) * px)
  return marks.filter((m) => (isBar(m, styles) ? off >= m.off - near && off < m.end! + near : Math.abs(m.off - off) <= near))
}

/** A section or segment of the file's layout, by file range. */
export interface StripRegion {
  off: number
  size: number
  name: string
  kind: 'section' | 'segment' | 'header'
}

/** The labels to draw: sections inside `r`, biggest first. `fit`: shown always (never within `minGap` px of another
 * fitting label). The rest show only while the pointer is over the strip, at `hoverY`: their place, or nudged down at
 * most two gaps into the nearest free row; null when no free row is near (left out, never piled). At most `cap` candidates. */
export function placeLabels(
  regions: readonly StripRegion[],
  r: Range,
  h: number,
  minGap = 12,
  cap = 400,
): { region: StripRegion; y: number; fit: boolean; hoverY: number | null }[] {
  const cands = regions
    .filter((s) => s.kind === 'section' && s.off >= r.start && s.off < r.end)
    .sort((a, b) => b.size - a.size || a.off - b.off)
    .slice(0, cap)
  const placed: number[] = []
  const out = cands.map((s) => {
    const y = offToY(s.off, r, h)
    const fit = y <= h - minGap && placed.every((p) => Math.abs(p - y) >= minGap)
    if (fit) placed.push(y)
    return { region: s, y, fit, hoverY: fit ? y : (null as number | null) }
  })
  // hover: the others in offset order, each in the first free row at or below its place
  const taken = [...placed]
  const free = (y: number) => y >= 0 && y <= h - minGap && taken.every((t) => Math.abs(t - y) >= minGap)
  for (const l of [...out].filter((x) => !x.fit).sort((a, b) => a.y - b.y)) {
    // its place, else the nearest free row within two gaps (below first; near the bottom, above)
    const base = Math.min(l.y, h - minGap)
    let y: number | null = null
    for (let d = 0; d <= 2 * minGap && y === null; d += 1) {
      if (free(base + d)) y = base + d
      else if (free(base - d)) y = base - d
    }
    if (y === null) continue
    l.hoverY = y
    taken.push(y)
  }
  return out
}

/** The pixel rows (device pixels, `h` tall) that get a section rule: one per row however many sections start there
 * (a crafted file can hold thousands), sections of fewer than `minSize` bytes skipped. */
export function ruleRows(regions: readonly StripRegion[], r: Range, h: number, minSize = 16): number[] {
  const rows = new Set<number>()
  for (const s of regions) {
    if (s.kind !== 'section' || s.size < minSize || s.off < r.start || s.off >= r.end) continue
    rows.add(Math.floor(offToY(s.off, r, h)))
  }
  return [...rows].sort((a, b) => a - b)
}

/** The smallest section holding `off`, else the smallest segment, else null. */
export function regionAt(regions: readonly StripRegion[], off: number): StripRegion | null {
  let best: StripRegion | null = null
  for (const s of regions) {
    if (off < s.off || off >= s.off + s.size || s.kind === 'header') continue
    if (!best || (s.kind === 'section' && best.kind !== 'section') || (s.kind === best.kind && s.size < best.size)) best = s
  }
  return best
}

/** Everything the file-offset strip draws, built by the host (the same model in every view that shows the strip). */
export interface StripModel {
  /** the file's bytes, for the readout's peek; null: no peek */
  source: HexSource | null
  size: number
  blocks: BlockSummary | null | undefined
  regions: StripRegion[]
  /** the host's marks (facts, inferences with their rule, the reader's own picks) */
  marks: StripMark[]
  /** how each mark kind is drawn */
  styles: MarkStyles
  /** the entropy of the block holding `off` (bits per byte), null when unknown */
  entropyAt: (off: number) => number | null
}
