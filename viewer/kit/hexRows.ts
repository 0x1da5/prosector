/** The hex view's row model (pure): byte rows of `bpr` bytes, with the whole rows inside a repeat (a run of one byte
 * value, from the host's `BlockSummary.repeats`) folded into one row. Arithmetic: nothing is built per row. A row index maps
 * to its offset, and an offset to its row, through the sorted list of the folds in effect (binary search, O(log folds)),
 * so a 64 MiB file costs no more than a small one. */
import type { ByteRun } from './source'
import { byteHex, hex } from './hexText'

export type Row = { kind: 'bytes'; offset: number } | { kind: 'fold'; offset: number; length: number; value: number }
export type FoldRow = Extract<Row, { kind: 'fold' }>
/** A fold in effect: its bytes [offset, offset + length) show as the one row `row`. */
export type Fold = FoldRow & { row: number }
export interface RowModel {
  bpr: number
  size: number
  /** the number of rows */
  count: number
  /** the folds in effect (not expanded), by offset */
  folds: Fold[]
}

/** Rows for a file of `size` bytes. With `fold`, each repeat folds the whole rows inside it (its partial rows at either
 * end stay byte rows) unless its fold offset is in `expanded`. The host decides which runs are long enough to report;
 * the view adds no threshold of its own. */
export function buildRows(size: number, bpr: number, repeats: readonly ByteRun[], expanded: ReadonlySet<number>, fold: boolean): RowModel {
  const folds: Fold[] = []
  let off = 0 // the end of the last fold
  let hidden = 0 // rows the folds so far take away (each fold keeps one row for itself)
  if (fold) {
    const reps = [...repeats].sort((a, b) => a.offset - b.offset)
    for (const r of reps) {
      const a = Math.ceil(r.offset / bpr) * bpr
      const end = Math.min(size, r.offset + r.length)
      const b = end === size ? size : Math.floor(end / bpr) * bpr
      if (b <= a || a < off || expanded.has(a)) continue
      folds.push({ kind: 'fold', offset: a, length: b - a, value: r.value, row: a / bpr - hidden })
      hidden += Math.ceil((b - a) / bpr) - 1
      off = b
    }
  }
  return { bpr, size, count: Math.max(0, Math.ceil(size / bpr) - hidden), folds }
}

/** The index of the last fold whose `key` is ≤ `v`, or -1. */
function lastFold(folds: readonly Fold[], key: 'row' | 'offset', v: number): number {
  let lo = 0
  let hi = folds.length - 1
  let best = -1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (folds[mid][key] <= v) {
      best = mid
      lo = mid + 1
    } else hi = mid - 1
  }
  return best
}

/** Row `r`, clamped to the rows there are (call only when `count` > 0). */
export function rowAt(m: RowModel, r: number): Row {
  const i = Math.max(0, Math.min(m.count - 1, Math.floor(r)))
  const k = lastFold(m.folds, 'row', i)
  if (k < 0) return { kind: 'bytes', offset: i * m.bpr }
  const f = m.folds[k]
  if (f.row === i) return { kind: 'fold', offset: f.offset, length: f.length, value: f.value }
  return { kind: 'bytes', offset: f.offset + f.length + (i - f.row - 1) * m.bpr }
}

/** The row holding `offset`; an offset past EOF gives the last row, a negative one the first. */
export function rowOf(m: RowModel, offset: number): number {
  if (m.count <= 0) return 0
  const o = Math.max(0, Math.min(m.size - 1, offset))
  const k = lastFold(m.folds, 'offset', o)
  if (k < 0) return Math.min(m.count - 1, Math.floor(o / m.bpr))
  const f = m.folds[k]
  if (o < f.offset + f.length) return f.row
  return Math.min(m.count - 1, f.row + 1 + Math.floor((o - f.offset - f.length) / m.bpr))
}

/** The first offset after row `r` (exclusive end), clipped to the file. */
export function rowEnd(m: RowModel, r: number): number {
  const row = rowAt(m, r)
  return row.kind === 'fold' ? row.offset + row.length : Math.min(m.size, row.offset + m.bpr)
}

/** `··· 00 × 12,288 (0x1000–0x4000) ··· expand` (the end is exclusive). */
export const foldText = (r: FoldRow) =>
  `··· ${byteHex(r.value)} × ${r.length.toLocaleString('en-US')} (${hex(r.offset)}–${hex(r.offset + r.length)}) ··· expand`
