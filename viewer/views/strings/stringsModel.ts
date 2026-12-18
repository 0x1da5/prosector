/** The Strings view's model (pure): the strings@1 list filtered in the page (an encoding, a plain-text search), paged,
 * binned for the strip by encoding, and each string's owning region from the layout. Every pass is one walk of the
 * list (at most the reader's 200,000 strings); the bins are bounded by the strip's height. */
import { matchesSpec, type SearchSpec } from '../../kit/search'
import type { TickBins, TickStyle } from '../../kit/source'
import type { StringEncoding, StringItem, StringsData } from '../../content'
import type { AnyRegion } from '../../model'

export const PAGE = 200
export const KINDS: StringEncoding[] = ['ascii', 'utf-16le']

/** Each encoding's colour and its own column across the strip's tick area (colour is never the only signal). */
const STYLES: Record<StringEncoding, TickStyle> = {
  ascii: { token: '--lm-hx-mm-print', x0: 0, x1: 0.5 },
  'utf-16le': { token: '--lm-chip', x0: 0.5, x1: 1, dashed: true },
}
export const tickStyle = (k: string): TickStyle => STYLES[k as StringEncoding] ?? { token: '--lm-muted', x0: 0, x1: 1, dashed: true }

/** The strings the encoding filter keeps (`null`: every encoding). */
export const ofEncoding = (all: readonly StringItem[], enc: StringEncoding | null): readonly StringItem[] => (enc ? all.filter((s) => s.encoding === enc) : all)

/** The strings of `list` the search keeps (a plain-text search; an empty one keeps all). */
export const matching = (list: readonly StringItem[], spec: SearchSpec): readonly StringItem[] => (spec.q ? list.filter((s) => matchesSpec(s.value, spec)) : list)

/** The index of the page start holding the first string at or after `off` (the last page past the end). */
export function pageHolding(list: readonly StringItem[], off: number): number {
  let lo = 0
  let hi = list.length
  while (lo < hi) {
    const m = (lo + hi) >> 1
    if (list[m].offset < off) lo = m + 1
    else hi = m
  }
  const i = Math.min(lo, Math.max(0, list.length - 1))
  return i - (i % PAGE)
}

/** Past this offset the reader recorded nothing (its string cap or its time budget bit): the last kept string's
 * offset; `null` before the first. Undefined when no such cap bit. */
export function lastRecorded(data: StringsData): number | null | undefined {
  if (!data.limits.some((l) => l.what === 'strings' || l.what === 'time')) return undefined
  return data.strings.at(-1)?.offset ?? null
}

/** Every string of `list` binned into `rows` bins over [start, end), counted by encoding (`KINDS` order); `hits`
 * counts those the search keeps (0 everywhere with no search). */
export function binTicks(list: readonly StringItem[], spec: SearchSpec, start: number, end: number, rows: number, last?: number | null): TickBins {
  const n = Math.max(1, rows)
  const span = Math.max(1, end - start)
  const counts = new Map<number, { row: number; counts: number[]; hits: number }>()
  for (const s of list) {
    if (s.offset < start || s.offset >= end) continue
    const row = Math.min(n - 1, Math.floor(((s.offset - start) / span) * n))
    let b = counts.get(row)
    if (!b) counts.set(row, (b = { row, counts: KINDS.map(() => 0), hits: 0 }))
    b.counts[KINDS.indexOf(s.encoding)] += 1
    if (spec.q && matchesSpec(s.value, spec)) b.hits += 1
  }
  return {
    start,
    end,
    rows: n,
    kinds: [...KINDS],
    bins: [...counts.values()].sort((a, b) => a.row - b.row),
    truncated: last === undefined ? null : { last_offset: last },
  }
}

/** The smallest region whose file bytes hold `off` (ties by id): the region that owns the byte. */
export function ownerOf<R extends AnyRegion>(regions: readonly R[], off: number): R | undefined {
  let best: R | undefined
  for (const r of regions) {
    const f = r.file
    if (!f || off < f.offset || off >= f.offset + f.size) continue
    if (!best || f.size < best.file!.size || (f.size === best.file!.size && r.id < best.id)) best = r
  }
  return best
}
