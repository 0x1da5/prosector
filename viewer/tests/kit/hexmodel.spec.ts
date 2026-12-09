import { expect, test } from '@playwright/test'
import { buildRows, rowAt, rowEnd, rowOf, type Row, type RowModel } from '../../kit/hexRows'
import type { ByteRun } from '../../kit/source'
import { headroom, jumpTop, maxScroll, maxTop, MAX_SCROLL_PX, scrollScale, shiftFor, type ScrollScale } from '../../kit/hexScroll'

// The hex view's arithmetic row model and its scaled scroll (pure; no browser). Large files must cost no
// more than small ones: nothing is built per row.

/** The former per-row model, kept here as the reference the arithmetic one must match row for row. */
function referenceRows(size: number, bpr: number, repeats: readonly ByteRun[], expanded: ReadonlySet<number>, fold: boolean): Row[] {
  const rows: Row[] = []
  let off = 0
  if (fold) {
    for (const r of [...repeats].sort((a, b) => a.offset - b.offset)) {
      const a = Math.ceil(r.offset / bpr) * bpr
      const end = Math.min(size, r.offset + r.length)
      const b = end === size ? size : Math.floor(end / bpr) * bpr
      if (b <= a || a < off || expanded.has(a)) continue
      for (; off < a; off += bpr) rows.push({ kind: 'bytes', offset: off })
      rows.push({ kind: 'fold', offset: a, length: b - a, value: r.value })
      off = b
    }
  }
  for (; off < size; off += bpr) rows.push({ kind: 'bytes', offset: off })
  return rows
}

/** A small deterministic generator (mulberry32). */
function rng(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** Every row of `m` against the reference: the row, its end, and offset → row for its first, last and middle byte.
 * Returns the mismatches (plain comparisons: an expect per row would cost minutes). */
function roundTripErrors(m: RowModel, ref: Row[]): string[] {
  const errs: string[] = []
  if (m.count !== ref.length) return [`count ${m.count} != ${ref.length}`]
  for (let r = 0; r < m.count && errs.length < 5; r++) {
    const row = rowAt(m, r)
    const want = ref[r]
    if (JSON.stringify(row) !== JSON.stringify(want)) errs.push(`row ${r}: ${JSON.stringify(row)} != ${JSON.stringify(want)}`)
    const end = rowEnd(m, r)
    if (end !== (r + 1 < ref.length ? ref[r + 1].offset : m.size)) errs.push(`rowEnd ${r}: ${end}`)
    for (const o of [row.offset, end - 1, (row.offset + end) >> 1]) if (rowOf(m, o) !== r) errs.push(`rowOf ${o}: ${rowOf(m, o)} != ${r}`)
  }
  return errs
}

test('row model matches the per-row reference: folds collapsed, expanded and off, at every width', () => {
  const rand = rng(7)
  let checked = 0
  for (let trial = 0; trial < 60; trial++) {
    const size = 1 + Math.floor(rand() * 40000)
    const bpr = [4, 8, 16, 24, 32][trial % 5]
    const repeats: ByteRun[] = []
    for (let k = Math.floor(rand() * 8); k > 0; k--) {
      const offset = Math.floor(rand() * size)
      repeats.push({ offset, length: 256 + Math.floor(rand() * 6000), value: Math.floor(rand() * 256) })
    }
    // a repeat that runs to EOF, sometimes
    if (rand() < 0.4) repeats.push({ offset: Math.max(0, size - 300 - Math.floor(rand() * 900)), length: 5000, value: 0 })
    const all = buildRows(size, bpr, repeats, new Set(), true)
    // expand some of the folds in effect (by their fold offset, as the view does)
    const expanded = new Set(all.folds.filter(() => rand() < 0.5).map((f) => f.offset))
    for (const [exp, fold] of [
      [new Set<number>(), true],
      [expanded, true],
      [new Set(all.folds.map((f) => f.offset)), true],
      [new Set<number>(), false],
    ] as const) {
      const errs = roundTripErrors(buildRows(size, bpr, repeats, exp, fold), referenceRows(size, bpr, repeats, exp, fold))
      expect(errs, `size ${size} bpr ${bpr} fold ${fold}`).toEqual([])
      checked++
    }
  }
  expect(checked).toBe(240)
})

test('row model at 64 MiB: built from the folds alone, the last row is exact, past EOF clamps', () => {
  const SIZE = 64 * 1024 * 1024
  const reps = [
    { offset: 0x100008, length: 0x200000, value: 0 },
    { offset: 0x2000000, length: 0x100000, value: 0xff },
    { offset: SIZE - 0x1234, length: 0x1234, value: 0 }, // runs to EOF
  ]
  for (const bpr of [4, 16, 32]) {
    const t0 = performance.now()
    const m = buildRows(SIZE, bpr, reps, new Set(), true)
    expect(performance.now() - t0).toBeLessThan(5)
    expect(m.folds).toHaveLength(3)
    const ref = Math.ceil(SIZE / bpr) - m.folds.reduce((n, f) => n + Math.ceil(f.length / bpr) - 1, 0)
    expect(m.count).toBe(ref)
    // the last row is the EOF fold; the row before it ends where the fold begins
    const last = rowAt(m, m.count - 1)
    expect(last).toEqual({ kind: 'fold', offset: Math.ceil((SIZE - 0x1234) / bpr) * bpr, length: SIZE - Math.ceil((SIZE - 0x1234) / bpr) * bpr, value: 0 })
    expect(rowEnd(m, m.count - 1)).toBe(SIZE)
    expect(rowEnd(m, m.count - 2)).toBe(last.offset)
    expect(rowOf(m, SIZE + 99)).toBe(m.count - 1)
    expect(rowOf(m, -5)).toBe(0)
    expect(rowAt(m, m.count + 10)).toEqual(last)
    // expanded mid-file fold: its bytes are rows again, every one of them round-trips
    const open = buildRows(SIZE, bpr, reps, new Set([m.folds[1].offset]), true)
    expect(open.count).toBe(m.count + Math.ceil(m.folds[1].length / bpr) - 1)
    for (const o of [0x2000000, 0x2000000 + bpr, 0x2080000, 0x20fffff]) {
      const r = rowOf(open, o)
      const row = rowAt(open, r)
      expect(row.kind).toBe('bytes')
      expect(row.offset).toBe(Math.floor(o / bpr) * bpr)
      expect(rowOf(open, row.offset)).toBe(r)
    }
    // with no repeats at all: the last row starts at the last whole multiple of bpr
    const plain = buildRows(SIZE - 3, bpr, [], new Set(), true)
    expect(rowAt(plain, plain.count - 1)).toEqual({ kind: 'bytes', offset: Math.floor((SIZE - 4) / bpr) * bpr })
  }
  expect(buildRows(0, 16, [], new Set(), true).count).toBe(0)
})

test('scaled scroll: small totals are exact; large ones keep the real height under the cap and reach both ends', () => {
  const small = scrollScale(1_000_000, 580)
  expect(small.real).toBe(1_000_000)
  for (const y of [0, 18, 12345, maxTop(small)]) expect(shiftFor(small, y)).toBe(0)

  for (const total of [37_748_736, 301_989_888, MAX_SCROLL_PX + 1]) {
    const s = scrollScale(total, 580)
    expect(s.real).toBeLessThanOrEqual(MAX_SCROLL_PX)
    // the jump mapping: the scrollbar's ends are the file's ends
    expect(jumpTop(s, 0)).toBe(0)
    expect(jumpTop(s, maxScroll(s))).toBe(maxTop(s))
    // every virtual top maps to a real scrollTop inside the scroll range, and the shift moves by pages only
    const rand = rng(total)
    const ys = [0, 1, s.ph - 1, s.ph, maxTop(s) - 1, maxTop(s), ...Array.from({ length: 400 }, () => Math.floor(rand() * maxTop(s)))]
    for (const y of ys) {
      const st = y - shiftFor(s, y)
      expect(st).toBeGreaterThanOrEqual(0)
      expect(st).toBeLessThanOrEqual(maxScroll(s) + 1e-6)
    }
    expect(shiftFor(s, 0)).toBe(0)
    expect(maxTop(s) - shiftFor(s, maxTop(s))).toBeCloseTo(maxScroll(s), 6)
    // a step of a few rows inside one page leaves the shift alone: wheel and keys move exactly, row by row
    const y = s.ph * 3 + 100
    expect(shiftFor(s, y + 18 * 5)).toBe(shiftFor(s, y))
  }
})

test('row model edge cases: a fold at offset 0, adjacent folds, a whole-file fold', () => {
  const ref = (size: number, bpr: number, reps: ByteRun[], exp = new Set<number>()) =>
    expect(roundTripErrors(buildRows(size, bpr, reps, exp, true), referenceRows(size, bpr, reps, exp, true))).toEqual([])
  // a fold at offset 0 is row 0, and the first byte row after it is row 1
  const z = buildRows(0x2000, 16, [{ offset: 0, length: 0x1000, value: 0 }], new Set(), true)
  expect(rowAt(z, 0)).toEqual({ kind: 'fold', offset: 0, length: 0x1000, value: 0 })
  expect(rowAt(z, 1)).toEqual({ kind: 'bytes', offset: 0x1000 })
  expect(rowOf(z, 0)).toBe(0)
  expect(rowOf(z, 0xfff)).toBe(0)
  expect(rowOf(z, 0x1000)).toBe(1)
  ref(0x2000, 16, [{ offset: 0, length: 0x1000, value: 0 }])
  // adjacent folds: one ends where the next begins, so two fold rows in a row
  const adj = [
    { offset: 0x100, length: 0x400, value: 0 },
    { offset: 0x500, length: 0x400, value: 0xff },
  ]
  const a = buildRows(0x1000, 16, adj, new Set(), true)
  expect(a.folds.map((f) => [f.offset, f.length, f.row])).toEqual([
    [0x100, 0x400, 0x10],
    [0x500, 0x400, 0x11],
  ])
  expect(rowAt(a, 0x12)).toEqual({ kind: 'bytes', offset: 0x900 })
  expect(rowOf(a, 0x4ff)).toBe(0x10)
  expect(rowOf(a, 0x500)).toBe(0x11)
  ref(0x1000, 16, adj)
  ref(0x1000, 16, adj, new Set([0x100]))
  ref(0x1000, 16, adj, new Set([0x500]))
  // a whole-file fold: one row, every offset is in it, past EOF too
  for (const size of [0x1000, 0x1003]) {
    const w = buildRows(size, 16, [{ offset: 0, length: size, value: 0 }], new Set(), true)
    expect(w.count).toBe(1)
    expect(rowAt(w, 0)).toEqual({ kind: 'fold', offset: 0, length: size, value: 0 })
    expect(rowEnd(w, 0)).toBe(size)
    expect([rowOf(w, 0), rowOf(w, size - 1), rowOf(w, size + 50)]).toEqual([0, 0, 0])
    ref(size, 16, [{ offset: 0, length: size, value: 0 }])
    ref(size, 16, [{ offset: 0, length: size, value: 0 }], new Set([0]))
  }
})

/** Steps of `step` px from virtual top `y0`, as the view takes them in a browser that clamps its scrollTop to
 * [0, maxScroll]: the view adds what the scrollTop moved, then writes the scrollTop its page asks for. Returns where
 * it ended, how many steps lost px to the clamp, and the first problem (a write outside the range, a stall). */
function stepThrough(s: ScrollScale, y0: number, step: number, until: (y: number) => boolean) {
  let y = y0
  let st = y - shiftFor(s, y)
  let short = 0
  for (let i = 0; i < 5_000_000 && !until(y); i++) {
    const moved = Math.max(0, Math.min(maxScroll(s), st + step))
    const d = moved - st
    if (Math.abs(d) < 0.5) return { y, short, problem: `stalled at y ${y}, scrollTop ${st}` }
    const next = Math.max(0, Math.min(maxTop(s), y + d))
    if (Math.abs(next - y) < Math.abs(step) - 1e-6 && !until(next)) short++
    y = next
    st = y - shiftFor(s, y)
    if (st < -1e-6 || st > maxScroll(s) + 1e-6) return { y, short, problem: `write ${st} outside [0, ${maxScroll(s)}] at y ${y}` }
  }
  return { y, short, problem: until(y) ? null : 'too many steps' }
}

test('scaled scroll: stepping reaches EOF and back without a stall, exactly, at every width and step', () => {
  const SIZE = 64 * 1024 * 1024
  for (const bpr of [4, 8, 16, 32]) {
    for (const view of [282, 466, 580, 842]) {
      const s = scrollScale(Math.ceil(SIZE / bpr) * 18, view)
      expect(s.n).toBeGreaterThan(1)
      for (const step of [18, 40, 100, Math.round(view * 0.875), 2 * view, 5000]) {
        const tag = `bpr ${bpr} view ${view} step ${step}`
        const down = stepThrough(s, Math.floor((0.9 * maxTop(s)) / 18) * 18, step, (y) => y >= maxTop(s))
        expect(down.problem, tag).toBeNull()
        expect(down.short, `${tag}: steps cut short going down`).toBe(0)
        // and up again across five pages from the very end
        const goal = maxTop(s) - 5 * s.ph
        const up = stepThrough(s, maxTop(s), -step, (y) => y <= goal)
        expect(up.problem, tag).toBeNull()
        expect(up.short, `${tag}: steps cut short going up`).toBe(0)
      }
      // headroom: away from the last page the scrollTop always leaves room for a fling
      expect(headroom(s)).toBeGreaterThanOrEqual(view)
    }
  }
})
