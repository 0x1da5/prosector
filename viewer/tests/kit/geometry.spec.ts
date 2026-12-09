import { expect, test } from '@playwright/test'
import { countOf, layoutLane, marksNear, markTitle, offToY, placeLabels, regionAt, ruleRows, styleOf, yToOff, type MarkStyles, type StripMark, type StripRegion } from '../../kit/geometry'

// The file-offset strip's arithmetic (pure; no browser): offset <-> pixel, the mark lane's layout, section labels and
// rule lines, the marks near a place, and how a kind's style shapes its mark.

/** A host's kinds: a point kind that counts (hits), a kept range (a pick), an inference, and a plain one. */
const STYLES: MarkStyles = {
  hit: { glyph: '●', word: 'hit', inference: false, point: true },
  pick: { glyph: '▌', word: 'picked range', inference: false, keep: true, bar: true },
  flag: { glyph: '△', word: 'flag', inference: true },
  span: { glyph: '┊', word: 'span', inference: true, bar: true },
}

test('offset ↔ pixel within the shown range (whole file or a zoom)', () => {
  const r = { start: 0, end: 1000 }
  expect(offToY(500, r, 100)).toBe(50)
  expect(yToOff(50, r, 100)).toBe(500)
  expect(yToOff(-5, r, 100)).toBe(0)
  expect(yToOff(500, r, 100)).toBe(999)
  const z = { start: 0x300, end: 0x700 }
  expect(offToY(0x500, z, 200)).toBe(100)
  expect(yToOff(0, z, 200)).toBe(0x300)
})

test('lane: overlapping glyphs are nudged with a leader; more than three in one spot merge into one with a count', () => {
  const m = (off: number, kind = 'flag'): StripMark => ({ kind, off, label: `m${off}` })
  const r = { start: 0, end: 1000 }
  // two close marks: nudged 10 px apart, the second keeps its real place for the leader
  const two = layoutLane([m(100), m(101)], STYLES, r, 1000)
  expect(two.glyphs.map((g) => g.y)).toEqual([100, 110])
  expect(two.glyphs[1].realY).toBeCloseTo(101)
  // five marks in one spot: one glyph standing for all five, at the spot
  const five = layoutLane([m(500), m(501), m(502), m(503), m(504)], STYLES, r, 1000)
  expect(five.glyphs).toHaveLength(1)
  expect(countOf(five.glyphs[0])).toBe(5)
  expect(five.glyphs[0].y).toBe(500)
  // a hit bin counts its hits
  expect(countOf({ marks: [{ kind: 'hit', off: 1, label: '', count: 7 }] })).toBe(7)
  // far apart: untouched
  expect(layoutLane([m(100), m(600)], STYLES, r, 1000).glyphs.map((g) => g.y)).toEqual([100, 600])
  // ranges become bars, clipped to the zoom; a mark outside the zoom is not laid out
  const bars = layoutLane([{ kind: 'span', off: 0, end: 800, label: 'h' }, m(900)], STYLES, { start: 400, end: 1000 }, 600)
  expect(bars.bars).toEqual([{ y: 0, h: 400, mark: expect.objectContaining({ kind: 'span' }) }])
  expect(layoutLane([m(100)], STYLES, { start: 400, end: 1000 }, 600).glyphs).toHaveLength(0)
  // bounded by the strip: thousands of marks give at most h / gap glyphs
  const many = Array.from({ length: 5000 }, (_, i) => m(i / 5))
  expect(layoutLane(many, STYLES, r, 1000).glyphs.length).toBeLessThanOrEqual(100)
})

test('labels: the biggest sections claim a place first; rule lines are capped to one per pixel row', () => {
  const secs: StripRegion[] = [
    { off: 0, size: 10, name: '.a', kind: 'section' },
    { off: 2, size: 900, name: '.big', kind: 'section' },
    { off: 500, size: 50, name: '.mid', kind: 'section' },
    { off: 0, size: 1000, name: 'LOAD #0', kind: 'segment' },
  ]
  const l = placeLabels(secs, { start: 0, end: 1000 }, 1000)
  expect(l.map((x) => [x.region.name, x.fit])).toEqual([
    ['.big', true],
    ['.mid', true],
    ['.a', false],
  ])
  const crafted: StripRegion[] = Array.from({ length: 10000 }, (_, i) => ({ off: i * 10, size: 32, name: `s${i}`, kind: 'section' as const }))
  const rows = ruleRows(crafted, { start: 0, end: 100000 }, 500)
  expect(rows.length).toBeLessThanOrEqual(500)
  expect(new Set(rows).size).toBe(rows.length)
  expect(regionAt(secs, 510)?.name).toBe('.mid')
  expect(regionAt(secs, 950)?.name).toBe('LOAD #0')
})

test('styles: a point kind is never a bar, a kept range stays findable, an unstyled kind is a plain dot', () => {
  const r = { start: 0, end: 100000 }
  // a hit bin with an end is still a point; a tiny pick is 6 px tall and kept inside the strip; a tiny span is 3 px
  const lane = layoutLane(
    [
      { kind: 'hit', off: 10, end: 20, label: 'h', count: 3 },
      { kind: 'pick', off: 99990, end: 99991, label: 'p' },
      { kind: 'span', off: 500, end: 501, label: 's' },
    ],
    STYLES,
    r,
    100,
  )
  expect(lane.glyphs.map((g) => g.marks[0].kind)).toEqual(['hit'])
  expect(lane.bars.map((b) => [b.mark.kind, b.h])).toEqual([
    ['pick', 6],
    ['span', 3],
  ])
  expect(lane.bars[0].y).toBe(94)
  expect(marksNear([{ kind: 'hit', off: 100, end: 50000, label: '' }], STYLES, 30000, r, 100)).toHaveLength(0)
  expect(marksNear([{ kind: 'span', off: 100, end: 50000, label: '' }], STYLES, 30000, r, 100)).toHaveLength(1)
  expect(styleOf(STYLES, 'other')).toEqual({ glyph: '•', word: 'other', inference: false })
  expect(markTitle({ kind: 'flag', off: 1, label: 'x\u202e', rule: 'r v1' }, STYLES)).toBe('△ x⟨U+202E⟩ · r v1 (inference)')
})
