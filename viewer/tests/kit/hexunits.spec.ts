import { expect, test } from '@playwright/test'
import { asciiOf, classOf } from '../../kit/byteClass'
import { buildRows, foldText, rowAt, rowOf, type Row, type RowModel } from '../../kit/hexRows'
import { windowFor } from '../../kit/hexWindow'

// The hex view's byte classes, its row model with folded runs, and the window arithmetic (pure; no browser).

const folds = (rows: Row[]) => rows.filter((r) => r.kind === 'fold')
/** Every row of a model, in order (the model itself holds none). */
const rowsOf = (m: RowModel): Row[] => Array.from({ length: m.count }, (_, r) => rowAt(m, r))

test('classOf puts each byte value in its class', () => {
  const got = [0x00, 0x01, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 0xfe, 0xff].map(classOf)
  expect(got).toEqual([0, 2, 2, 1, 1, 2, 4, 4, 3])
  expect([0x00, 0x41, 0x0a, 0xff, 0x9c].map(asciiOf)).toEqual(['·', 'A', '.', '.', '.'])
})

test('buildRows folds a repeat into one row, and foldText names it', () => {
  const rep = [{ offset: 0x1000, length: 0x3000, value: 0 }]
  const m = buildRows(0x5000, 16, rep, new Set(), true)
  const f = folds(rowsOf(m))
  expect(f).toEqual([{ kind: 'fold', offset: 0x1000, length: 0x3000, value: 0 }])
  expect(foldText(f[0] as Extract<Row, { kind: 'fold' }>)).toBe('··· 00 × 12,288 (0x1000–0x4000) ··· expand')
  expect(m.count).toBe(0x2000 / 16 + 1)
  // expanded: 0x300 byte rows in its place
  const open = buildRows(0x5000, 16, rep, new Set([0x1000]), true)
  expect(folds(rowsOf(open))).toHaveLength(0)
  expect(open.count).toBe(0x5000 / 16)
  expect(rowsOf(open).filter((r) => r.offset >= 0x1000 && r.offset < 0x4000)).toHaveLength(0x300)
})

test('buildRows folds only whole rows inside a repeat; fold off folds nothing; rowOf clamps; windowFor aligns', () => {
  const m = buildRows(0x2000, 16, [{ offset: 0x1008, length: 0x100, value: 0xff }], new Set(), true)
  // the partial rows at both ends (0x1000 and 0x1100) stay byte rows; the 15 whole rows between fold
  expect(folds(rowsOf(m))).toEqual([{ kind: 'fold', offset: 0x1010, length: 0xf0, value: 0xff }])
  expect(rowAt(m, rowOf(m, 0x1008))).toEqual({ kind: 'bytes', offset: 0x1000 })
  expect(rowAt(m, rowOf(m, 0x1100))).toEqual({ kind: 'bytes', offset: 0x1100 })
  expect(rowAt(m, rowOf(m, 0x1050)).offset).toBe(0x1010)
  // wider rows: still only the whole rows (0x1020..0x1100 at 32 bytes per row)
  expect(folds(rowsOf(buildRows(0x2000, 32, [{ offset: 0x1001, length: 0x100, value: 0 }], new Set(), true)))).toEqual([
    { kind: 'fold', offset: 0x1020, length: 0xe0, value: 0 },
  ])
  // a repeat that runs to EOF folds through the short last row
  expect(folds(rowsOf(buildRows(0x1008, 16, [{ offset: 0x800, length: 0x808, value: 0 }], new Set(), true)))).toEqual([
    { kind: 'fold', offset: 0x800, length: 0x808, value: 0 },
  ])
  expect(folds(rowsOf(buildRows(0x2000, 16, [{ offset: 0x1000, length: 0x800, value: 0 }], new Set(), false)))).toHaveLength(0)
  expect(rowOf(m, 0x99999999)).toBe(m.count - 1)
  expect(windowFor(5000)).toEqual([4096, 4096])
  expect(windowFor(0)).toEqual([0, 4096])
})
