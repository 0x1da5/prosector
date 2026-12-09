import { expect, test } from '@playwright/test'
import type { StringItem, StringsData } from '../../content'
import { exampleModel } from '../../example'
import { NO_SEARCH } from '../../kit/search'
import { binTicks, lastRecorded, matching, ofEncoding, ownerOf, PAGE, pageHolding } from '../../views/strings/stringsModel'

// The Strings view's model (pure; no browser): filters, paging, the strip's bins and the owning region.

const item = (offset: number, value: string, encoding: StringItem['encoding'] = 'ascii'): StringItem => ({
  offset,
  encoding,
  chars: value.length,
  bytes: value.length * (encoding === 'ascii' ? 1 : 2),
  value,
})
const list = Array.from({ length: 450 }, (_, i) => item(16 * i, i % 2 ? `Abc${i}` : `xyz${i}`, i % 3 ? 'ascii' : 'utf-16le'))

test('filters: encoding, then a plain-text search (case on request; regex characters are literal)', () => {
  expect(ofEncoding(list, null)).toBe(list)
  expect(ofEncoding(list, 'utf-16le')).toHaveLength(150)
  expect(matching(list, { ...NO_SEARCH, q: 'abc' })).toHaveLength(225)
  expect(matching(list, { ...NO_SEARCH, q: 'abc', case: true })).toHaveLength(0)
  expect(matching([item(0, 'a.b'), item(4, 'axb')], { ...NO_SEARCH, q: '.' })).toHaveLength(1)
})

test('pageHolding: the page of the first string at or after an offset; past the end, the last page', () => {
  expect(pageHolding(list, 0)).toBe(0)
  expect(pageHolding(list, 16 * 199)).toBe(0)
  expect(pageHolding(list, 16 * 199 + 1)).toBe(PAGE)
  expect(pageHolding(list, 1 << 30)).toBe(400)
  expect(pageHolding([], 5)).toBe(0)
})

test('binTicks: every string in its bin by encoding, hits counted, rows bounded; strings outside the range skipped', () => {
  const t = binTicks(list, { ...NO_SEARCH, q: 'abc' }, 0, 16 * 450, 10)
  expect(t.rows).toBe(10)
  expect(t.kinds).toEqual(['ascii', 'utf-16le'])
  expect(t.bins.reduce((n, b) => n + b.counts[0] + b.counts[1], 0)).toBe(450)
  expect(t.bins.reduce((n, b) => n + b.hits, 0)).toBe(225)
  expect(t.bins.every((b) => b.row >= 0 && b.row < 10)).toBe(true)
  expect(t.truncated).toBeNull()
  const z = binTicks(list, NO_SEARCH, 160, 320, 4)
  expect(z.bins.reduce((n, b) => n + b.counts[0] + b.counts[1], 0)).toBe(10)
  expect(z.bins.every((b) => b.hits === 0)).toBe(true)
})

test('lastRecorded: set only when the string cap or the clock bit', () => {
  const data = (limits: StringsData['limits'], strings = list): StringsData => ({
    schema: 'content-reader/strings@1',
    parser: { name: 'content-reader', version: '0' },
    file_size: 8000,
    min_length: 4,
    encodings: ['ascii', 'utf-16le'],
    strings,
    errors: [],
    limits,
  })
  expect(lastRecorded(data([]))).toBeUndefined()
  expect(lastRecorded(data([{ what: 'value', shown: 4096, total: 5000 }]))).toBeUndefined()
  expect(lastRecorded(data([{ what: 'time', shown: 450, total: null }]))).toBe(16 * 449)
  expect(lastRecorded(data([{ what: 'strings', shown: 0, total: null }], []))).toBeNull()
})

test('ownerOf: the smallest region holding the byte; none outside every region', () => {
  expect(ownerOf(exampleModel.regions, 0x1010)?.name).toBe('.text')
  expect(ownerOf(exampleModel.regions, 0x100)?.id).toBe('phdr:2')
  expect(ownerOf(exampleModel.regions, 0x10)?.id).toBe('hdr')
  expect(ownerOf(exampleModel.regions, 0x9999)).toBeUndefined()
})
