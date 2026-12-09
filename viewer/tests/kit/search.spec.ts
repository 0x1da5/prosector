import { expect, test } from '@playwright/test'
import { badPattern, countText, matchesSpec, NO_SEARCH, pieces, ranges, type SearchSpec } from '../../kit/search'

// The search part's matcher (pure; no browser): the browser's reading of a search box, used to light matches and to
// filter lists held in the page. It mirrors the server's (Python `re`, saferegex) for what an analyst types.

const spec = (q: string, p: Partial<SearchSpec> = {}): SearchSpec => ({ ...NO_SEARCH, q, ...p })

test('plain: every occurrence, case-insensitive unless asked; regex characters are literal', () => {
  expect(ranges('Host host HOST', spec('host'))).toEqual([[0, 4], [5, 9], [10, 14]])
  expect(ranges('Host host HOST', spec('host', { case: true }))).toEqual([[5, 9]])
  expect(ranges('a.b axb', spec('.'))).toEqual([[1, 2]])
  expect(ranges('anything', spec(''))).toEqual([])
})

test('regex: the pattern, case as asked; an empty match lights nothing', () => {
  expect(ranges('cron /var/x var', spec('^(cron|/var)', { regex: true }))).toEqual([[0, 4]])
  expect(ranges('ab AB', spec('a.', { regex: true }))).toEqual([[0, 2], [3, 5]])
  expect(ranges('ab AB', spec('a.', { regex: true, case: true }))).toEqual([[0, 2]])
  expect(ranges('abc', spec('x*', { regex: true }))).toEqual([])
})

test('invert lights nothing (its rows are the point) but still filters', () => {
  expect(ranges('host', spec('host', { invert: true }))).toEqual([])
  expect(matchesSpec('host', spec('host', { invert: true }))).toBe(false)
  expect(matchesSpec('other', spec('host', { invert: true }))).toBe(true)
  expect(matchesSpec('a HOST', spec('host'))).toBe(true)
  expect(matchesSpec('anything', spec(''))).toBe(true)
})

test('a bad regex: the browser says why, and nothing is lit or filtered out', () => {
  expect(badPattern(spec('(', { regex: true }))).toMatch(/^bad pattern: /)
  expect(badPattern(spec('(', { regex: false }))).toBeNull()
  expect(badPattern(spec('a+', { regex: true }))).toBeNull()
  expect(ranges('((', spec('(', { regex: true }))).toEqual([])
  expect(matchesSpec('((', spec('(', { regex: true }))).toBe(true)
})

test('pieces: text cut at the matches, capped', () => {
  expect(pieces('a host b', spec('host'))).toEqual([['a ', false], ['host', true], [' b', false]])
  expect(pieces('plain', spec('zzz'))).toEqual([['plain', false]])
  expect(pieces('x'.repeat(1000), spec('x')).length).toBeLessThanOrEqual(402)
})

test('the count: cur / total, a capped total, of the whole, and no match', () => {
  expect(countText({ cur: 3, total: 41 })).toBe('3 / 41')
  expect(countText({ cur: null, total: 8 })).toBe('– / 8')
  expect(countText({ cur: 1, total: 2000, capped: true })).toBe('1 / 2,000+')
  expect(countText({ cur: 3, total: 41, of: 8203 })).toBe('3 / 41 of 8,203')
  expect(countText({ cur: null, total: 0 })).toBe('no match')
  expect(countText({ cur: null, total: 0 }, 'nothing')).toBe('nothing')
  expect(countText({ total: 41 })).toBe('41 matching')
  expect(countText({ total: 0 })).toBe('no match')
})
