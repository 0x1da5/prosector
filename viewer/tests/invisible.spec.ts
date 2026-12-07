import { expect, test } from '@playwright/test'
import { escapeOf, hiddenKind, INVISIBLE_SPLIT, isHidden, showInvisible } from '../invisible'

// Node-side unit tests of the shared hidden-character set (../invisible.ts): one predicate, one escape.

const cp = (s: string) => s.codePointAt(0)!

test('every range of the set is hidden, by its kind', () => {
  const cases: [number, string][] = [
    [0x00, 'control'], [0x08, 'control'], [0x0b, 'control'], [0x1b, 'control'], [0x1f, 'control'], [0x7f, 'control'],
    [0x80, 'control'], [0x9f, 'control'],
    [0xad, 'zero-width'], [0x34f, 'zero-width'], [0x180e, 'zero-width'], [0x200b, 'zero-width'], [0x200d, 'zero-width'],
    [0x2060, 'zero-width'], [0x2064, 'zero-width'], [0xfeff, 'zero-width'], [0xfff9, 'zero-width'], [0xfffb, 'zero-width'],
    [0x61c, 'bidi'], [0x200e, 'bidi'], [0x200f, 'bidi'], [0x202a, 'bidi'], [0x202e, 'bidi'], [0x2066, 'bidi'], [0x2069, 'bidi'],
    [0x115f, 'filler'], [0x1160, 'filler'], [0x3164, 'filler'], [0xffa0, 'filler'],
    [0x2028, 'separator'], [0x2029, 'separator'],
    [0xe0000, 'tag'], [0xe0041, 'tag'], [0xe007f, 'tag'],
    [0xfe00, 'variation'], [0xfe0f, 'variation'], [0xe0100, 'variation'], [0xe01ef, 'variation'],
  ]
  for (const [c, kind] of cases) {
    expect(hiddenKind(c), c.toString(16)).toBe(kind)
    expect(isHidden(c)).toBe(true)
  }
})

test('ordinary characters, tab and line feed are not hidden', () => {
  for (const c of [0x09, 0x0a, 0x20, 0x41, 0x7e, 0xa0, 0xe9, 0x200a, 0x2010, 0x2065, 0x206a, 0xfe10, 0xfffc, 0xfffd, 0x1f600, 0xe0080, 0xe01f0])
    expect(isHidden(c), c.toString(16)).toBe(false)
})

test('escapeOf takes a character or a code point; showInvisible and the split use the same set', () => {
  expect(escapeOf('\u202e')).toBe('⟨U+202E⟩')
  expect(escapeOf(0x202e)).toBe('⟨U+202E⟩')
  expect(escapeOf(0x1b)).toBe('⟨U+001B⟩')
  expect(escapeOf('\u{E0041}')).toBe('⟨U+E0041⟩')
  expect(showInvisible('a­b\u{E0041}c͏d\u{FE0F}e\tf\ng')).toBe('a⟨U+00AD⟩b⟨U+E0041⟩c⟨U+034F⟩d⟨U+FE0F⟩e\tf\ng')
  expect('xㅤy\u{E0100}z'.split(INVISIBLE_SPLIT)).toEqual(['x', 'ㅤ', 'y', '\u{E0100}', 'z'])
  expect(cp(showInvisible('\u{E0041}'))).toBe(cp('⟨'))
})
