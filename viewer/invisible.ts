/** Hidden characters in text read from a file (a section or symbol name is whatever the file's author wrote): one
 * definition for every view of it, the layout map's and a host's own. Rendered as-is they can reorder or hide what a string says (an RLO making `exe.txt` read `txt.exe`, a
 * zero-width joiner splitting a name in two, a tag character smuggling text no one sees), so each is shown as a
 * visible escape `⟨U+202E⟩` instead. It is exported (`./invisible`) so a host can use the same set.
 *
 * The set, by kind (code points; tab and line feed are ordinary whitespace and not in it):
 * - bidi: Arabic letter mark U+061C; LRM/RLM U+200E–U+200F; embeddings and overrides U+202A–U+202E; isolates
 *   U+2066–U+2069
 * - zero-width / invisible format: soft hyphen U+00AD; combining grapheme joiner U+034F; Mongolian vowel separator
 *   U+180E; zero-width space and joiners U+200B–U+200D; word joiner and invisible operators U+2060–U+2064; BOM /
 *   zero-width no-break U+FEFF; interlinear annotation U+FFF9–U+FFFB
 * - filler: Hangul fillers U+115F, U+1160, U+3164, U+FFA0
 * - separator: line and paragraph separators U+2028–U+2029
 * - control: C0 U+0000–U+001F (but tab and line feed), DEL U+007F, C1 U+0080–U+009F
 * - tag: U+E0000–U+E007F
 * - variation selector: U+FE00–U+FE0F, U+E0100–U+E01EF */

export type HiddenKind = 'bidi' | 'zero-width' | 'filler' | 'separator' | 'control' | 'tag' | 'variation'

/** [first, last, kind], sorted by first code point. */
const RANGES: readonly [number, number, HiddenKind][] = [
  [0x0000, 0x0008, 'control'],
  [0x000b, 0x001f, 'control'],
  [0x007f, 0x009f, 'control'],
  [0x00ad, 0x00ad, 'zero-width'],
  [0x034f, 0x034f, 'zero-width'],
  [0x061c, 0x061c, 'bidi'],
  [0x115f, 0x1160, 'filler'],
  [0x180e, 0x180e, 'zero-width'],
  [0x200b, 0x200d, 'zero-width'],
  [0x200e, 0x200f, 'bidi'],
  [0x2028, 0x2029, 'separator'],
  [0x202a, 0x202e, 'bidi'],
  [0x2060, 0x2064, 'zero-width'],
  [0x2066, 0x2069, 'bidi'],
  [0x3164, 0x3164, 'filler'],
  [0xfe00, 0xfe0f, 'variation'],
  [0xfeff, 0xfeff, 'zero-width'],
  [0xffa0, 0xffa0, 'filler'],
  [0xfff9, 0xfffb, 'zero-width'],
  [0xe0000, 0xe007f, 'tag'],
  [0xe0100, 0xe01ef, 'variation'],
]

/** The kind of a hidden code point, or null for an ordinary one. */
export function hiddenKind(cp: number): HiddenKind | null {
  if (cp >= 0x20 && cp < 0x7f) return null // the common case first
  for (const [a, b, k] of RANGES) {
    if (cp < a) return null
    if (cp <= b) return k
  }
  return null
}

/** True for a code point that is shown as an escape. */
export const isHidden = (cp: number) => hiddenKind(cp) !== null

const u = (cp: number) => `\\u{${cp.toString(16)}}`
/** The set as a regex character class (needs the `u` flag), built from RANGES. */
export const HIDDEN_CLASS = `[${RANGES.map(([a, b]) => (a === b ? u(a) : `${u(a)}-${u(b)}`)).join('')}]`

/** Splits text keeping each hidden character as its own part (odd indexes). */
export const INVISIBLE_SPLIT = new RegExp(`(${HIDDEN_CLASS})`, 'u')
const INVISIBLE = new RegExp(HIDDEN_CLASS, 'gu')

/** The visible escape for a hidden character, given as the character or its code point: `⟨U+202E⟩`. */
export const escapeOf = (c: string | number) =>
  `⟨U+${(typeof c === 'number' ? c : c.codePointAt(0)!).toString(16).toUpperCase().padStart(4, '0')}⟩`

/** `s` with every hidden character replaced by its visible escape (for titles, labels and composed text). */
export function showInvisible(s: string): string {
  return s.replace(INVISIBLE, escapeOf)
}
