/** Byte classes for display: the colour a byte value is drawn in, the same in the hex column, the ASCII column, the
 * legend and the minimap. A display colouring of a byte's value, not a finding. Names and order match the counts in
 * `BlockSummary.classes`. */

export const CLASS_NAMES = ['zero', 'printable', 'control', 'ff', 'high'] as const
export type ClassIndex = 0 | 1 | 2 | 3 | 4
export const CLASS_LABELS = ['0x00', 'printable', 'control / whitespace', '0xff', 'high 0x80–0xfe'] as const
/** The palette token stem of each class (`--lm-hx-<stem>`, `--lm-hx-mm-<stem>`), set by the host's theme. */
export const CLASS_TOKENS = ['zero', 'print', 'ctrl', 'ff', 'high'] as const

const TABLE = new Uint8Array(256)
for (let b = 0; b < 256; b++) TABLE[b] = b === 0 ? 0 : b === 0xff ? 3 : b >= 0x80 ? 4 : b >= 0x20 && b < 0x7f ? 1 : 2

/** 0x00 → zero · 0x20–0x7e → printable · 0x01–0x1f and 0x7f → control · 0xff → ff · 0x80–0xfe → high. */
export const classOf = (b: number): ClassIndex => TABLE[b & 0xff] as ClassIndex

/** The ASCII column's character: 0x00 → `·`, a printable byte → itself, anything else → `.`. */
export const asciiOf = (b: number): string => (b === 0 ? '·' : b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')
