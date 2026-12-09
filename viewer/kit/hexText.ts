/** Numbers as hex text, one way everywhere: an offset or size (`0x1a0`, rounded to a whole byte) and one byte as two
 * digits (`0a`). */
export const hex = (n: number) => `0x${Math.round(n).toString(16)}`

/** One byte as two lower-case hex digits: `7f`, `0a`. */
export const byteHex = (b: number) => b.toString(16).padStart(2, '0')
