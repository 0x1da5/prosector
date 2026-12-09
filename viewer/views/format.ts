/** The views' number words: one way to say a count, a count with its noun, and a size. */

/** A count with en-US separators (`100,000`), whatever the browser's locale. */
export const fmtCount = (n: number) => n.toLocaleString('en-US')

/** "1 string", "2 regions", "3 matches": a count with its noun (`many` for a plural that is not the noun + s). */
export const plural = (n: number, one: string, many = `${one}s`) => `${fmtCount(n)} ${n === 1 ? one : many}`

const UNITS = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB']
/** One size style (IEC, one decimal): `512 B`, `65.8 KiB`, `2.0 MiB`; the unit is promoted after rounding (never
 * "1024.0 KiB"). `exact` adds the byte count where the exact value matters: `65.8 KiB (67,412 bytes)`. */
export function fmtBytes(n: number, { exact = false }: { exact?: boolean } = {}): string {
  if (n < 1024) return `${n} B`
  let x = n / 1024
  let i = 0
  while (Math.round(x * 10) / 10 >= 1024 && i < UNITS.length - 1) {
    x /= 1024
    i++
  }
  return `${x.toFixed(1)} ${UNITS[i]}${exact ? ` (${fmtCount(n)} bytes)` : ''}`
}
