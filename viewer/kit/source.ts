/** What the kit reads, and from whom: the host passes the data in through these small interfaces. The kit holds no
 * client of any API; it never fetches anything except through a `HexSource` the host gives it. */

/** The most bytes one read asks for: a `HexSource` must serve reads of up to this many bytes. */
export const MAX_WINDOW = 4096
/** Bytes per row the hex view may choose; the widest that fits wins. */
export const WIDTHS = [4, 8, 16, 24, 32] as const

/** The bytes of one file, read in bounded windows. */
export interface HexSource {
  /** names the bytes: two sources with the same id hold the same bytes (the kit's caches key on it) */
  id: string
  /** the bytes [offset, offset + length), length ≤ MAX_WINDOW; fewer at the end of the file. A rejection's message is
   * shown as the reason the bytes are missing. */
  read(offset: number, length: number): Promise<Uint8Array>
}

/** A run of one byte value (≥ the host's own minimum length): the hex view folds the whole rows inside it. */
export interface ByteRun {
  offset: number
  length: number
  value: number
}

/** A summary of a whole file by blocks, from which the minimap is painted (no byte is read for it). Each part may be
 * missing; the minimap says what it falls back to. */
export interface BlockSummary {
  /** false: the bytes are not available at all */
  held: boolean
  size: number | null
  /** per block, the count of bytes in each class (`CLASS_NAMES` order) */
  classes: { block_size: number; counts: number[][] } | null
  /** entropy per block, bits per byte */
  fine: { block_size: number; values: number[] } | null
  /** a coarse entropy profile (evenly spaced points over the file), when there is no fine one */
  coarse: number[] | null
  /** the runs of one byte value; `total` counts them all when `items` is cut */
  repeats: { items: ByteRun[]; total: number } | null
}

/** Ticks binned by the host over a range of the file: `rows` bins from `start` to `end`, each with a count per kind (in
 * `kinds` order) and how many of its items match the host's filter. `truncated`: past `last_offset` nothing was
 * recorded (drawn hatched, never as "none"). */
export interface TickBins {
  start: number
  end: number
  rows: number
  kinds: string[]
  bins: { row: number; counts: number[]; hits: number }[]
  truncated?: { last_offset: number | null } | null
}

/** How the strip draws one tick kind: its colour (a CSS custom property name) and its own column across the tick area,
 * so colour is never the only signal. */
export interface TickStyle {
  token: string
  /** the column, as fractions of the tick area's width */
  x0: number
  x1: number
  /** drawn dashed (every other device pixel across) */
  dashed?: boolean
}
