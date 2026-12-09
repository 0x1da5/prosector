/** Scaled scrolling for the hex view (pure). Browsers cap an element's height (Chrome at about 33.5M px), so a
 * large file's rows (`total` px of them) cannot all stand in the scroll box. Past MAX_SCROLL_PX the scroll box holds
 * `real` px instead, cut into pages of `ph` px: the rows are drawn `shift` px up, where the shift is fixed within a page
 * and steps from page to page (the scheme of paged virtual grids). Inside a page scrolling is exact, so a wheel step or
 * an arrow key moves the rows by just as many pixels as it moves the scroll box; a scrollbar drag maps the scrollbar
 * proportionally onto the whole file (the view tells the two apart by the input that caused the scroll). `y` is the
 * virtual top: the px of rows above the view. */

/** The tallest the rows' box may be, well under the browsers' caps. */
export const MAX_SCROLL_PX = 10_000_000
/** Pages per scroll range: the scrollbar thumb wanders within 1/PAGES of its track inside one page. */
const PAGES = 100

export interface ScrollScale {
  /** px of all the rows */
  total: number
  /** px of the rows' box (= total when it fits) */
  real: number
  /** px of the view under the sticky head */
  view: number
  /** px per page, and the number of pages (1 = not scaled) */
  ph: number
  n: number
  /** the shift added per page */
  cj: number
}

export function scrollScale(total: number, view: number, max = MAX_SCROLL_PX): ScrollScale {
  if (total <= max) return { total, real: total, view, ph: Math.max(1, total), n: 1, cj: 0 }
  const ph = max / PAGES
  const n = Math.ceil(total / ph)
  return { total, real: max, view, ph, n, cj: (total - max) / (n - 1) }
}

/** The largest virtual top (the last row's bottom at the view's bottom). */
export const maxTop = (s: ScrollScale) => Math.max(0, s.total - s.view)
/** The largest real scrollTop. */
export const maxScroll = (s: ScrollScale) => Math.max(0, s.real - s.view)

/** Below the scrollTop of any page but the last, at least this many px remain before the scroll range ends. */
export const headroom = (s: ScrollScale) => Math.max(s.view, s.ph / 4)

/** The shift for virtual top `y`: the page's, or the last page's (aligned so its end is the file's end) once the
 * page's own would leave less than `headroom` below the scrollTop. The browser clamps the scrollTop at its end, so a
 * page whose scrollTop came near that end would swallow steps and stall short of EOF; with the headroom, even a fling
 * of several views in one frame lands inside the range. */
export function shiftFor(s: ScrollScale, y: number): number {
  if (s.n <= 1) return 0
  const last = s.total - s.real
  const p = Math.max(0, Math.min(s.n - 1, Math.floor(y / s.ph)))
  const sh = p === s.n - 1 ? last : p * s.cj
  return y - sh > maxScroll(s) - headroom(s) && y >= last ? last : sh
}

/** The virtual top for a jump to real scrollTop `st`: proportional, end to end. */
export function jumpTop(s: ScrollScale, st: number): number {
  const ms = maxScroll(s)
  if (ms <= 0) return 0
  return Math.max(0, Math.min(1, st / ms)) * maxTop(s)
}

/** For a list that scrolls proportionally (no paged shift): the virtual top of real scrollTop `st`, and the real
 * scrollTop of virtual top `y`. Exact (1:1) while the rows fit. */
export const virtualTop = (s: ScrollScale, st: number) => (s.n <= 1 ? st : jumpTop(s, st))
export function realTop(s: ScrollScale, y: number): number {
  if (s.n <= 1) return y
  const mt = maxTop(s)
  return mt <= 0 ? 0 : (Math.max(0, Math.min(mt, y)) / mt) * maxScroll(s)
}
