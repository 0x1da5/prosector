/** The hex view's window arithmetic (pure; no React): which aligned window holds an offset, and how many rows are kept
 * around the visible ones. */
import { MAX_WINDOW } from './source'

/** Rows rendered (and read) above and below the visible ones. */
export const BUFFER = 12

/** The aligned window holding `offset`: [start, length]. */
export function windowFor(offset: number): [start: number, length: number] {
  return [Math.floor(offset / MAX_WINDOW) * MAX_WINDOW, MAX_WINDOW]
}
