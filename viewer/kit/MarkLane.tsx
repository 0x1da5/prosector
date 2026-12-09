import type { CSSProperties, PointerEvent as RPointerEvent } from 'react'
import { countOf, layoutLane, markTitle, styleOf, type MarkStyles, type Range, type StripMark } from './geometry'
import './minimap.css'

/** Stacks that show their count; the rest show the glyph alone (the count is in the title). */
const COUNTED = 6

/** The overview-ruler column beside the strip: one glyph per mark kind (filled = fact or the reader's own action,
 * hollow = inference), bars for ranges (each kind's look is the host's `.k-<kind>` CSS), overlaps nudged down with a
 * dotted leader, crowded spots merged into one glyph with a count. Same height and scale as the strip. A click on a
 * glyph moves the view there. */
export function MarkLane({
  marks,
  styles,
  range,
  h,
  onPick,
  onPointerMove,
  onPointerLeave,
  onLaneClick,
}: {
  marks: readonly StripMark[]
  /** how each kind is drawn */
  styles: MarkStyles
  range: Range
  h: number
  /** a click (or tap) on a glyph or bar: its (first) mark and the pixel row it was drawn at */
  onPick?: (m: StripMark, y: number) => void
  onPointerMove?: (e: RPointerEvent<HTMLDivElement>) => void
  onPointerLeave?: () => void
  /** a click on the lane itself (not on a glyph): its pixel row; without it the lane between glyphs is inert */
  onLaneClick?: (y: number) => void
}) {
  const { glyphs, bars } = layoutLane(marks, styles, range, h)
  // a count beside only the few biggest stacks: a lane of many hits stays dots, not a wall of numbers
  const counted = new Set(
    glyphs
      .map((g, i) => ({ i, n: countOf(g) }))
      .filter((x) => x.n > 1)
      .sort((a, b) => b.n - a.n)
      .slice(0, COUNTED)
      .map((x) => x.i),
  )
  return (
    <div
      className={`mm-lane${onLaneClick ? ' clickable' : ''}`}
      data-testid="mm-lane"
      role="group"
      aria-label="marks"
      onPointerMove={onPointerMove}
      onPointerLeave={onPointerLeave}
      onClick={(e) => {
        if (onLaneClick && e.target === e.currentTarget) onLaneClick(e.clientY - e.currentTarget.getBoundingClientRect().top)
      }}
    >
      {bars.map((b, i) => (
        <i key={`b${i}`} className={`mm-bar k-${b.mark.kind}`} style={{ top: b.y, height: b.h }} title={markTitle(b.mark, styles)} role="img" aria-label={markTitle(b.mark, styles)} data-kind={b.mark.kind} onClick={() => onPick?.(b.mark, b.y)} />
      ))}
      {glyphs.map((g, i) => {
        const kinds = new Set<string>(g.marks.map((m) => m.kind))
        const one = kinds.size === 1 ? [...kinds][0] : null
        const n = countOf(g)
        const many = g.marks.length > 1 || n > 1
        const inference = [...kinds].every((k) => styleOf(styles, k).inference)
        const title = g.marks.length > 1 ? `${n} marks here:\n${g.marks.slice(0, 12).map((m) => markTitle(m, styles)).join('\n')}${g.marks.length > 12 ? `\n… ${g.marks.length - 12} more` : ''}` : markTitle(g.marks[0], styles)
        return (
          <b
            key={`g${i}`}
            className={`mm-g k-${one ?? 'mixed'}${inference ? ' inf' : ''}${many ? ' many' : ''}`}
            style={{ top: g.y } as CSSProperties}
            title={title}
            role="img"
            aria-label={title}
            data-kind={one ?? 'mixed'}
            data-count={n}
            onClick={() => onPick?.(g.marks[0], g.realY)}
          >
            {g.y - g.realY > 2 && <span className="mm-lead" style={{ height: g.y - g.realY }} />}
            {one ? styleOf(styles, one).glyph : '✱'}
            {many && counted.has(i) && (
              // a count that fits the lane, never cut into another number: past it, "+" (the title has the number)
              <>
                <sub className="mm-n-wide">{n > 99 ? '+' : n}</sub>
                <sub className="mm-n-narrow">{n > 9 ? '+' : n}</sub>
              </>
            )}
          </b>
        )
      })}
    </div>
  )
}
