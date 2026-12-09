/** Paging for a list read a page at a time from a server: "1–200 of 641" (plus the host's `note`) and ← previous /
 * next →. Page arrows only: stepping through matches is the search box's ↑ ↓. */
export function Pager({
  offset,
  size,
  shown,
  total,
  onOffset,
  note,
  testId,
  words = { prev: '← previous', next: 'next →' },
}: {
  offset: number
  /** rows per page */
  size: number
  /** rows on this page */
  shown: number
  /** null: not read yet */
  total: number | null
  onOffset: (o: number) => void
  note?: string
  testId?: string
  words?: { prev: string; next: string }
}) {
  const end = offset + shown
  return (
    <span className="pg">
      {total !== null && (
        <span className="muted" data-testid={testId}>
          {total ? `${offset + 1}–${end} of ${total}` : '0'}
          {note}
        </span>
      )}
      <button type="button" className="ghost" disabled={offset === 0} onClick={() => onOffset(Math.max(0, offset - size))}>
        {words.prev}
      </button>
      <button type="button" className="ghost" disabled={total === null || end >= total} onClick={() => onOffset(offset + size)}>
        {words.next}
      </button>
    </span>
  )
}
