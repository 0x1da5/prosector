import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type RefObject } from 'react'

/** The open popovers, oldest first: Escape is for the newest one that holds focus (a "?" inside a picker closes
 * alone). */
const open: { escape: (n: Node | null) => boolean }[] = []

/** Viewport gutter, and the width below which a popover with a set `width` is a full-width card (phones). */
const GUTTER = 12
const PHONE = 600

export type AnchoredOptions = {
  /** which of its edges lines up with the anchor's: the left (`start`) or the right (`end`) */
  align?: 'start' | 'end'
  /** a set width in px; under 600 px of viewport it is a full-width card instead */
  width?: number
  /** false: the host's CSS places it (a menu in the flow); the hook only closes it */
  place?: boolean
  /** values whose change can change its size (content arriving): it is placed again */
  deps?: unknown[]
  /** Escape closes it wherever focus is (a menu over the page: it goes first, before a drawer under it) */
  anyEscape?: boolean
}

/** One popover behaviour (R9) for everything that hangs from a button: placed under the anchor (above it when there is
 * more room there), clamped to the viewport, hidden until placed, placed again on resize and scroll; closed by a press
 * outside it and its anchor (the anchor's own click toggles), by focus moving outside (Tab away), and by Escape while
 * focus is in it or on its anchor (an Escape pressed elsewhere is the page's). Escape returns focus to the
 * anchor first; `onClose` is told how it closed (a host may then move focus on). Returns the box's ref and style. */
export function useAnchoredPopover<T extends HTMLElement = HTMLDivElement>(
  anchor: HTMLElement | null,
  isOpen: boolean,
  onClose: (how: 'escape' | 'outside' | 'blur') => void,
  { align = 'start', width, place = true, deps = [], anyEscape = false }: AnchoredOptions = {},
): { ref: RefObject<T | null>; style: CSSProperties } {
  const ref = useRef<T>(null)
  const [style, setStyle] = useState<CSSProperties>(place ? { visibility: 'hidden' } : {})
  const close = useRef(onClose)
  useEffect(() => {
    close.current = onClose
  })

  // before paint: never shown at a stale place
  useLayoutEffect(() => {
    if (!isOpen || !place) return
    const go = () => {
      const p = ref.current
      if (!p || !anchor) return
      const a = anchor.getBoundingClientRect()
      const vw = document.documentElement.clientWidth
      const vh = window.innerHeight
      const card = width != null && vw < PHONE
      const w = width == null ? p.offsetWidth : card ? vw - 2 * GUTTER : Math.min(width, vw - 2 * GUTTER)
      if (width != null) p.style.width = `${w}px`
      p.style.maxHeight = ''
      const h = p.scrollHeight
      const left = card ? GUTTER : Math.max(GUTTER, Math.min(align === 'end' ? a.right - w : a.left, vw - GUTTER - w))
      const below = vh - a.bottom - 6 - GUTTER
      const above = a.top - 6 - GUTTER
      const up = h > below && above > below
      const maxHeight = Math.max(120, up ? above : below)
      const top = up ? Math.max(GUTTER, a.top - 6 - Math.min(h, maxHeight)) : a.bottom + 6
      // position: fixed is relative to the viewport unless an ancestor (a transform, a container) makes itself the
      // containing block: measure where it landed and correct by the difference
      p.style.left = `${left}px`
      p.style.top = `${top}px`
      p.style.visibility = '' // placed: it can take focus in the effects that follow
      const r = p.getBoundingClientRect()
      setStyle({ left: left - (r.left - left), top: top - (r.top - top), maxHeight, ...(width != null ? { width: w } : {}) })
    }
    go()
    window.addEventListener('resize', go)
    window.addEventListener('scroll', go, true)
    return () => {
      window.removeEventListener('resize', go)
      window.removeEventListener('scroll', go, true)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, place, anchor, align, width, ...deps])

  useEffect(() => {
    if (!isOpen) return
    const within = (n: Node | null) => !!n && (!!ref.current?.contains(n) || !!anchor?.contains(n))
    const me = { escape: anyEscape ? () => true : within }
    open.push(me)
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      const at = document.activeElement
      if (open.findLast((o) => o.escape(at)) !== me) return
      // capture phase + stopPropagation: this closes, not also a drawer or dialog around it
      e.stopPropagation()
      e.preventDefault()
      if (within(at)) anchor?.focus()
      close.current('escape')
    }
    const onDown = (e: PointerEvent) => {
      if (!within(e.target as Node)) close.current('outside')
    }
    const onFocus = (e: FocusEvent) => {
      if (!within(e.target as Node)) close.current('blur')
    }
    document.addEventListener('keydown', onKey, true)
    document.addEventListener('pointerdown', onDown, true)
    document.addEventListener('focusin', onFocus, true)
    return () => {
      document.removeEventListener('keydown', onKey, true)
      document.removeEventListener('pointerdown', onDown, true)
      document.removeEventListener('focusin', onFocus, true)
      open.splice(open.indexOf(me), 1)
    }
  }, [isOpen, anchor, anyEscape])

  return { ref, style }
}
