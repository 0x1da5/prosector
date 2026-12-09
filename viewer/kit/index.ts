/** The kit: neutral UI parts for looking at a file's bytes (a hex view, a file-offset strip with a mark lane, its
 * readout and keys) and for searching any view (a search box, the match highlight, a pager), plus `useAnchoredPopover`
 * for a popover that hangs from a button. The host passes data in by props or through `HexSource`; nothing here
 * knows the host's API. Colours are the `--lm-*` variables of `inspector.css`. */
export { copyText, prefersReducedMotion } from './browser'
export { ByteKey } from './ByteKey'
export { FileStrip, type Zoom } from './FileStrip'
export type { MarkStyle, Range, StripMark, StripModel } from './geometry'
export { HexView, type HexViewProps } from './HexView'
export { realTop, scrollScale, virtualTop, type ScrollScale } from './hexScroll'
export { byteHex } from './hexText'
export { Hl, InertText } from './Hl'
export { MarkKey } from './MarkKey'
export { MarkLane } from './MarkLane'
export { Pager } from './Pager'
export { SearchBar } from './SearchBar'
export { matchesSpec, NO_SEARCH, type SearchSpec } from './search'
export { MAX_WINDOW, WIDTHS, type BlockSummary, type ByteRun, type HexSource, type TickBins, type TickStyle } from './source'
export { useAnchoredPopover } from './useAnchoredPopover'
export { useThemeTick } from './useThemeTick'
