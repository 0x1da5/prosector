/** The hex view of one file: the kit's `HexView` over the host's `HexSource` (bounded windows), the tint by section
 * and the strip's regions and entry from the layout (when there is one). No block summary in this version: the
 * minimap says so and the strip draws its regions and marks alone. The help ("?") is the host's. */
import { useMemo, type ReactNode } from 'react'
import { HexView, type BlockSummary, type HexSource } from '../../kit'
import type { AnyLayoutModel } from '../../model'
import { useStripModel } from '../strip/useStripModel'
import '../../inspector.css'
import '../views.css'

export interface HexExplorerProps {
  source: HexSource
  size: number
  layout?: AnyLayoutModel
  /** the offset to show and mark (a link to a byte, a place kept from another view) */
  at?: number
  /** told the offset at the top of the view as it changes */
  onPlace?: (off: number) => void
  help?: ReactNode
}

/** A summary that holds nothing: the bytes are there, no block profile was made (the minimap says so). */
const NO_PROFILE: BlockSummary = { held: true, size: null, classes: null, fine: null, coarse: null, repeats: null }

export function HexExplorer({ source, size, layout, at, onPlace, help }: HexExplorerProps) {
  const sections = useMemo(
    () => (layout?.regions ?? []).filter((r) => r.kind === 'section' && r.file?.size).map((r) => ({ offset: r.file!.offset, size: r.file!.size, name: r.name || r.id })),
    [layout],
  )
  const pick = useMemo(() => (at === undefined ? undefined : { at }), [at])
  const strip = useStripModel({ size, source, layout, pick })
  return (
    <div className="lm lm-view" data-testid="hex-view">
      <HexView source={source} size={size} blocks={NO_PROFILE} sections={sections} strip={strip} help={help} at={at} onPlace={onPlace} />
    </div>
  )
}
