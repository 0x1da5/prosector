// A universal file's members (layout@3 `slices`), as a page shows them: a label each, the member shown first, and a
// member's model placed in the whole file (its offsets count from its own first byte; the whole file's views, hex and
// strings, count from the file's). Pure: no React.
import { showInvisible } from './invisible'
import type { AnyLayoutModel, LayoutModel3, Region3, Slice3 } from './model'

/** A model's members: its `slices` (a universal file), or an empty list. */
export const slicesOf = (model: AnyLayoutModel): Slice3[] => ('slices' in model && Array.isArray(model.slices) ? model.slices : [])

/** Each member's label: its machine name (else its cputype), with `#index` when another member has the same one;
 * invisible and direction characters shown as escapes. */
export function sliceLabels(slices: readonly Slice3[]): string[] {
  const names = slices.map((s) => showInvisible(s.layout?.machine_name || s.cputype || `slice ${s.index}`))
  return names.map((n, i, all) => (all.indexOf(n) !== all.lastIndexOf(n) ? `${n} #${slices[i].index}` : n))
}

/** The member a page shows first (its `index`): the first in `walked` (the members the walk decoded), else the first
 * with a model, else the first; null when there are none. */
export function firstSlice(slices: readonly Slice3[], walked: ReadonlySet<number>): number | null {
  return (slices.find((s) => walked.has(s.index)) ?? slices.find((s) => s.layout) ?? slices[0])?.index ?? null
}

const moved = (f: { offset: number; size: number } | null, by: number) => (f ? { offset: f.offset + by, size: f.size } : null)

/** The member's model placed in the whole file: its regions and mappings at `offset` + their own offsets (region ids
 * prefixed `<index>/`, unique beside the container's), after the container's own regions; the file size is the
 * whole file's. For the views over the whole file's bytes; null when the member has no model. */
export function inFile(container: AnyLayoutModel, slice: Slice3): LayoutModel3 | null {
  const m = slice.layout
  if (!m) return null
  const by = slice.offset
  const own: Region3[] = m.regions.map((r) => ({ ...r, id: `${slice.index}/${r.id}`, file: moved(r.file, by) }))
  return {
    ...m,
    file_size: container.file_size,
    entry_region: m.entry_region == null ? m.entry_region : `${slice.index}/${m.entry_region}`,
    regions: [...(container.regions as Region3[]), ...own],
    mappings: m.mappings.map((x) => ({ ...x, segment: `${slice.index}/${x.segment}`, file: moved(x.file, by)! })),
  }
}
