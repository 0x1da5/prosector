// Types mirroring the `format-inspector/layout@1` model (../tools/format-inspector/schema/layout-1.schema.json; the prosector's tests/test_layout_plug.py holds the two equal).
// The model holds facts only. Every address and memory size is a lowercase hex string "0x…" (it may exceed 2^53,
// so the map scales memory with BigInt); file offsets and sizes are plain integers bounded by the file size.

export type RegionKind =
  | 'ehdr'
  | 'phdr_table'
  | 'shdr_table'
  | 'segment'
  | 'section'
  | 'gap'
  | 'overlay'
  | 'page_slack'
  | 'zero_fill'

export type FileRange = { offset: number; size: number }
export type MemRange = { addr: string; size: string }

export type Region = {
  id: string
  kind: RegionKind | (string & {})
  name: string
  file: FileRange | null
  mem: MemRange | null
  perms: string | null
  attrs: Record<string, string | number>
}

export type Mapping = { segment: string; file: FileRange; mem: MemRange; zero_fill: string }

export type Limit = { what: string; shown: number; total: number }

export type LayoutModel = {
  schema: string
  parser?: { name: string; version: string }
  format: string | null
  class?: string
  endian?: string
  type?: string
  machine?: string
  machine_name?: string
  file_size: number
  entry?: string
  entry_region?: string | null
  page_size?: number
  regions: Region[]
  mappings: Mapping[]
  limits?: Limit[]
  errors: string[]
}

/** An inference the host wants marked on the map. `region` is a region id, or "entry" for the entry marker. */
export type Highlight = { region: string; label: string; title: string }
