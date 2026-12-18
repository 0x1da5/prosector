// Types mirroring the `format-inspector/layout@1` model (../tools/format-inspector/schema/layout-1.schema.json) and,
// below, `format-inspector/layout@2`; the prosector's tests/test_layout_plug.py holds each equal to its schema.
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

// ---- `format-inspector/layout@2` (../tools/format-inspector/schema/layout-2.schema.json): `@1` plus the values and
// fields a PE file needs. The `@1` types above are unchanged; every prop that takes a model takes either version.

export type RegionKind2 =
  | 'ehdr'
  | 'phdr_table'
  | 'shdr_table'
  | 'segment'
  | 'section'
  | 'gap'
  | 'overlay'
  | 'page_slack'
  | 'zero_fill'
  | 'dos_header'
  | 'dos_stub'
  | 'rich_header'
  | 'pe_header'
  | 'section_table'
  | 'coff_symbols'
  | 'data_dir'

/** A region of `@2`: a PE section's attrs also hold a list (`characteristic_names`). A PE section (kind `segment`,
 * id `sec:<index>`) carries these attrs: `index` (integer), `characteristics` (hex string), `characteristic_names` (string[]),
 * `virtual_size`, `virtual_address`, `size_of_raw_data` and `pointer_to_raw_data` (hex strings). */
export type Region2 = {
  id: string
  kind: RegionKind2 | (string & {})
  name: string
  file: FileRange | null
  mem: MemRange | null
  perms: string | null
  attrs: Record<string, string | number | string[]>
}

/** One entry of an import table: by name (with its hint) or by ordinal. */
export type ImportEntry = { name: string | null; ordinal: number | null; hint: number | null }

/** One DLL's import table: the load-time table (`import`) or the delay-load one (`delay`). */
export type Import = { dll: string; kind: 'import' | 'delay'; iat: string | null; entries: ImportEntry[] }

/** One export table entry: by ordinal, with its name if the name table has one, or a forwarder string. */
export type Export = { ordinal: number; name: string | null; rva: string; forwarder: string | null }

/** The PE optional header's fields the model carries. */
export type PeInfo = {
  image_base: string
  section_alignment: number
  file_alignment: number
  subsystem: string
  dll: boolean
  size_of_image: string
  size_of_headers: number
}

export type LayoutModel2 = {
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
  regions: Region2[]
  mappings: Mapping[]
  limits?: Limit[]
  errors: string[]
  imports?: Import[]
  exports?: Export[]
  pe?: PeInfo
}

/** A model of either version, and a region of either: what the viewer's functions read. */
export type AnyLayoutModel = LayoutModel | LayoutModel2
export type AnyRegion = Region | Region2

/** An inference the host wants marked on the map. `region` is a region id, or "entry" for the entry marker. */
export type Highlight = { region: string; label: string; title: string }
