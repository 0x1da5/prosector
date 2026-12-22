// Types mirroring the `format-inspector/layout@1` model (../tools/format-inspector/schema/layout-1.schema.json) and,
// below, `format-inspector/layout@2` and `format-inspector/layout@3`; the prosector's tests/test_layout_plug.py holds
// each equal to its schema.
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

// ---- `format-inspector/layout@3` (../tools/format-inspector/schema/layout-3.schema.json): `@2` plus the values and
// fields a Mach-O file and a universal file need. The `@1` and `@2` types above are unchanged.

export type RegionKind3 =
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
  | 'mach_header'
  | 'load_commands'
  | 'linkedit_data'
  | 'encrypted'
  | 'fileset_entry'
  | 'fat_header'
  | 'fat_arch_table'
  | 'slice'
  | 'fat_padding'

/** A region of `@3`. A Mach-O segment (kind `segment`, id `seg:<i>`, named by its segname) carries the attrs `maxprot`,
 * `initprot`, `flags`, `index`, `vmaddr`, `vmsize`, `fileoff`, `filesize`; a Mach-O section (kind `section`, id
 * `sect:<i>.<j>`, named `segname,sectname`) carries `type` (a name, `S_REGULAR`…), `attributes` (string[]) and `align`.
 * A universal file's member is a `slice` region (id `slice:<i>`). */
export type Region3 = {
  id: string
  kind: RegionKind3 | (string & {})
  name: string
  file: FileRange | null
  mem: MemRange | null
  perms: string | null
  attrs: Record<string, string | number | string[]>
}

/** One imported entry: a PE entry by name (with its hint) or by ordinal; a Mach-O symbol by name (`weak`: a weak
 * reference, ordinal and hint null). */
export type ImportEntry3 = { name: string | null; ordinal: number | null; hint: number | null; weak?: boolean }

/** One library's imports: a PE DLL's table (kinds `import`, `delay`), or a Mach-O library by how it is loaded (kinds
 * `import`, `weak`, `reexport`, `lazy`, `upward`; `dll` is its install name, or `(self)`, `(dynamic lookup)`,
 * `(executable)`, `(flat)`; `iat` null). */
export type Import3 = {
  dll: string
  kind: 'import' | 'delay' | 'weak' | 'reexport' | 'lazy' | 'upward'
  iat: string | null
  entries: ImportEntry3[]
}

/** One exported symbol: a PE export by ordinal; a Mach-O export (ordinal null, `rva` from the Mach-O header's address,
 * `forwarder` the `ordinal:name` of a re-export, `resolver` a stub's resolver, `kind` the symbol's kind). */
export type Export3 = {
  ordinal: number | null
  name: string | null
  rva: string
  forwarder: string | null
  resolver?: string | null
  kind?: 'regular' | 'thread_local' | 'absolute'
}

/** The Mach-O header's fields the model carries, by name (`EXECUTE`, `PIE`…); `header_addr` is the address of the
 * segment that maps the header (null in an object file); `entry_command`: the command the model's `entry` comes from
 * (null: neither LC_MAIN nor LC_UNIXTHREAD read), `entry_found`: whether it gave an address; `thread_states`: each flavor / count / state triple of
 * `LC_THREAD` and `LC_UNIXTHREAD`, in order, with its pc when the state is the CPU type's. */
export type MachoInfo = {
  filetype: string
  flags: string[]
  cputype: string
  cpusubtype: string
  header_addr: string | null
  entry_command?: 'LC_MAIN' | 'LC_UNIXTHREAD' | null
  entry_found?: boolean
  thread_states?: { cmd: string; flavor: string; count: number; pc: string | null }[]
}

/** One member of a universal file, by its arch table entry; `layout` is the member read as a file of its own (offsets
 * from its first byte: the page adds `offset`), null with a `reason` when it is not read. */
export type Slice3 = {
  index: number
  cputype: string
  cpusubtype: string
  offset: number
  size: number
  align: number
  layout: LayoutModel3 | null
  reason: string | null
}

export type LayoutModel3 = {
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
  regions: Region3[]
  mappings: Mapping[]
  limits?: Limit[]
  errors: string[]
  imports?: Import3[]
  exports?: Export3[]
  pe?: PeInfo
  macho?: MachoInfo
  slices?: Slice3[]
}

/** A model of any version, and a region of any: what the viewer's functions read. */
export type AnyLayoutModel = LayoutModel | LayoutModel2 | LayoutModel3
export type AnyRegion = Region | Region2 | Region3

/** An inference the host wants marked on the map. `region` is a region id, or "entry" for the entry marker. */
export type Highlight = { region: string; label: string; title: string }
