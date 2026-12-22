/** The views: a file's hex, its strings, its digests, the regions of its layout and a PE's or a Mach-O file's import
 * and export tables, each over prosector's own data (`HexSource`, strings@1, hashes@1, layout@1, @2 or @3). A host
 * passes its extras by props and slots (`help`, `go`, `rowAttrs`). Each view's root carries `lm`, under which the
 * `--lm-*` colours resolve. */
export { HashesCard } from './facts/HashesCard'
export { fmtBytes, fmtCount, plural } from './format'
export { HexExplorer, type HexExplorerProps } from './hex/HexExplorer'
export { RegionDetail } from './region/RegionDetail'
export { RegionsTable, type RegionsTableProps } from './region/RegionsTable'
export { Strings, type StringsProps } from './strings/Strings'
export { MARK_STYLES, useStripModel, type MarkKind, type StripInputs } from './strip/useStripModel'
export { ImportsExports, type ImportsExportsProps } from './tables/ImportsExports'
