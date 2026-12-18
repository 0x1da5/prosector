/** The rows of the Imports | Exports tables (pure parts): a layout@2 model's import and export tables, as read. */
import type { AnyLayoutModel, Export, Import, ImportEntry } from '../../model'

/** One imported entry with its DLL; a DLL whose table lists no entry is one row with `entry` null. */
export type ImportRow = { dll: string; kind: Import['kind']; entry: ImportEntry | null }

export function importRows(imports: readonly Import[] | undefined): ImportRow[] {
  const out: ImportRow[] = []
  for (const t of imports ?? []) {
    if (!t.entries.length) out.push({ dll: t.dll, kind: t.kind, entry: null })
    for (const entry of t.entries) out.push({ dll: t.dll, kind: t.kind, entry })
  }
  return out
}

/** An ordinal as `#n`; empty when there is none. */
export const ordinalText = (n: number | null | undefined): string => (n === null || n === undefined ? '' : `#${n}`)

/** The model's tables when it has at least one import or export; null otherwise (an ELF model has none). */
export function tablesOf(model: AnyLayoutModel): { imports: Import[]; exports: Export[] } | null {
  const imports = ('imports' in model && model.imports) || []
  const exports = ('exports' in model && model.exports) || []
  return imports.length || exports.length ? { imports, exports } : null
}
