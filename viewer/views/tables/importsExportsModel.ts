/** The rows of the Imports | Exports tables (pure parts): a layout@2 or @3 model's import and export tables, as read. */
import type { AnyLayoutModel, Export3, Import3, ImportEntry3 } from '../../model'

/** One imported entry with its DLL; a DLL whose table lists no entry is one row with `entry` null. */
export type ImportRow = { dll: string; kind: Import3['kind']; entry: ImportEntry3 | null }

export function importRows(imports: readonly Import3[] | undefined): ImportRow[] {
  const out: ImportRow[] = []
  for (const t of imports ?? []) {
    if (!t.entries.length) out.push({ dll: t.dll, kind: t.kind, entry: null })
    for (const entry of t.entries) out.push({ dll: t.dll, kind: t.kind, entry })
  }
  return out
}

/** An ordinal as `#n`; `none` (empty by default) when there is none. */
export const ordinalText = (n: number | null | undefined, none = ''): string => (n === null || n === undefined ? none : `#${n}`)

/** The model's tables when it has at least one import or export; null otherwise (an ELF model has none). */
export function tablesOf(model: AnyLayoutModel): { imports: Import3[]; exports: Export3[] } | null {
  const imports = ('imports' in model && model.imports) || []
  const exports = ('exports' in model && model.exports) || []
  return imports.length || exports.length ? { imports, exports } : null
}
