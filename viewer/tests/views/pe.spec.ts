import { expect, test } from '@playwright/test'
import { exampleModel } from '../../example'
import { bandLabel, isLoadSegment, layoutBands, regionName } from '../../scale'
import { detailFields, PE_OWN } from '../../views/region/fields'
import { importRows, ordinalText, tablesOf } from '../../views/tables/importsExportsModel'
import { peModel } from '../peModel'

// A layout@2 model of a PE file in the map's maths and the tables' rows (pure parts).

const pe = peModel()
const byId = (id: string) => pe.regions.find((r) => r.id === id)!

test('a PE section and the headers are loader-mapped segments: the outer lane, drawn full (never as a minor strip)', () => {
  const out = layoutBands(pe, 600)
  for (const id of ['headers', 'sec:0', 'sec:1'])
    for (const col of [out.file, out.mem]) expect(col.find((b) => b.id === id)).toMatchObject({ lane: 'outer', minor: false })
  for (const id of ['dos_header', 'pe_header', 'section_table', 'dir:import']) expect(out.file.find((b) => b.id === id)).toMatchObject({ lane: 'inner', minor: false })
  expect(out.links.map((l) => l.segment)).toEqual(['headers', 'sec:0', 'sec:1'])
  expect(isLoadSegment(byId('sec:0'), 'pe')).toBe(true)
  expect(isLoadSegment(byId('dir:import'), 'pe')).toBe(false)
})

test('ELF keeps its rule: a LOAD is drawn full, any other segment (NOTE) as a minor strip', () => {
  const out = layoutBands(exampleModel, 600)
  expect(out.file.find((b) => b.id === 'phdr:0')).toMatchObject({ lane: 'outer', minor: false })
  expect(out.file.find((b) => b.id === 'phdr:2')).toMatchObject({ lane: 'outer', minor: true })
  const note = exampleModel.regions.find((r) => r.id === 'phdr:2')!
  expect(isLoadSegment(note, 'elf')).toBe(false)
  expect(regionName(note)).toBe('NOTE R--')
})

test('a PE section is named by its name alone (its perms have their own column), escaped', () => {
  expect(regionName(byId('sec:0'))).toBe('.text')
  expect(regionName(byId('headers'))).toBe('headers')
  expect(bandLabel(byId('sec:0'), 'file')).toBe('.text · 512 B')
  const hostile = peModel({ hostile: '.te\u202ext<b>' }).regions.find((r) => r.id === 'sec:0')!
  expect(regionName(hostile)).toBe('.te⟨U+202E⟩xt<b>')
})

test('imports: one row an entry, a DLL without entries one row; an ordinal reads #n', () => {
  const rows = importRows([...pe.imports!, { dll: 'empty.dll', kind: 'import', iat: null, entries: [] }])
  expect(rows.map((r) => [r.dll, r.kind, r.entry?.name ?? null, ordinalText(r.entry?.ordinal ?? null)])).toEqual([
    ['KERNEL32.dll', 'import', 'ExitProcess', ''],
    ['KERNEL32.dll', 'import', null, '#7'],
    ['late.dll', 'delay', 'g', ''],
    ['empty.dll', 'import', null, ''],
  ])
  expect(importRows(undefined)).toEqual([])
})

test('tablesOf: a PE model with imports or exports has tables; an ELF model and an empty PE have none', () => {
  expect(tablesOf(pe)).toEqual({ imports: pe.imports, exports: pe.exports })
  expect(tablesOf(exampleModel)).toBeNull()
  expect(tablesOf({ ...pe, imports: [], exports: [] })).toBeNull()
  expect(tablesOf({ ...pe, imports: undefined })).toEqual({ imports: [], exports: pe.exports })
})

test('detail fields: a PE section does not repeat the Characteristics and virtual size it shows on their own lines', () => {
  const attrs = byId('sec:0').attrs
  expect(Object.keys(attrs)).toEqual(expect.arrayContaining(['characteristics', 'characteristic_names', 'virtual_size']))
  const keys = detailFields(attrs, PE_OWN).map(([k]) => k)
  expect(keys).not.toContain('characteristics')
  expect(keys).not.toContain('virtual_size')
  expect(keys).not.toContain('characteristic_names')
  expect(detailFields({ flags: '0x5', characteristics: 'x' }, []).map(([k]) => k)).toEqual(['flags', 'characteristics'])
})
