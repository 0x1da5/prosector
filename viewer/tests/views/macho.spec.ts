import { expect, test } from '@playwright/test'
import { bandLabel, entryDrawn, isLoadSegment, layoutBands, regionName } from '../../scale'
import { firstSlice, inFile, sliceLabels, slicesOf } from '../../slices'
import { detailFields, MACHO_SECTION_OWN, MACHO_SEGMENT_OWN, PE_OWN } from '../../views/region/fields'
import { entryOffset, regionsOf } from '../../views/strip/useStripModel'
import { importRows, ordinalText, tablesOf } from '../../views/tables/importsExportsModel'
import { exampleModel } from '../../example'
import { machoModel, SLICE_AT, TEXT_OFF, THIN_SIZE, universalModel } from '../machoModel'
import { peModel } from '../peModel'

// layout@3 models of a Mach-O file and of a universal file (viewer/tests/machoModel.ts) in the map's maths, the
// detail's fields, the tables' rows and the members' helpers (pure parts).

const thin = machoModel()
const byId = (id: string) => thin.regions.find((r) => r.id === id)!

test('a Mach-O segment is a loader-mapped segment: the outer lane, drawn full; its sections and __LINKEDIT data inside', () => {
  const out = layoutBands(thin, 600)
  for (const id of ['seg:1', 'seg:2', 'seg:3']) for (const col of [out.file, out.mem]) expect(col.find((b) => b.id === id)).toMatchObject({ lane: 'outer', minor: false })
  // __PAGEZERO: memory only, still a full band (no file bytes, no connector)
  expect(out.file.find((b) => b.id === 'seg:0')).toBeUndefined()
  expect(out.mem.find((b) => b.id === 'seg:0')).toMatchObject({ lane: 'outer', minor: false })
  for (const id of ['mach_header', 'load_commands', 'sect:1.0', 'le:symtab']) expect(out.file.find((b) => b.id === id)).toMatchObject({ lane: 'inner' })
  expect(out.links.map((l) => l.segment)).toEqual(['seg:1', 'seg:2', 'seg:3'])
  expect(isLoadSegment(byId('seg:0'), 'macho')).toBe(true)
  expect(isLoadSegment(byId('sect:1.0'), 'macho')).toBe(false)
})

test('a Mach-O segment is named by its segname, a section by segname,sectname; a hostile name is escaped', () => {
  expect(regionName(byId('seg:1'))).toBe('__TEXT')
  expect(regionName(byId('sect:1.0'))).toBe('__TEXT,__text')
  expect(bandLabel(byId('sect:1.0'), 'file')).toBe('__TEXT,__text · R-X · 128 B')
  const hostile = machoModel({ hostile: '<b>\u202e' })
  expect(regionName(hostile.regions.find((r) => r.id === 'seg:2')!)).toBe('<b>⟨U+202E⟩')
})

test('detail fields: a Mach-O segment does not repeat maxprot/initprot, a section its type and attributes', () => {
  expect(detailFields(byId('seg:1').attrs, MACHO_SEGMENT_OWN).map(([k]) => k)).toEqual(['flags', 'index', 'vmaddr', 'vmsize', 'fileoff', 'filesize'])
  expect(detailFields(byId('sect:1.0').attrs, MACHO_SECTION_OWN).map(([k]) => k)).toEqual(['align'])
  expect(PE_OWN).toEqual(['characteristic_names', 'characteristics', 'virtual_size'])
  expect(detailFields({ flags: '0x5' }, []).map(([k]) => k)).toEqual(['flags'])
})

test('imports: the load kind is the row kind; a Mach-O export has no ordinal (shown -)', () => {
  const rows = importRows(thin.imports)
  expect(rows.map((r) => [r.dll, r.kind, r.entry?.name ?? null, r.entry?.weak ?? null])).toEqual([
    ['/usr/lib/libSystem.B.dylib', 'import', '_printf', false],
    ['/usr/lib/libSystem.B.dylib', 'import', '_exit', false],
    ['/usr/lib/libmaybe.dylib', 'weak', '_maybe', true],
    ['(dynamic lookup)', 'import', '_late', false],
  ])
  expect(tablesOf(thin)?.exports).toHaveLength(5)
  expect(ordinalText(null)).toBe('')
  expect(ordinalText(null, '-')).toBe('-')
  expect(ordinalText(3, '-')).toBe('#3')
})

test('a universal file: one label a member (machine name, else cputype; #index when two share one)', () => {
  expect(sliceLabels(slicesOf(universalModel()))).toEqual(['x86_64', 'arm64'])
  expect(sliceLabels(slicesOf(universalModel({ members: ['arm64', null, 'arm64'] })))).toEqual(['arm64 #0', '0x12', 'arm64 #2'])
  expect(slicesOf(thin)).toEqual([])
  expect(sliceLabels(slicesOf(universalModel({ members: ['<b>\u202e'] })))).toEqual(['<b>⟨U+202E⟩'])
})

test('the member shown first: the first the walk decoded, else the first with a model, else the first', () => {
  const s = slicesOf(universalModel({ members: [null, 'x86_64', 'arm64'] }))
  expect(firstSlice(s, new Set([2]))).toBe(2)
  expect(firstSlice(s, new Set())).toBe(1)
  expect(firstSlice(slicesOf(universalModel({ members: [null, null] })), new Set())).toBe(0)
  expect(firstSlice([], new Set())).toBeNull()
})

test('a member in the whole file: its offsets moved by its own, ids prefixed, the entry found at its file offset', () => {
  const fat = universalModel()
  const [, arm] = slicesOf(fat)
  const placed = inFile(fat, arm)!
  expect(placed.file_size).toBe(fat.file_size)
  expect(placed.regions.slice(0, fat.regions.length)).toEqual(fat.regions)
  const text = placed.regions.find((r) => r.id === '1/sect:1.0')!
  expect(text.file).toEqual({ offset: SLICE_AT(1) + TEXT_OFF, size: 0x80 })
  expect(text.mem).toEqual(byId('sect:1.0').mem)
  expect(placed.regions.find((r) => r.id === '1/seg:0')!.file).toBeNull()
  expect(entryOffset(placed)).toBe(SLICE_AT(1) + TEXT_OFF)
  expect(entryOffset(arm.layout)).toBe(TEXT_OFF)
  expect(regionsOf(placed).find((r) => r.name === '__TEXT')).toMatchObject({ off: SLICE_AT(1), size: 0x4000 })
  expect(new Set(placed.regions.map((r) => r.id)).size).toBe(placed.regions.length)
  expect(SLICE_AT(1) + THIN_SIZE).toBe(fat.file_size)
  expect(inFile(fat, { ...arm, layout: null })).toBeNull()
})

test('the entry marker of a Mach-O model needs macho.entry_found: none when no LC_MAIN or LC_UNIXTHREAD gave one', () => {
  const drawn = (m: Parameters<typeof layoutBands>[0]) => {
    const e = layoutBands(m, 600).entry
    return [e.fileY !== null || e.memY !== null, entryDrawn(m), entryOffset(m) !== null]
  }
  // found: drawn as before
  expect(drawn(thin)).toEqual([true, true, true])
  // the reader's model of a file with neither command: entry 0x0, no entry_region, __PAGEZERO mapped at 0
  // (the reader maps every segment, __PAGEZERO too: memory 0..4 GiB, no file bytes)
  const pagezero = { segment: 'seg:0', file: { offset: 0, size: 0 }, mem: { addr: '0x0', size: '0x100000000' }, zero_fill: '0x100000000' }
  const none = { ...thin, entry: '0x0', entry_region: null, mappings: [pagezero, ...thin.mappings], macho: { ...thin.macho!, entry_command: null, entry_found: false } }
  expect(drawn(none)).toEqual([false, false, false])
  expect(drawn({ ...none, macho: thin.macho })).toEqual([true, true, false]) // an entry found at 0 is drawn there
  // a command that gave no address, even with an entry inside __text: no marker
  const unfound = { ...thin, macho: { ...thin.macho!, entry_command: 'LC_MAIN' as const, entry_found: false } }
  expect(drawn(unfound)).toEqual([false, false, false])
  // a member placed in the whole file follows its own model
  const fat = universalModel()
  const [, arm] = slicesOf(fat)
  expect(drawn(inFile(fat, arm)!)).toEqual([true, true, true])
  expect(drawn(inFile(fat, { ...arm, layout: none })!)).toEqual([false, false, false])
  // ELF and PE: unchanged (they have no macho object)
  expect(drawn(exampleModel)).toEqual([true, true, true])
  const pe = peModel()
  expect(layoutBands(pe, 600).entry.memY !== null).toBe(entryDrawn(pe))
  expect(entryDrawn(pe)).toBe(true)
})
