import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { expect, test } from '@playwright/test'
import { exampleModel } from '../example'
import { hostileModel } from '../hostileModel'
import type { LayoutModel, Region } from '../model'
import { BAND_BUDGET, bandLabel, bandRegions, drawnRegions, entryDrawn, fileExtent, layoutBands, MAX_SLOTS, type Band } from '../scale'

// Node-side unit tests of the format inspector's layout math (../scale.ts).

/** Every region id drawn in a column, as its own band or folded into one. */
const drawn = (bands: Band[]): string[] => bands.flatMap(bandRegions)

const clone = (m: LayoutModel): LayoutModel => structuredClone(m)
const region = (m: LayoutModel, id: string): Region => {
  const r = m.regions.find((x) => x.id === id)
  if (!r) throw new Error(`no region ${id}`)
  return r
}

test('layoutBands keeps every region', () => {
  const out = layoutBands(exampleModel, 600)
  const fileIds = new Set(out.file.map((b) => b.id))
  const memIds = new Set(out.mem.map((b) => b.id))
  for (const r of exampleModel.regions) {
    expect(fileIds.has(r.id), `file column has ${r.id}`).toBe(r.file !== null)
    expect(memIds.has(r.id), `memory column has ${r.id}`).toBe(r.mem !== null)
  }
  for (const b of [...out.file, ...out.mem]) {
    expect(b.lane).toBe(region(exampleModel, b.id).kind === 'segment' ? 'outer' : 'inner')
    expect(Number.isFinite(b.y) && Number.isFinite(b.h)).toBe(true)
    expect(b.y + b.h).toBeLessThanOrEqual(600 + 1e-6)
  }
  expect(out.links.map((l) => l.segment)).toEqual(['phdr:0', 'phdr:1'])
})

test('layoutBands keeps every region when file and memory order differ', () => {
  const m = clone(exampleModel)
  const a = region(m, 'phdr:0').mem!
  const b = region(m, 'phdr:1').mem!
  ;[a.addr, b.addr] = [b.addr, a.addr]
  ;[m.mappings[0].mem.addr, m.mappings[1].mem.addr] = [m.mappings[1].mem.addr, m.mappings[0].mem.addr]
  const out = layoutBands(m, 600)
  for (const id of ['phdr:0', 'phdr:1']) {
    expect(out.file.some((x) => x.id === id)).toBe(true)
    expect(out.mem.some((x) => x.id === id)).toBe(true)
  }
  const l0 = out.links.find((l) => l.segment === 'phdr:0')!
  const l1 = out.links.find((l) => l.segment === 'phdr:1')!
  expect(l0.fileY0).toBeLessThan(l1.fileY0)
  expect(l0.memY0).toBeGreaterThan(l1.memY0)
})

test('tiny regions get the minimum height', () => {
  const MB = 1 << 20
  const m: LayoutModel = {
    schema: 'format-inspector/layout@1', format: 'elf', file_size: MB, regions: [
      { id: 'hdr', kind: 'ehdr', name: 'ELF header', file: { offset: 0, size: 64 }, mem: null, perms: null, attrs: {} },
      { id: 'phdr:0', kind: 'segment', name: 'LOAD', file: { offset: 0, size: 0x80000 }, mem: { addr: '0x400000', size: '0x80000' }, perms: 'R-X', attrs: { type: 'LOAD' } },
      { id: 'gap:0', kind: 'gap', name: 'gap', file: { offset: 0x80000, size: 16 }, mem: null, perms: null, attrs: {} },
      { id: 'phdr:1', kind: 'segment', name: 'LOAD', file: { offset: 0x80010, size: MB - 0x80010 }, mem: { addr: '0x600000', size: '0x7fff0' }, perms: 'RW-', attrs: { type: 'LOAD' } },
    ], mappings: [], errors: [],
  }
  const out = layoutBands(m, 600)
  const gap = out.file.find((b) => b.id === 'gap:0')!
  expect(gap.h).toBeGreaterThanOrEqual(6)
  expect(out.file.find((b) => b.id === 'hdr')!.h).toBeGreaterThanOrEqual(6)
})

test('scale handles BigInt addresses above 2^53', () => {
  const m = clone(exampleModel)
  const high = (s: string) => '0x' + (BigInt(s) - 0x400000n + 0xffffffff81000000n).toString(16)
  for (const r of m.regions) if (r.mem) r.mem.addr = high(r.mem.addr)
  for (const mp of m.mappings) mp.mem.addr = high(mp.mem.addr)
  m.entry = high(m.entry!)
  expect(region(m, 'phdr:0').mem!.addr).toBe('0xffffffff81000000')
  const out = layoutBands(m, 600)
  for (const b of out.mem) expect(Number.isFinite(b.y) && Number.isFinite(b.h), b.id).toBe(true)
  const y = (id: string) => out.mem.find((b) => b.id === id)!.y
  expect(y('phdr:0')).toBeLessThan(y('shdr:1'))
  expect(y('shdr:1')).toBeLessThan(y('shdr:2'))
  expect(y('shdr:2')).toBeLessThan(y('zero:1'))
  expect(out.entry.memY).not.toBeNull()
  expect(Number.isFinite(out.entry.memY!)).toBe(true)
})

test('huge empty spans are compressed', () => {
  const m = clone(exampleModel)
  const GB = '0x40000000'
  region(m, 'zero:1').mem!.size = GB
  region(m, 'shdr:3').mem!.size = GB
  region(m, 'phdr:1').mem!.size = '0x' + (0x100n + 0x40000000n).toString(16)
  m.mappings[1].mem.size = region(m, 'phdr:1').mem!.size
  m.mappings[1].zero_fill = GB
  const out = layoutBands(m, 600)
  const zero = out.mem.find((b) => b.id === 'zero:1')!
  expect(zero.compressed).toBe(true)
  expect(out.mem.find((b) => b.id === 'shdr:1')!.compressed ?? false).toBe(false)
  for (const b of [...out.file, ...out.mem]) expect(b.y + b.h, b.id).toBeLessThanOrEqual(600 + 1e-6)
  // the code still gets a readable share of the column
  expect(out.mem.find((b) => b.id === 'shdr:1')!.h).toBeGreaterThan(24)
})

test('the viewer imports only react and files inside its own folder', () => {
  const dir = resolve(test.info().project.testDir, '..')
  const walk = (d: string): string[] =>
    readdirSync(d, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory() ? (e.name === 'tests' || e.name === 'node_modules' ? [] : walk(join(d, e.name))) : /\.(ts|tsx|css)$/.test(e.name) ? [join(d, e.name)] : [],
    )
  const files = walk(dir)
  expect(files.length).toBeGreaterThan(3)
  for (const f of files) {
    const src = readFileSync(f, 'utf8')
    const specs = [...src.matchAll(/(?:^|\s)(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]|(?:^|\s)import\s*['"]([^'"]+)['"]|@import\s+(?:url\()?['"]?([^'")\s;]+)/gm)].map(
      (x) => x[1] ?? x[2] ?? x[3],
    )
    for (const s of specs) {
      const inside = s.startsWith('.') && !relative(dir, resolve(f, '..', s)).startsWith('..' + sep) && relative(dir, resolve(f, '..', s)) !== '..'
      expect(s === 'react' || s === 'react/jsx-runtime' || inside, `${relative(dir, f)} imports ${s}`).toBe(true)
    }
  }
})

test('section labels print permissions as text', () => {
  expect(bandLabel(region(exampleModel, 'shdr:1'), 'file')).toBe('.text · R-X · 512 B')
  expect(bandLabel(region(exampleModel, 'shdr:2'), 'mem', true)).toBe('.data RW-')
  expect(bandLabel(region(exampleModel, 'shdr:4'), 'file')).toBe('.shstrtab · 48 B')
  const out = layoutBands(exampleModel, 600)
  expect(out.file.find((b) => b.id === 'shdr:1')!.label).toContain('R-X')
})

test('a compressed address hole carries its true size', () => {
  const out = layoutBands(exampleModel, 600)
  const holes = out.breaks.mem.filter((k) => k.hole)
  expect(holes).toHaveLength(1)
  expect(holes[0].size).toBe(0x602010n - 0x401200n)
  // a compressed span that a region covers is not a hole (its band carries the size)
  const m = clone(exampleModel)
  region(m, 'zero:1').mem!.size = '0x40000000'
  region(m, 'shdr:3').mem!.size = '0x40000000'
  region(m, 'phdr:1').mem!.size = '0x40000100'
  const big = layoutBands(m, 600).breaks.mem
  expect(big.some((k) => !k.hole && k.size === 0x40000000n)).toBe(true)
})

test('a header region with mem appears in the memory column', () => {
  const m = clone(exampleModel)
  region(m, 'hdr').mem = { addr: '0x400000', size: '0x40' }
  region(m, 'phdr_table').mem = { addr: '0x400040', size: '0xa8' }
  const out = layoutBands(m, 600)
  const hdr = out.mem.find((b) => b.id === 'hdr')!
  expect(hdr.lane).toBe('inner')
  expect(hdr.h).toBeGreaterThanOrEqual(6)
  expect(hdr.y).toBeLessThan(out.mem.find((b) => b.id === 'phdr_table')!.y)
})

test('ET_REL: sections all at address 0 stay within the slot cap, no entry marker', () => {
  const regions: Region[] = [{ id: 'hdr', kind: 'ehdr', name: 'ELF header', file: { offset: 0, size: 64 }, mem: null, perms: null, attrs: {} }]
  for (let i = 1; i <= 30; i++)
    regions.push({
      id: `shdr:${i}`, kind: 'section', name: `.s${i}`, file: { offset: 64 + i * 0x100, size: 0x40 + i },
      mem: { addr: '0x0', size: '0x' + (0x40 + i).toString(16) }, perms: i % 2 ? 'R-X' : 'RW-', attrs: {},
    })
  const m: LayoutModel = { schema: 'format-inspector/layout@1', format: 'elf', type: 'REL', file_size: 0x2000, entry: '0x0', entry_region: null, regions, mappings: [], errors: [] }
  const out = layoutBands(m, 600)
  expect(out.slots.mem.inner).toBeLessThanOrEqual(MAX_SLOTS)
  for (const b of out.mem) {
    expect(b.slot).toBeLessThan(MAX_SLOTS)
    expect(b.cluster).toBeLessThanOrEqual(MAX_SLOTS)
  }
  expect(drawn(out.mem).sort()).toEqual(regions.filter((r) => r.mem).map((r) => r.id).sort())
  expect(out.mem.some((b) => (b.folded?.length ?? 0) > 0)).toBe(true)
  // file column: sections do not overlap, each takes the whole lane
  expect(out.file.every((b) => b.cluster === 1)).toBe(true)
  expect(out.entry).toEqual({ fileY: null, memY: null })
})

test('20000 overlapping hostile regions: bounded slots, nothing lost, fast', () => {
  const regions: Region[] = []
  for (let i = 0; i < 20000; i++)
    regions.push({
      id: `shdr:${i}`, kind: 'section', name: '', file: { offset: 0x100 + (i % 7), size: 0x1000 - (i % 13) },
      mem: { addr: '0xffffffff81000000', size: '0x1000' }, perms: 'R-X', attrs: {},
    })
  const m: LayoutModel = { schema: 'format-inspector/layout@1', format: 'elf', file_size: 0x2000, regions, mappings: [], errors: [] }
  layoutBands(m, 600) // warm up the JIT
  const t0 = performance.now()
  const out = layoutBands(m, 600)
  const ms = performance.now() - t0
  expect(ms, `layoutBands took ${ms.toFixed(0)} ms`).toBeLessThan(200)
  for (const col of [out.file, out.mem]) {
    expect(col.length).toBeLessThanOrEqual(MAX_SLOTS * 8)
    expect(new Set(drawn(col)).size).toBe(20000)
    for (const b of col) expect(b.slot).toBeLessThan(MAX_SLOTS)
  }
})

test('entryDrawn depends only on the model, never on the drawing height or band size', () => {
  const outside = clone(exampleModel)
  outside.entry = '0x900000'
  for (const m of [exampleModel, outside]) {
    const want = entryDrawn(m)
    for (const h of [120, 380, 1000, 8000])
      for (const minBand of [8, 12, 14, 30]) {
        const e = layoutBands(m, h, { minBand }).entry
        expect(e.fileY !== null || e.memY !== null).toBe(want)
      }
  }
  expect(entryDrawn(exampleModel)).toBe(true)
  expect(entryDrawn(outside)).toBe(false)
})

/** Side by side, never overlapping: `n` 1-byte sections and `n` 1-byte LOADs, plus one big section (the crafted
 * header-table shape that once drew ~30k bands). */
function sideBySide(n: number): LayoutModel {
  const regions: Region[] = []
  for (let i = 0; i < n; i++) {
    regions.push({ id: `shdr:${i}`, kind: 'section', name: '', file: { offset: 0x1000 + i * 2, size: 1 }, mem: { addr: '0x' + (0x400000 + i * 2).toString(16), size: '0x1' }, perms: 'R-X', attrs: {} })
    regions.push({ id: `phdr:${i}`, kind: 'segment', name: 'LOAD', file: { offset: 0x1000 + n * 2 + i * 2, size: 1 }, mem: { addr: '0x' + (0x10000000 + i * 0x2000).toString(16), size: '0x2' }, perms: 'RWX', attrs: { type: 'LOAD' } })
  }
  const end = 0x1000 + n * 4
  regions.push({ id: 'shdr:big', kind: 'section', name: '.big', file: { offset: end, size: 0x100000 }, mem: null, perms: null, attrs: {} })
  return { schema: 'format-inspector/layout@1', format: 'elf', file_size: end + 0x100000, regions, mappings: [], errors: [] }
}

test('above the band budget, tiny adjacent bands are grouped: every region kept, big bands never grouped', () => {
  const m = sideBySide(9000)
  const out = layoutBands(m, 8000, { minBand: 14, maxBands: BAND_BUDGET })
  for (const col of [out.file, out.mem]) {
    expect(col.length).toBeLessThanOrEqual(BAND_BUDGET)
    expect(col.some((b) => b.members)).toBe(true)
    for (const b of col) if (b.members) {
      expect(b.id).toMatch(/^group:(file|mem):\d+$/)
      expect(b.label).toBe(`${b.members.length} regions`)
      expect(b.members.length).toBeGreaterThan(1)
    }
  }
  expect(new Set(drawn(out.file)).size).toBe(9000 * 2 + 1)
  expect(new Set(drawn(out.mem)).size).toBe(9000 * 2)
  const big = out.file.find((b) => b.id === 'shdr:big')
  expect(big && !big.members).toBeTruthy()
  // under the budget nothing is grouped
  const small = layoutBands(exampleModel, 600, { maxBands: BAND_BUDGET })
  expect([...small.file, ...small.mem].some((b) => b.members)).toBe(false)
})

test('drawnRegions: a region with neither file bytes nor a readable memory range has no band', () => {
  const m = clone(exampleModel)
  m.regions.push({ id: 'shdr:0', kind: 'section', name: '', file: null, mem: null, perms: null, attrs: { type: 'NULL' } })
  m.regions.push({ id: 'shdr:99', kind: 'section', name: '.odd', file: null, mem: { addr: 'nonsense', size: '0x10' }, perms: null, attrs: {} })
  const ids = drawnRegions(m)
  const out = layoutBands(m, 600)
  expect(ids).toEqual(new Set([...drawn(out.file), ...drawn(out.mem)]))
  expect(ids.has('shdr:0')).toBe(false)
  expect(ids.has('shdr:99')).toBe(false)
  expect(ids.has('phdr:0')).toBe(true)
})

test('entryDrawn agrees with layoutBands for entries in, between and outside the regions', () => {
  const pts = ['0x0', '0x1', '0x3fffff', '0x400000', '0x400100', '0x410300', '0x420333', '0x600000', '0x900000', '0xffffffffffffffff', 'junk']
  const noMem = clone(exampleModel)
  for (const r of noMem.regions) r.mem = null
  const noMap = clone(exampleModel)
  noMap.mappings = []
  for (const base of [exampleModel, noMem, noMap])
    for (const e of [...pts, ...base.regions.flatMap((r) => (r.mem ? [r.mem.addr] : []))]) {
      const m = clone(base)
      m.entry = e
      const at = layoutBands(m, 600).entry
      expect(entryDrawn(m), `entry ${e}`).toBe(at.fileY !== null || at.memY !== null)
    }
})

test('fileExtent reads an off-schema offset or size without throwing', () => {
  const r = (offset: number, size: number): Region => ({ id: 'x', kind: 'gap', name: '', file: { offset, size }, mem: null, perms: null, attrs: {} })
  expect(fileExtent(r(16, 8))).toEqual([16n, 24n])
  expect(fileExtent(r(1.5, 2.9))).toEqual([1n, 3n])
  expect(fileExtent(r(Number.NaN, Infinity))).toEqual([0n, 0n])
  expect(fileExtent(r(-4, 8))).toEqual([0n, 8n])
  expect(fileExtent({ ...r(0, 0), file: null })).toBeNull()
})

test('a column whose spans cannot fit at the minimum height says it is not to scale', () => {
  expect(layoutBands(exampleModel, 600, { minBand: 14 }).toScale).toEqual({ file: true, mem: true })
  const out = layoutBands(hostileModel() as LayoutModel, 8000, { minBand: 14, maxBands: BAND_BUDGET })
  expect(out.toScale?.file).toBe(false)
})
