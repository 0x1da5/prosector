// A hand-built `format-inspector/layout@2` model of a small PE32+ file, in the shape the reader writes (the page
// tests check the real reader's output): headers mapped at ImageBase, .text and .data, the import and export
// directories inside .data, a certificate (file only) and an overlay. `dense`: thousands of sections and exports.
import type { LayoutModel2, Region2 } from '../model'

const hx = (n: number) => '0x' + n.toString(16)
const BASE = 0x140000000

function section(i: number, name: string, ptr: number, va: number, size: number, chars: number, names: string[], perms: string): Region2 {
  return {
    id: `sec:${i}`, kind: 'segment', name, file: { offset: ptr, size }, mem: { addr: hx(BASE + va), size: hx(size - 0x10) }, perms,
    attrs: { characteristics: hx(chars), characteristic_names: names, virtual_size: hx(size - 0x10), index: i, virtual_address: hx(va), size_of_raw_data: hx(size), pointer_to_raw_data: hx(ptr) },
  }
}

export function peModel({ dense = false, hostile = '' } = {}): LayoutModel2 {
  const nsec = dense ? 3000 : 2
  const tableEnd = 0x188 + 40 * nsec
  const soh = Math.ceil(tableEnd / 0x200) * 0x200
  const regions: Region2[] = [
    { id: 'dos_header', kind: 'dos_header', name: 'MS-DOS header', file: { offset: 0, size: 0x40 }, mem: { addr: hx(BASE), size: '0x40' }, perms: null, attrs: { e_lfanew: '0x80', mem_via: 'headers' } },
    { id: 'headers', kind: 'segment', name: 'headers', file: { offset: 0, size: soh }, mem: { addr: hx(BASE), size: hx(soh) }, perms: null, attrs: { size_of_headers: hx(soh) } },
    { id: 'dos_stub', kind: 'dos_stub', name: 'MS-DOS stub', file: { offset: 0x40, size: 0x40 }, mem: { addr: hx(BASE + 0x40), size: '0x40' }, perms: null, attrs: { mem_via: 'headers' } },
    { id: 'pe_header', kind: 'pe_header', name: 'PE header', file: { offset: 0x80, size: 0x108 }, mem: { addr: hx(BASE + 0x80), size: '0x108' }, perms: null, attrs: { machine: '0x8664', mem_via: 'headers' } },
    { id: 'section_table', kind: 'section_table', name: 'Section table', file: { offset: 0x188, size: 40 * nsec }, mem: { addr: hx(BASE + 0x188), size: hx(40 * nsec) }, perms: null, attrs: { mem_via: 'headers' } },
  ]
  const mappings = [{ segment: 'headers', file: { offset: 0, size: soh }, mem: { addr: hx(BASE), size: hx(soh) }, zero_fill: '0x0' }]
  let ptr = soh
  for (let i = 0; i < nsec; i++) {
    const code = i === 0
    const name = hostile && i === 0 ? hostile : code ? '.text' : nsec > 2 ? `.s${i}` : '.data'
    const r = code
      ? section(i, name, ptr, 0x1000, 0x200, 0x60000020, ['CNT_CODE', 'MEM_EXECUTE', 'MEM_READ'], 'R-X')
      : section(i, name, ptr, 0x1000 * (i + 1), 0x200, 0xc0000040, ['CNT_INITIALIZED_DATA', 'MEM_READ', 'MEM_WRITE'], 'RW-')
    regions.push(r)
    mappings.push({ segment: r.id, file: r.file!, mem: r.mem!, zero_fill: '0x0' })
    ptr += 0x200
  }
  const data = regions.find((r) => r.id === 'sec:1')!
  regions.push(
    { id: 'dir:import', kind: 'data_dir', name: 'import', file: { offset: data.file!.offset, size: 0x28 }, mem: { addr: data.mem!.addr, size: '0x28' }, perms: null, attrs: { index: 1, mem_via: 'sec:1' } },
    { id: 'dir:export', kind: 'data_dir', name: 'export', file: { offset: data.file!.offset + 0x40, size: 0x60 }, mem: { addr: hx(BASE + 0x2040), size: '0x60' }, perms: null, attrs: { index: 0, mem_via: 'sec:1' } },
    { id: 'dir:certificate', kind: 'data_dir', name: 'certificate', file: { offset: ptr, size: 0x20 }, mem: null, perms: null, attrs: { index: 4 } },
    { id: 'range:overlay', kind: 'overlay', name: 'overlay', file: { offset: ptr + 0x20, size: 0x40 }, mem: null, perms: null, attrs: {} },
  )
  const nexp = dense ? 20_000 : 3
  const exports = Array.from({ length: nexp }, (_, i) => ({
    ordinal: i + 1,
    name: i === 2 ? null : hostile && i === 0 ? hostile : `fn_${i}`,
    rva: hx(0x1000 + i),
    forwarder: i === 1 ? 'OTHER.fn_one' : null,
  }))
  return {
    schema: 'format-inspector/layout@2',
    parser: { name: 'format-inspector', version: '0.4.0' },
    format: 'pe', class: 'PE32+', endian: 'little', type: 'DLL', machine: '0x8664', machine_name: 'AMD64',
    file_size: ptr + 0x60, entry: hx(BASE + 0x1000), entry_region: 'sec:0', page_size: 0x1000,
    regions, mappings, limits: [], errors: [],
    imports: [
      { dll: hostile || 'KERNEL32.dll', kind: 'import', iat: hx(BASE + 0x2010), entries: [{ name: 'ExitProcess', ordinal: null, hint: 0 }, { name: null, ordinal: 7, hint: null }] },
      { dll: 'late.dll', kind: 'delay', iat: hx(BASE + 0x2030), entries: [{ name: 'g', ordinal: null, hint: 3 }] },
    ],
    exports,
    pe: { image_base: hx(BASE), section_alignment: 0x1000, file_alignment: 0x200, subsystem: 'WINDOWS_GUI', dll: true, size_of_image: hx(0x1000 * (nsec + 1)), size_of_headers: soh },
  }
}
