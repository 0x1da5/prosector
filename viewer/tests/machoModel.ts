// Hand-built `format-inspector/layout@3` models of a Mach-O file and of a universal file, in the shape the reader
// writes, for the viewer's own specs (the real-page specs read real files: report/tests/macho.ts). A thin executable:
// __PAGEZERO (memory only), __TEXT (the header, the load commands, __text, __cstring), __DATA (a zero-fill tail and
// __bss), __LINKEDIT (symbol table, string table, export trie, code signature). A universal file: the fat header, the
// arch table, padding and one `slice` per member, each member's model nested with offsets from its own first byte.
import type { LayoutModel3, Mapping, Region3, Slice3 } from '../model'

const hx = (n: number) => '0x' + n.toString(16)
const BASE = 0x100000000

/** The size of a thin model's file (every member of the universal fixture has this size). */
export const THIN_SIZE = 0x5800
/** Where the thin model's __text and __cstring start (file offsets from the member's first byte). */
export const TEXT_OFF = 0x3f00
export const CSTRING_OFF = 0x3f80

const CPU: Record<string, string> = { arm64: '0x100000c', x86_64: '0x1000007', arm64e: '0x100000c' }

function segment(i: number, name: string, file: [number, number] | null, mem: [number, number], init: number, max: number): Region3 {
  return {
    id: `seg:${i}`,
    kind: 'segment',
    name,
    file: file && file[1] ? { offset: file[0], size: file[1] } : null,
    mem: { addr: hx(mem[0]), size: hx(mem[1]) },
    perms: `${init & 1 ? 'R' : '-'}${init & 2 ? 'W' : '-'}${init & 4 ? 'X' : '-'}`,
    attrs: {
      maxprot: hx(max), initprot: hx(init), flags: '0x0', index: i, vmaddr: hx(mem[0]), vmsize: hx(mem[1]),
      fileoff: hx(file?.[0] ?? 0), filesize: hx(file?.[1] ?? 0),
    },
  }
}

function section(seg: number, j: number, name: string, file: [number, number] | null, addr: number, size: number, type: string, attributes: string[], perms: string): Region3 {
  return {
    id: `sect:${seg}.${j}`, kind: 'section', name, file: file ? { offset: file[0], size: file[1] } : null,
    mem: { addr: hx(addr), size: hx(size) }, perms, attrs: { type, attributes, align: '0x4' },
  }
}

/** A thin Mach-O executable. `machine_name` names the CPU (and picks its cputype); `hostile` replaces a segment name,
 * a section name, a library and an export name (markup, a direction override). */
export function machoModel({ machine_name = 'arm64', hostile = '' } = {}): LayoutModel3 {
  const text = hostile ? `__TEXT,${hostile}` : '__TEXT,__text'
  const regions: Region3[] = [
    { id: 'mach_header', kind: 'mach_header', name: 'Mach-O header', file: { offset: 0, size: 0x20 }, mem: { addr: hx(BASE), size: '0x20' }, perms: null, attrs: { mem_via: 'seg:1' } },
    { id: 'load_commands', kind: 'load_commands', name: 'load commands', file: { offset: 0x20, size: 0x4e0 }, mem: { addr: hx(BASE + 0x20), size: '0x4e0' }, perms: null, attrs: { ncmds: 16, sizeofcmds: '0x4e0', mem_via: 'seg:1' } },
    segment(0, '__PAGEZERO', null, [0, BASE], 0, 0),
    segment(1, '__TEXT', [0, 0x4000], [BASE, 0x4000], 5, 5),
    section(1, 0, text, [TEXT_OFF, 0x80], BASE + TEXT_OFF, 0x80, 'S_REGULAR', ['S_ATTR_PURE_INSTRUCTIONS', 'S_ATTR_SOME_INSTRUCTIONS'], 'R-X'),
    section(1, 1, '__TEXT,__cstring', [CSTRING_OFF, 0x40], BASE + CSTRING_OFF, 0x40, 'S_CSTRING_LITERALS', [], 'R--'),
    segment(2, hostile || '__DATA', [0x4000, 0x1000], [BASE + 0x4000, 0x2000], 3, 3),
    section(2, 0, '__DATA,__data', [0x4000, 0x100], BASE + 0x4000, 0x100, 'S_REGULAR', [], 'RW-'),
    section(2, 1, '__DATA,__bss', null, BASE + 0x5000, 0x800, 'S_ZEROFILL', [], 'RW-'),
    { id: 'zero:2', kind: 'zero_fill', name: 'zero-fill', file: null, mem: { addr: hx(BASE + 0x5000), size: '0x1000' }, perms: null, attrs: { segment: 'seg:2' } },
    segment(3, '__LINKEDIT', [0x5000, 0x800], [BASE + 0x6000, 0x800], 1, 1),
    { id: 'le:symtab', kind: 'linkedit_data', name: 'symbol table', file: { offset: 0x5000, size: 0x100 }, mem: { addr: hx(BASE + 0x6000), size: '0x100' }, perms: null, attrs: { mem_via: 'seg:3' } },
    { id: 'le:strtab', kind: 'linkedit_data', name: 'string table', file: { offset: 0x5100, size: 0x80 }, mem: { addr: hx(BASE + 0x6100), size: '0x80' }, perms: null, attrs: { mem_via: 'seg:3' } },
    { id: 'le:export_trie', kind: 'linkedit_data', name: 'export trie', file: { offset: 0x5180, size: 0x40 }, mem: { addr: hx(BASE + 0x6180), size: '0x40' }, perms: null, attrs: { mem_via: 'seg:3' } },
    { id: 'le:code_signature', kind: 'linkedit_data', name: 'code signature', file: { offset: 0x5400, size: 0x400 }, mem: { addr: hx(BASE + 0x6400), size: '0x400' }, perms: null, attrs: { mem_via: 'seg:3' } },
  ]
  const mapped = (id: string, zero = 0): Mapping => {
    const r = regions.find((x) => x.id === id)!
    return { segment: id, file: r.file!, mem: { addr: r.mem!.addr, size: hx(r.file!.size) }, zero_fill: hx(zero) }
  }
  return {
    schema: 'format-inspector/layout@3',
    parser: { name: 'format-inspector', version: '0.5.0' },
    format: 'macho', class: 'MACHO64', endian: 'little', type: 'EXECUTE', machine: CPU[machine_name] ?? '0x0', machine_name,
    file_size: THIN_SIZE, entry: hx(BASE + TEXT_OFF), entry_region: 'sect:1.0',
    regions,
    mappings: [mapped('seg:1'), mapped('seg:2', 0x1000), mapped('seg:3')],
    limits: [], errors: [],
    imports: [
      { dll: hostile ? `/usr/lib/${hostile}.dylib` : '/usr/lib/libSystem.B.dylib', kind: 'import', iat: null, entries: [{ name: '_printf', ordinal: null, hint: null, weak: false }, { name: '_exit', ordinal: null, hint: null, weak: false }] },
      { dll: '/usr/lib/libmaybe.dylib', kind: 'weak', iat: null, entries: [{ name: '_maybe', ordinal: null, hint: null, weak: true }] },
      { dll: '(dynamic lookup)', kind: 'import', iat: null, entries: [{ name: '_late', ordinal: null, hint: null, weak: false }] },
    ],
    exports: [
      { ordinal: null, name: '__mh_execute_header', rva: '0x0', forwarder: null, resolver: null, kind: 'regular' },
      { ordinal: null, name: hostile ? `_${hostile}` : '_main', rva: hx(TEXT_OFF), forwarder: null, resolver: null, kind: 'regular' },
      { ordinal: null, name: '_tlv', rva: '0x4010', forwarder: null, resolver: null, kind: 'thread_local' },
      { ordinal: null, name: '_other', rva: '0x0', forwarder: '1:_elsewhere', resolver: null, kind: 'regular' },
      { ordinal: null, name: '_picked', rva: hx(TEXT_OFF + 0x40), forwarder: null, resolver: hx(TEXT_OFF + 0x60), kind: 'regular' },
    ],
    macho: { filetype: 'EXECUTE', flags: ['NOUNDEFS', 'DYLDLINK', 'TWOLEVEL', 'PIE'], cputype: CPU[machine_name] ?? '0x0', cpusubtype: '0x0', header_addr: hx(BASE), entry_command: 'LC_MAIN', entry_found: true },
  }
}

/** Where the universal fixture's members start (aligned to 2^14). */
export const SLICE_AT = (i: number) => 0x4000 + i * 0x8000

/** A universal file whose members are `members` (a machine name each, or null for a member that is not read). */
export function universalModel({ members = ['x86_64', 'arm64'] as (string | null)[], hostile = '' } = {}): LayoutModel3 {
  const n = members.length
  const regions: Region3[] = [
    { id: 'fat_header', kind: 'fat_header', name: 'fat header', file: { offset: 0, size: 8 }, mem: null, perms: null, attrs: { nfat_arch: n } },
    { id: 'fat_arch_table', kind: 'fat_arch_table', name: 'arch table', file: { offset: 8, size: 20 * n }, mem: null, perms: null, attrs: {} },
  ]
  const slices: Slice3[] = []
  let end = 8 + 20 * n
  members.forEach((m, i) => {
    const offset = SLICE_AT(i)
    regions.push({ id: `fat_padding:${i}`, kind: 'fat_padding', name: 'padding', file: { offset: end, size: offset - end }, mem: null, perms: null, attrs: {} })
    regions.push({ id: `slice:${i}`, kind: 'slice', name: m ?? 'slice', file: { offset, size: THIN_SIZE }, mem: null, perms: null, attrs: { index: i, align: 14 } })
    const layout = m === null ? null : machoModel({ machine_name: m, hostile: i === 0 ? hostile : '' })
    slices.push({
      index: i, cputype: layout?.macho?.cputype ?? '0x12', cpusubtype: '0x0', offset, size: THIN_SIZE, align: 14, layout,
      reason: layout ? null : hostile ? `no Mach-O header ${hostile}` : 'no Mach-O header at this member\u2019s first byte',
    })
    end = offset + THIN_SIZE
  })
  return {
    schema: 'format-inspector/layout@3',
    parser: { name: 'format-inspector', version: '0.5.0' },
    format: 'macho-fat', class: 'FAT32', endian: 'big', file_size: end,
    regions, mappings: [], limits: [], errors: [], slices,
  }
}
