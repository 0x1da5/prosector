import type { LayoutModel } from './model'

// A hand-written example model: a small static ELF64 executable with two LOAD segments (R-X, and RW- whose memory
// size exceeds its file size), .text/.data/.bss/.shstrtab, a PT_NOTE, a gap between the segments, page slack
// around both LOADs and 32 bytes after the last covered byte (overlay). Used by the tests and for looking at the map; no real file.
export const exampleModel: LayoutModel = {
  schema: 'format-inspector/layout@1',
  parser: { name: 'format-inspector', version: '0.1.0' },
  format: 'elf',
  class: 'ELF64',
  endian: 'little',
  type: 'EXEC',
  machine: '0x3e',
  machine_name: 'x86-64',
  file_size: 0x22a0,
  entry: '0x401000',
  entry_region: 'shdr:1',
  page_size: 4096,
  regions: [
    { id: 'hdr', kind: 'ehdr', name: 'ELF header', file: { offset: 0, size: 0x40 }, mem: null, perms: null, attrs: {} },
    {
      id: 'phdr:0', kind: 'segment', name: 'LOAD', file: { offset: 0, size: 0x1200 },
      mem: { addr: '0x400000', size: '0x1200' }, perms: 'R-X', attrs: { type: 'LOAD', p_align: '0x1000' },
    },
    { id: 'phdr_table', kind: 'phdr_table', name: 'program headers', file: { offset: 0x40, size: 0xa8 }, mem: null, perms: null, attrs: {} },
    {
      id: 'phdr:2', kind: 'segment', name: 'NOTE', file: { offset: 0xe8, size: 0x20 },
      mem: { addr: '0x4000e8', size: '0x20' }, perms: 'R--', attrs: { type: 'NOTE', p_align: '0x4' },
    },
    {
      id: 'shdr:1', kind: 'section', name: '.text', file: { offset: 0x1000, size: 0x200 },
      mem: { addr: '0x401000', size: '0x200' }, perms: 'R-X', attrs: { sh_type: 'PROGBITS', sh_flags: '0x6' },
    },
    { id: 'gap:0', kind: 'gap', name: 'gap', file: { offset: 0x1200, size: 0xe10 }, mem: null, perms: null, attrs: {} },
    { id: 'slack:0:tail', kind: 'page_slack', name: 'page slack', file: { offset: 0x1200, size: 0xe00 }, mem: null, perms: null, attrs: {} },
    { id: 'slack:1:head', kind: 'page_slack', name: 'page slack', file: { offset: 0x2000, size: 0x10 }, mem: null, perms: null, attrs: {} },
    {
      id: 'phdr:1', kind: 'segment', name: 'LOAD', file: { offset: 0x2010, size: 0x100 },
      mem: { addr: '0x602010', size: '0x1100' }, perms: 'RW-', attrs: { type: 'LOAD', p_align: '0x1000' },
    },
    {
      id: 'shdr:2', kind: 'section', name: '.data', file: { offset: 0x2010, size: 0x100 },
      mem: { addr: '0x602010', size: '0x100' }, perms: 'RW-', attrs: { sh_type: 'PROGBITS', sh_flags: '0x3' },
    },
    { id: 'shdr:4', kind: 'section', name: '.shstrtab', file: { offset: 0x2110, size: 0x30 }, mem: null, perms: null, attrs: { sh_type: 'STRTAB', sh_flags: '0x0' } },
    { id: 'slack:1:tail', kind: 'page_slack', name: 'page slack', file: { offset: 0x2110, size: 0x190 }, mem: null, perms: null, attrs: {} },
    { id: 'shdr_table', kind: 'shdr_table', name: 'section headers', file: { offset: 0x2140, size: 0x140 }, mem: null, perms: null, attrs: {} },
    { id: 'range:overlay', kind: 'overlay', name: 'overlay', file: { offset: 0x2280, size: 0x20 }, mem: null, perms: null, attrs: {} },
    {
      id: 'shdr:3', kind: 'section', name: '.bss', file: null,
      mem: { addr: '0x602110', size: '0x1000' }, perms: 'RW-', attrs: { sh_type: 'NOBITS', sh_flags: '0x3' },
    },
    { id: 'zero:1', kind: 'zero_fill', name: 'zero-fill', file: null, mem: { addr: '0x602110', size: '0x1000' }, perms: 'RW-', attrs: {} },
    { id: 'shdr:0', kind: 'section', name: '', file: null, mem: null, perms: null, attrs: { sh_type: 'NULL', sh_flags: '0x0' } },
  ],
  mappings: [
    { segment: 'phdr:0', file: { offset: 0, size: 0x1200 }, mem: { addr: '0x400000', size: '0x1200' }, zero_fill: '0x0' },
    { segment: 'phdr:1', file: { offset: 0x2010, size: 0x100 }, mem: { addr: '0x602010', size: '0x1100' }, zero_fill: '0x1000' },
  ],
  limits: [],
  errors: [],
}
