// A synthetic layout model with the shape format-inspector returns for a crafted ELF (65534 sections, 65534 LOADs).
// Generated here, never read from a real file.

const hx = (n: number) => '0x' + n.toString(16)

/** The shape the package returns for that crafted ELF: 1-byte sections and LOADs side by side, each LOAD with its
 * zero-fill and page slack, gaps between the sections, and the package's own limits. */
export function hostileModel() {
  const regions: Record<string, unknown>[] = [
    { id: 'hdr', kind: 'ehdr', name: 'ELF header', file: { offset: 0, size: 64 }, mem: null, perms: null, attrs: {} },
    { id: 'shdr_table', kind: 'shdr_table', name: 'Section header table', file: { offset: 64, size: 4194176 }, mem: null, perms: null, attrs: {} },
    { id: 'phdr_table', kind: 'phdr_table', name: 'Program header table', file: { offset: 4194240, size: 3669904 }, mem: null, perms: null, attrs: {} },
  ]
  const mappings: Record<string, unknown>[] = []
  const secBase = 7864144
  for (let i = 0; i < 7000; i++) {
    regions.push({ id: `shdr:${i}`, kind: 'section', name: '', file: { offset: secBase + i * 2, size: 1 }, mem: { addr: hx(0x400000 + i * 2), size: '0x1' }, perms: 'R-X', attrs: { index: i, type: 'PROGBITS' } })
    if (i < 500) regions.push({ id: `gap:${i}`, kind: 'gap', name: 'gap', file: { offset: secBase + i * 2 + 1, size: 1 }, mem: null, perms: null, attrs: {} })
  }
  const segBase = 7995212
  for (let i = 0; i < 3000; i++) {
    const addr = 0x10000000 + i * 0x2000 + i
    regions.push({ id: `phdr:${i}`, kind: 'segment', name: 'LOAD', file: { offset: segBase + i * 2, size: 1 }, mem: { addr: hx(addr), size: '0x2' }, perms: 'RWX', attrs: { index: i, type: 'LOAD', flags: '0x7' } })
    regions.push({ id: `zero:${i}`, kind: 'zero_fill', name: 'zero fill', file: null, mem: { addr: hx(addr + 1), size: '0x1' }, perms: 'RWX', attrs: { segment: `phdr:${i}` } })
    regions.push({ id: `slack:${i}:head`, kind: 'page_slack', name: 'page slack (head)', file: { offset: 7991296, size: 3916 + i * 2 }, mem: { addr: hx(addr - 3916 - i * 2), size: hx(3916 + i * 2) }, perms: null, attrs: { segment: `phdr:${i}` } })
    regions.push({ id: `slack:${i}:tail`, kind: 'page_slack', name: 'page slack (tail)', file: { offset: segBase + i * 2 + 1, size: 100 }, mem: { addr: hx(addr + 2), size: hx(100) }, perms: null, attrs: { segment: `phdr:${i}` } })
    mappings.push({ segment: `phdr:${i}`, file: { offset: segBase + i * 2, size: 1 }, mem: { addr: hx(addr), size: '0x2' }, zero_fill: '0x1' })
  }
  regions.push({ id: 'range:overlay', kind: 'overlay', name: 'overlay', file: { offset: 8126279, size: 65537 }, mem: null, perms: null, attrs: {} })
  return {
    schema: 'format-inspector/layout@1', parser: { name: 'format-inspector', version: '0.1.0' }, format: 'elf', class: 'ELF64',
    endian: 'little', type: 'EXEC', machine: '0x3e', file_size: 8191816, entry: '0x400000', entry_region: 'shdr:0', page_size: 4096,
    regions, mappings, errors: [],
    limits: [
      { what: 'segments', shown: 3000, total: 65534 },
      { what: 'sections', shown: 7000, total: 65534 },
      { what: 'gaps', shown: 500, total: 131067 },
    ],
  }
}
