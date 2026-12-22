/** The "fields" list of a region's detail: its attrs, less `own`, the ones it shows on lines of their own. */
export function detailFields(attrs: Record<string, unknown>, own: readonly string[]): [string, unknown][] {
  return Object.entries(attrs).filter(([k]) => !own.includes(k))
}

/** A PE section's own lines: its Characteristics (the value and the names) and its virtual size. */
export const PE_OWN = ['characteristic_names', 'characteristics', 'virtual_size'] as const
/** A Mach-O segment's own line: its protections. */
export const MACHO_SEGMENT_OWN = ['maxprot', 'initprot'] as const
/** A Mach-O section's own lines: its type and its attributes, by name. */
export const MACHO_SECTION_OWN = ['type', 'attributes'] as const
