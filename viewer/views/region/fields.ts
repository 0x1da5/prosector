/** The "fields" list of a region's detail: its attrs, less what has its own line. A PE section shows its
 * Characteristics (the value and the names) and its virtual size on lines of their own. */
export function detailFields(attrs: Record<string, unknown>, pe: boolean): [string, unknown][] {
  const own = pe ? ['characteristic_names', 'characteristics', 'virtual_size'] : []
  return Object.entries(attrs).filter(([k]) => !own.includes(k))
}
