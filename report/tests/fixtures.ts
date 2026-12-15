// Fixture data for the views (views.spec.ts, host.tsx), built in code: no file is committed.
import type { HashesData, StringItem, StringsData } from '../../viewer/content'
import type { HexSource } from '../../viewer/kit'

export const HEX_SIZE = 10 * 1024

/** 10 KiB: `7f 45 4c 46`, then each byte its offset's low 8 bits. */
export function fixtureBytes(): Uint8Array {
  const b = new Uint8Array(HEX_SIZE)
  for (let i = 0; i < b.length; i++) b[i] = i & 0xff
  b.set([0x7f, 0x45, 0x4c, 0x46])
  return b
}

/** A source over bytes held in memory (the saved page's own kind of source). */
export function memorySource(bytes: Uint8Array, id = 'fixture'): HexSource {
  return { id, read: (offset, length) => Promise.resolve(bytes.slice(offset, offset + length)) }
}

export const STRINGS_N = 450
export const LONG_CHARS = 5000
/** String i sits at 0x100 + 16 i (so 240..271 fall in the example model's .text, 0x1000-0x1200). Every tenth holds
 * "abc", every tenth + 5 "ABC"; every third is UTF-16LE; string 7 is markup, string 9 a clipped 5,000-char run. */
export function fixtureStrings(): StringsData {
  const strings: StringItem[] = []
  for (let i = 0; i < STRINGS_N; i++) {
    const value = i === 7 ? '<b>bold</b>' : i === 9 ? 'x'.repeat(4096) : i % 10 === 0 ? `abc-${i}` : i % 10 === 5 ? `ABC-${i}` : `str-${i}`
    const encoding = i % 3 === 0 ? 'utf-16le' : 'ascii'
    const chars = i === 9 ? LONG_CHARS : value.length
    strings.push({ offset: 0x100 + 16 * i, encoding, chars, bytes: chars * (encoding === 'ascii' ? 1 : 2), value })
  }
  return {
    schema: 'content-reader/strings@1',
    parser: { name: 'content-reader', version: '0.3.0' },
    file_size: 0x22a0,
    min_length: 4,
    encodings: ['ascii', 'utf-16le'],
    strings,
    errors: [],
    limits: [{ what: 'value', shown: 4096, total: LONG_CHARS }],
  }
}

export const fixtureHashes: HashesData = {
  schema: 'content-reader/hashes@1',
  parser: { name: 'content-reader', version: '0.3.0' },
  file_size: HEX_SIZE,
  md5: '0123456789abcdef0123456789abcdef',
  sha1: '0123456789abcdef0123456789abcdef01234567',
  sha256: 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
  errors: [],
  limits: [],
}
