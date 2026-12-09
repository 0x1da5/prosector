import { expect, test } from '@playwright/test'
import { exampleModel } from '../../example'
import type { LayoutModel } from '../../model'
import { entryOffset, pickMark, regionsOf } from '../../views/strip/useStripModel'

// The strip's model (pure parts): the layout's sections and segments, the entry through its mapping, the picked place.

test('regionsOf: sections and segments with file bytes, segments named by their id', () => {
  const r = regionsOf(exampleModel)
  expect(r.filter((x) => x.kind === 'section').map((x) => x.name)).toEqual(['.text', '.data', '.shstrtab'])
  expect(r.filter((x) => x.kind === 'segment').map((x) => x.name)).toEqual(['LOAD #0', 'NOTE #2', 'LOAD #1'])
  expect(regionsOf(null)).toEqual([])
})

test('entryOffset: the entry address through the mapping holding it; none outside every mapping', () => {
  expect(entryOffset(exampleModel)).toBe(0x1000)
  const off: LayoutModel = { ...exampleModel, entry: '0x900000' }
  expect(entryOffset(off)).toBeNull()
  expect(entryOffset({ ...exampleModel, entry: 'junk' })).toBeNull()
  // an address past 2^53 is compared exactly
  const huge: LayoutModel = { ...exampleModel, entry: '0xffffffffffff1010', mappings: [{ ...exampleModel.mappings[0], mem: { addr: '0xffffffffffff1000', size: '0x100' }, file: { offset: 0x40, size: 0x100 } }] }
  expect(entryOffset(huge)).toBe(0x50)
})

test('pickMark: clamped into the file; none past the end', () => {
  expect(pickMark(undefined, undefined, 100)).toBeNull()
  expect(pickMark(100, 1, 100)).toBeNull()
  expect(pickMark(10, undefined, 100)).toMatchObject({ kind: 'pick', off: 10, end: 11, label: 'picked 0xa' })
  expect(pickMark(90, 50, 100)).toMatchObject({ off: 90, end: 100, label: 'picked 0x5a–0x63 (10 bytes)' })
})
