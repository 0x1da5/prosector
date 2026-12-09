// Types mirroring the content reader's two models, `content-reader/hashes@1` and `content-reader/strings@1`
// (../tools/content-reader/schema/{hashes,strings}-1.schema.json; the prosector's tests/test_content_plug.py holds them
// equal). Facts only: digests are lower-case hex; a string's `value` is printable ASCII, clipped to 4096 characters
// (`chars` and `bytes` keep its true size).

export type ContentParser = { name: string; version: string }

/** A cap that bit: `total` is null where the reader stopped before counting. */
export type ContentLimit = { what: 'strings' | 'value' | 'time'; shown: number; total: number | null }

export type HashesData = {
  schema: string
  parser: ContentParser
  file_size: number
  md5: string
  sha1: string
  sha256: string
  errors: string[]
  limits: ContentLimit[]
}

export type StringEncoding = 'ascii' | 'utf-16le'

export type StringItem = {
  offset: number
  encoding: StringEncoding
  chars: number
  bytes: number
  value: string
}

export type StringsData = {
  schema: string
  parser: ContentParser
  file_size: number
  min_length: number
  encodings: StringEncoding[]
  strings: StringItem[]
  errors: string[]
  limits: ContentLimit[]
}
