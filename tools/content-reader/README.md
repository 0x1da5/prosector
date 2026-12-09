# content-reader

Stdlib-only facts about a file's bytes that do not depend on its format: digests and printable strings. Facts only; it
never executes or loads its input, and a cap that bites is recorded in `limits[]`.

## Use

```
python -m content_reader hashes <path>                        # content-reader/hashes@1 as JSON (sorted keys)
python -m content_reader strings <path> [--time-budget S]     # content-reader/strings@1 as JSON
```

Exit 2, with a message on stderr, when the path cannot be read or is not a regular file (a directory, a FIFO, a
device); the name in the message is escaped. `content-reader` is also installed as a command of that name.

```python
from content_reader import hashes, read_file, strings

data = read_file("a.out")
digests = hashes(data)  # content-reader/hashes@1, a dict
found = strings(data, time_s=5.0)  # content-reader/strings@1, a dict
```

## The models (`schema/hashes-1.schema.json`, `schema/strings-1.schema.json`)

`hashes@1`: `file_size`, `md5`, `sha1`, `sha256` (lower-case hex), `errors[]`, `limits[]`.

`strings@1`: runs of printable ASCII (`[\x20-\x7e]`) and the same set as UTF-16LE (`char, 0x00` pairs), at least
`min_length` (4) characters, at any alignment, sorted by `(offset, encoding)`. Each entry: `offset` (file offset of the
first byte), `encoding`, `chars`, `bytes` (the true size), `value` (printable ASCII only).

| `limits[].what` | Cap | Effect |
|---|---|---|
| `strings` | 200,000 strings, 8 MiB of kept characters (`value`s summed) | the first ones by offset are kept (`shown`: how many, `total` null); one entry whichever cap bit |
| `value` | 4,096 characters | `value` is clipped; `chars` and `bytes` keep the true size (`total`: the longest run) |
| `time` | `time_s` | the scan stopped; the strings before the point it reached are kept (`shown`: how many) |

`read_file(path)` and `shown(text)` follow the same rules as the other tools' (regular files only, escaped names).

## Tests

`uv run pytest` from this folder: known digests, memory of a 64 MiB digest, both encodings and odd offsets, the caps,
a window edge, the time budget on 32 MiB, the schema files against real outputs, the command.
