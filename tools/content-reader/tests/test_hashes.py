from __future__ import annotations

import hashlib
import tracemalloc

from content_reader import __version__, hashes

EMPTY = {
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
ABC = {
    "md5": "900150983cd24fb0d6963f7d28e17f72",
    "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
}


def test_known_digests() -> None:
    assert {k: v for k, v in hashes(b"").items() if k in EMPTY} == EMPTY
    assert {k: v for k, v in hashes(b"abc").items() if k in ABC} == ABC


def test_shape() -> None:
    m = hashes(b"abc")
    assert m["schema"] == "content-reader/hashes@1"
    assert m["parser"] == {"name": "content-reader", "version": __version__}
    assert m["file_size"] == 3 and m["errors"] == [] and m["limits"] == []


def test_one_pass_without_a_copy() -> None:
    data = bytes(64 * 1024 * 1024)
    tracemalloc.start()
    try:
        m = hashes(data)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 2 * len(data)
    assert m["sha256"] == hashlib.sha256(data).hexdigest()
