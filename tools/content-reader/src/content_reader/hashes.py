"""hashes@1: the MD5, SHA-1 and SHA-256 digests of the bytes."""

from __future__ import annotations

import hashlib
from typing import Any

from ._meta import PARSER

SCHEMA = "content-reader/hashes@1"


def hashes(data: bytes) -> dict[str, Any]:
    """The digests of `data` (lower-case hex), one pass each over the buffer, no copy."""
    return {
        "schema": SCHEMA,
        "parser": dict(PARSER),
        "file_size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "errors": [],
        "limits": [],
    }
