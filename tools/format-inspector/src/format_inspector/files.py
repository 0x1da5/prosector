"""Reading the file a command names, and showing a name in a message. Shared by the three commands, so they refuse
the same files and print names the same way."""

from __future__ import annotations

import errno
import os
import stat

# non-blocking: a FIFO swapped in after the check cannot hang the open; no controlling terminal from a tty
_FLAGS = os.O_RDONLY | (
    getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
)


def _refuse(path: str, mode: int) -> None:
    if not stat.S_ISREG(mode):
        raise OSError(errno.EINVAL, "not a regular file", path)


def read_file(path: str) -> bytes:
    """The bytes of the regular file at `path` (a link to one is followed). Anything else raises `OSError` whose
    `strerror` is "not a regular file", before any read: checked before the open (opening a device can act on it, a
    FIFO can block) and again on the open file (the path may have changed in between). Other failures are the
    system's own `OSError`."""
    _refuse(path, os.stat(path).st_mode)
    fd = os.open(path, _FLAGS)
    try:
        _refuse(path, os.fstat(fd).st_mode)
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read()
    finally:
        os.close(fd)


def shown(text: str) -> str:
    """`text` with every character that is not plainly printable (controls, escapes, bidi and other format
    characters, line breaks, other whitespace than the space) written as a `\\x..`/`\\u....` escape."""
    out: list[str] = []
    for ch in text:
        if ch == " " or (ch.isprintable() and not ch.isspace()):
            out.append(ch)
        elif ord(ch) < 0x100:
            out.append(f"\\x{ord(ch):02x}")
        elif ord(ch) < 0x10000:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(f"\\U{ord(ch):08x}")
    return "".join(out)
