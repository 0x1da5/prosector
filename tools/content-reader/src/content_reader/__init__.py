"""content_reader: stdlib-only content facts about a file's bytes (digests, printable strings). It reads bytes; it
never executes input."""

from ._meta import __version__
from .files import read_file, shown
from .hashes import hashes
from .strings import strings

__all__ = ["__version__", "hashes", "read_file", "shown", "strings"]
