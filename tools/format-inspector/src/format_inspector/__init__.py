"""format_inspector: a stdlib-only, bounds-checked layout inspector. It reads bytes; it never executes input."""

from ._meta import SCHEMA, __version__
from .layout import layout

__all__ = ["SCHEMA", "__version__", "layout"]
