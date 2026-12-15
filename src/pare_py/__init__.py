"""pare-py: Deterministic, zero-config structural hygiene for Python."""

from __future__ import annotations

from pare_py.cli import main
from pare_py.models import SPEC_REF, __version__

__all__ = ["SPEC_REF", "__version__", "main"]
