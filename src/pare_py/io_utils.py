"""Atomic file write utilities for pare-py."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading


def atomic_write_bytes(path: Path, data: bytes, *, skip_if_unchanged: bool = False) -> bool:
    """Atomically write bytes to *path* via a temporary file and ``os.replace``.

    Returns True if the file was written, False if skipped because content matched.
    """
    if skip_if_unchanged and path.is_file():
        try:
            if path.read_bytes() == data:
                return False
        except OSError:
            pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=f".{path.name}.{os.getpid()}.{threading.get_ident()}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
        os.replace(tmp_path, path)
        return True
    except BaseException:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def atomic_write_text(
    path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    skip_if_unchanged: bool = False,
) -> bool:
    """Atomically write UTF-8 text to *path*."""
    return atomic_write_bytes(path, text.encode(encoding), skip_if_unchanged=skip_if_unchanged)


__all__ = ["atomic_write_bytes", "atomic_write_text"]
