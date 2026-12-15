"""Bundled agent skill installer for `pare-py skill install`."""

from __future__ import annotations

import importlib.resources
from pathlib import Path

from pare_py.io_utils import atomic_write_text


def resolve_bundled_skill_path() -> Path:
    """Locate the bundled `skills/pare-py/SKILL.md` in package data or repo root."""
    try:
        pkg_skill = importlib.resources.files("pare_py").joinpath("skills", "pare-py", "SKILL.md")
        candidate = Path(str(pkg_skill))
        if candidate.is_file():
            return candidate
    except Exception:
        pass
    repo_fallback = Path(__file__).resolve().parents[2] / "skills" / "pare-py" / "SKILL.md"
    if repo_fallback.is_file():
        return repo_fallback
    raise FileNotFoundError("Bundled skills/pare-py/SKILL.md could not be located.")


def resolve_skill_destinations(dest: Path | None = None) -> list[Path]:
    """Return destination file path(s) for installing `pare-py/SKILL.md`."""
    if dest is not None:
        base = dest.expanduser().resolve()
        if base.name == "SKILL.md":
            return [base]
        return [base / "pare-py" / "SKILL.md"]
    home = Path.home()
    return [home / ".gemini" / "config" / "skills" / "pare-py" / "SKILL.md"]


def install_skill(*, dest: Path | None = None, dry_run: bool = False) -> list[Path]:
    """Install bundled `SKILL.md` to destination(s) and return written paths."""
    src = resolve_bundled_skill_path()
    content = src.read_text(encoding="utf-8")
    targets = resolve_skill_destinations(dest)
    for target in targets:
        if not dry_run:
            atomic_write_text(target, content, skip_if_unchanged=True)
    return targets


__all__ = [
    "install_skill",
    "resolve_bundled_skill_path",
    "resolve_skill_destinations",
]
