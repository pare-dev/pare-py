"""Shared pytest fixtures for pare-py."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pare_py.cli import main as cli_main


@pytest.fixture(autouse=True)
def _isolate_host_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate every test from host home and XDG config directories."""
    fake_home = tmp_path / "_host_home"
    fake_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.setenv("APPDATA", str(fake_home / "AppData" / "Roaming"))


@pytest.fixture
def tmp_repo(tmp_path: Path) -> Path:
    """Create a minimal isolated Python repository with src/pkg and tests/."""
    repo = tmp_path / "repo"
    (repo / "src" / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    return repo


@pytest.fixture
def write_files() -> Callable[[Path, dict[str, str | bytes]], None]:
    """Write a mapping of relative paths to text or bytes under a root directory."""

    def _writer(root: Path, files: dict[str, str | bytes]) -> None:
        for rel, content in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")

    return _writer


@pytest.fixture
def run_cli(capsys: pytest.CaptureFixture[str]) -> Callable[[list[str]], tuple[int, str, str]]:
    """Invoke pare-py CLI in-process and return (exit_code, stdout, stderr)."""

    def _runner(argv: list[str]) -> tuple[int, str, str]:
        code = cli_main(argv)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _runner


@pytest.fixture
def write_coverage_json() -> Callable[[Path, dict[str, Any]], Path]:
    """Write a coverage.json artifact under *root* and return its path."""

    def _writer(root: Path, files_map: dict[str, Any]) -> Path:
        cov_path = root / "coverage.json"
        cov_path.write_text(json.dumps({"files": files_map}), encoding="utf-8")
        return cov_path

    return _writer
