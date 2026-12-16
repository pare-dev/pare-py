"""End-to-end workflow tests for `pare-py map`, `pare-py affected`, and `pare-py skill install`."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import pytest

from pare_py.skill_install import (
    install_skill,
    resolve_bundled_skill_path,
    resolve_skill_destinations,
)


def test_workflow_map_and_affected(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/leaf.py": "VAL = 1\n",
            "src/pkg/mid.py": "from pkg.leaf import VAL\n",
            "tests/conftest.py": "import pytest\n@pytest.fixture\ndef fix(): return 1\n",
            "tests/test_mid.py": "import pkg.mid\ndef test_m(fix):\n    assert fix == 1\n",
            "tests/test_other.py": "import json\ndef test_o():\n    assert json.dumps(1) == '1'\n",
        },
    )
    code_aff, out_aff, _ = run_cli(
        [
            "affected",
            str(tmp_repo / "src" / "pkg" / "leaf.py"),
            str(tmp_repo / "tests" / "test_mid.py"),
        ]
    )
    assert code_aff == 0
    assert "tests/test_mid.py" in out_aff

    code_map, out_map, _ = run_cli(["map", str(tmp_repo), "--symbols", "--format", "json"])
    assert code_map == 0
    assert "pkg.leaf" in json.loads(out_map)["symbols"]

    code_txt, out_txt, _ = run_cli(["map", str(tmp_repo), "--format", "text"])
    assert code_txt == 0
    assert "pkg.mid" in out_txt


def test_workflow_skill_install_and_fallbacks(
    tmp_path: Path,
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    assert run_cli(["skill"])[0] == 2
    assert run_cli(["skill", "install", "--dest", str(tmp_path / "sk"), "--dry-run"])[0] == 0
    assert not (tmp_path / "sk" / "pare-py" / "SKILL.md").exists()

    dest_file = tmp_path / "SKILL.md"
    assert resolve_skill_destinations(dest_file) == [dest_file.resolve()]
    assert resolve_skill_destinations(None)[0].name == "SKILL.md"
    written = install_skill(dest=tmp_path / "real_sk")
    assert len(written) == 1 and written[0].is_file()

    # Package resource hit, fallback, and FileNotFoundError
    fake_skill = tmp_path / "FAKE_SKILL.md"
    fake_skill.write_text("# skill\n", encoding="utf-8")

    class _FakeRes:
        def joinpath(self, *parts: str) -> Path:
            return fake_skill

    with patch("importlib.resources.files", return_value=_FakeRes()):
        assert resolve_bundled_skill_path() == fake_skill

    with patch("importlib.resources.files", side_effect=RuntimeError("no pkg")):
        assert resolve_bundled_skill_path().is_file()

    with (
        patch("importlib.resources.files", side_effect=RuntimeError("no pkg")),
        patch.object(Path, "is_file", return_value=False),pytest.raises(FileNotFoundError)
    ):
        resolve_bundled_skill_path()

    with patch("pare_py.cli.install_skill", side_effect=FileNotFoundError("missing")):
        assert run_cli(["skill", "install"])[0] == 2
