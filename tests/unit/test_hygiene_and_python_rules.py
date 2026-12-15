"""Unit tests for test hygiene (hygiene/*) and Python-native extension (python/*) rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable


def test_hygiene_and_python_ext_violations(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/mod.py": "__all__ = ['present', 'missing_sym']\npresent = 1\n",
            "tests/test_mod.py": (
                "import os, termios\nfrom unittest.mock import patch\nimport pkg.mod\n\n"
                "def test_c1_bad(monkeypatch):\n"
                "    monkeypatch.setattr('os.name', 'nt')\n"
                "    with patch('os.killpg'):\n"
                "        pass\n"
                "    assert True\n\n"
                "def test_tty_unstubbed():\n"
                "    termios.tcgetattr(0)\n"
                "    assert True\n"
            ),
            "tests/test_untargeted.py": "def test_nothing():\n    assert 1 == 1\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1
    ids = {d["rule_id"] for d in json.loads(out)["diagnostics"]}
    assert "python/invalid-dunder-all" in ids
    assert "python/global-os-name-monkeypatch" in ids
    assert "python/killpg-without-create" in ids
    assert "python/unstubbed-termios-tty" in ids
    assert "hygiene/tracker-test-name" in ids
    assert "hygiene/tautological-check" in ids
    assert "hygiene/untargeted-test" in ids


def test_ad_hoc_bypass_strong_vs_weak_symmetry(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/byp.py": (
                "a = 1  # type: ignore\n"
                "b = 2  # noqa: E501 -- long generated URL\n"
            )
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    byp = [d for d in json.loads(out)["diagnostics"] if d["rule_id"] == "hygiene/ad-hoc-bypass"]
    assert len(byp) == 2
    assert byp[0]["severity"] == "warning" and byp[0]["strength"] == "strong"
    assert byp[1]["severity"] == "note" and byp[1]["strength"] == "weak"
    assert byp[1]["suppression_reason"] == "long generated URL"


def test_recognized_assertions_fixtures_and_python_ext_clean_patterns(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/mod.py": (
                "# /// pare\n# [rules.dedup]\n# min_statements = 3\n# ///\n"
                "from typing import override\n"
                "__all__: list[str] = ['Outer']\n"
                "class Outer:\n"
                "    class Inner:\n"
                "        def __repr__(self) -> str:\n"
                "            '''doc'''\n"
                "            return 'Inner'\n"
                "        @override\n"
                "        def run(self, *args, **kwargs):\n"
                "            '''doc'''\n"
                "            try:\n"
                "                import os\n"
                "            except ImportError:\n"
                "                import sys\n"
                "            return args, kwargs\n"
            ),
            "tests/conftest.py": "import pytest\n@pytest.fixture\ndef my_fix(): return 1\n",
            "tests/test_clean.py": (
                "import os, sys, termios, unittest\n"
                "from unittest.mock import patch\n"
                "import pytest\n"
                "import pkg.mod\n\n"
                "def verify_ok(v):\n    assert v\n\n"
                "def test_guarded(monkeypatch):\n"
                "    monkeypatch.setattr(os, 'name', 'nt')\n"
                "    with patch('os.killpg', create=True):\n"
                "        pass\n"
                "    if sys.platform != 'win32':\n"
                "        _ = termios\n"
                "    verify_ok(1)\n\n"
                "def test_raises():\n"
                "    assert 'ok'\n"
                "    with pytest.raises(ValueError):\n"
                "        raise ValueError('x')\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_eq(self, my_fix):\n"
                "        self.assertEqual(my_fix, 1)\n"
            ),
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1  # monkeypatch.setattr(os, 'name', 'nt') caught
    ids = {d["rule_id"] for d in json.loads(out)["diagnostics"]}
    assert "python/global-os-name-monkeypatch" in ids
    assert "python/killpg-without-create" not in ids
    assert "python/unstubbed-termios-tty" not in ids
    assert "python/invalid-dunder-all" not in ids
    assert "hygiene/assertionless-test" not in ids
    assert "hygiene/tautological-check" not in ids
