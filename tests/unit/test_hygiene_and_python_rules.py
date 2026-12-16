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
                "    monkeypatch.setattr('other.attr', 'x')\n"
                "    monkeypatch.setattr(os, 'name', 'nt')\n"
                "    with patch('other.fn'), patch('os.killpg', create=True):\n"
                "        pass\n"
                "    if sys.platform != 'win32':\n"
                "        _ = termios\n"
                "    verify_ok(1)\n\n"
                "def test_raises():\n"
                "    with pytest.raises(ValueError):\n"
                "        raise ValueError('x')\n\n"
                "def test_const_str():\n"
                "    foo = lambda: None\n"
                "    foo()\n"
                "    assert 'ok'\n\n"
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

    # Disabling python/* rules skips them cleanly
    code_off, out_off, _ = run_cli(["check", str(tmp_repo), "--format", "json", "--ignore", "python/*"])
    assert code_off == 0
    assert not any(d["rule_id"].startswith("python/") for d in json.loads(out_off)["diagnostics"])


def test_hygiene_bypass_error_mode_and_non_tautological_compare(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": "version = 1\n[governance]\nrequire_suppression_reason = true\n",
            "src/pkg/a.py": "x = 1  # pare: ignore dag/import-cycle -- ok\ny = 2  # type: ignore\n",
            "tests/test_a.py": (
                "import pkg.a\n"
                "def test_cmp():\n"
                "    assert pkg.a.x != pkg.a.y\n"
                "    assert pkg.a.x == pkg.a.y\n"
                "def test_calls_without_assert():\n"
                "    obj = []\n"
                "    (lambda: None)()\n"
                "    len(obj)\n"
                "    obj.append(1)\n"
            ),
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1
    diags = json.loads(out)["diagnostics"]
    assert any(d["rule_id"] == "hygiene/ad-hoc-bypass" and d["severity"] == "error" for d in diags)
    assert not any(d["rule_id"] == "hygiene/tautological-check" for d in diags)


def test_hygiene_bypass_off_and_inline_code_reason(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/a.py": "x = 1  # noqa: E501 generated line\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    byp = [d for d in json.loads(out)["diagnostics"] if d["rule_id"] == "hygiene/ad-hoc-bypass"]
    assert len(byp) == 1 and byp[0]["suppression_reason"] == "generated line"

    code_off, out_off, _ = run_cli(["check", str(tmp_repo), "--format", "json", "--ignore", "hygiene/*"])
    assert code_off == 0
    assert json.loads(out_off)["diagnostics"] == []


def test_hygiene_disabled_on_test_file_and_token_error_in_bypass_scan(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    import ast
    from pare_py.config import PareConfig
    from pare_py.directives import FileDirectives
    from pare_py.index import IndexedFile
    from pare_py.rules.hygiene import _scan_ad_hoc_bypasses

    write_files(
        tmp_repo,
        {
            "tests/test_disabled.py": (
                "def test_empty():\n"
                "    x = 1\n"
                "    (lambda: None)()\n"
                "    len([])\n"
            )
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json", "--ignore", "hygiene/*"])
    assert code == 0
    assert json.loads(out)["diagnostics"] == []

    # Direct TokenError guard in _scan_ad_hoc_bypasses
    bad_ifile = IndexedFile(
        path=tmp_repo / "bad.py",
        rel_path="bad.py",
        module="bad",
        is_test=False,
        is_conftest=False,
        source="x = 'unclosed\n",
        directives=FileDirectives(),
    )
    assert _scan_ad_hoc_bypasses(bad_ifile, PareConfig(root=tmp_repo)) == []


def test_ad_hoc_bypass_hint_tailored_for_coded_vs_bare(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/hints.py": (
                "a = 1  # type: ignore\n"
                "b = 2  # type: ignore[index]\n"
            )
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    byp = [d for d in json.loads(out)["diagnostics"] if d["rule_id"] == "hygiene/ad-hoc-bypass"]
    assert len(byp) == 2
    assert byp[0]["hint"] == "Specify the exact error code and attach a rationale using `-- <reason>`."
    assert byp[1]["hint"] == "Attach a rationale using `-- <reason>`."
