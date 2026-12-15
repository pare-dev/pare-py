"""Adversarial and evil input tests for pare-py."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Callable

from pare_py.directives import parse_file_directives
from pare_py.rules.coverage import analyze_os_coverage_mask


def test_malformed_and_hostile_source_files(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/syntax_err.py": "def broken(:\n    pass\n",
            "src/pkg/bad_utf8.py": b"\xff\xfe\x00\x01",
            "src/pkg/null_byte.py": b"x = 1\x00\n",
            "src/pkg/bom.py": b"\xef\xbb\xbfX = 1\n",
            "src/pkg/empty.py": b"",
            "src/pkg/crlf.py": b"A = 1\r\nB = 2\r\n",
            "src/pkg/nested.py": "X = " + "(" * 40 + "1" + ")" * 40 + "\n",
        },
    )
    code, _out, _err = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0


def test_filesystem_and_artifact_corruption(
    tmp_path: Path,
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(tmp_repo, {"src/pkg/ok.py": "X = 1\n"})
    os.symlink(tmp_repo / "src" / "pkg", tmp_repo / "src" / "pkg" / "loop_dir")
    os.symlink(tmp_path / "does_not_exist.py", tmp_repo / "src" / "pkg" / "broken.py")
    assert run_cli(["check", str(tmp_repo)])[0] == 0
    assert run_cli(["check", str(tmp_path / "no_such_path")])[0] == 0

    bad_cfg = tmp_path / "bad_pare.toml"
    bad_cfg.write_text("version = [unclosed\n", encoding="utf-8")
    assert run_cli(["check", str(tmp_repo), "--config", str(bad_cfg)])[0] == 2

    cov_repo = tmp_path / "cov_repo"
    write_files(cov_repo, {"src/pkg/a.py": "X = 1\n", "coverage.json": "{corrupted json"})
    assert run_cli(["check", str(cov_repo)])[0] == 2

    base_repo = tmp_path / "base_repo"
    write_files(base_repo, {"src/pkg/a.py": "X = 1\n", ".pare-baseline.json": "{not valid json"})
    assert run_cli(["check", str(base_repo)])[0] == 2


def test_directive_evasion_in_strings_and_escaping_relative_imports(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    fd = parse_file_directives(
        '"""\n# pare: file-ignore hygiene/* -- fake docstring suppression\n"""\n'
        "s = f'''\n# pare: ignore hygiene/tautological-check -- fake f-string\n'''\n"
    )
    assert fd.directives == []

    fd2 = parse_file_directives(
        "# /// pare\n# [broken toml\n# ///\n"
        "# pare: disable hygiene/* -- intentional block\n"
        "x = 1\n# pare: ignore invalid_pattern\n"
    )
    assert fd2.inline_metadata is None
    assert len(fd2.directives) == 1
    assert fd2.find_matching_directive("hygiene/tautological-check", 5) is not None

    write_files(
        tmp_repo,
        {
            "src/pkg/a.py": "import typing as t\nfrom .... import ghost\nif t.TYPE_CHECKING:\n    import pkg.b\n",
            "src/pkg/b.py": "import pkg.a\n",
            "tests/test_evade.py": '"""\n# pare: file-ignore hygiene/* -- fake\n"""\ndef test_bad():\n    assert True\n',
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1
    diags = json.loads(out)["diagnostics"]
    assert not any(d["rule_id"] == "dag/import-cycle" for d in diags)
    assert any(d["rule_id"] == "hygiene/tautological-check" and not d["suppressed"] for d in diags)

    # Dynamic reassignment inside with/for/while invalidates static platform alias
    cov_src = tmp_repo / "src" / "pkg" / "loop_alias.py"
    cov_src.write_text(
        "import sys\n"
        "def f(ctx, items):\n"
        "    p1 = sys.platform\n"
        "    with ctx:\n"
        "        p1 = 'win32'\n"
        "    if p1 == 'win32':\n"
        "        return 1\n"
        "    p2 = sys.platform\n"
        "    for item in items:\n"
        "        p2 = item\n"
        "    if p2 == 'win32':\n"
        "        return 2\n"
        "    p3 = sys.platform\n"
        "    while items:\n"
        "        p3 = items.pop()\n"
        "    if p3 == 'win32':\n"
        "        return 3\n"
        "    return 0\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(cov_src, env={"sys.platform": "linux"})
    assert 7 not in mask.inactive_lines
    assert 12 not in mask.inactive_lines
    assert 17 not in mask.inactive_lines


def test_indexer_single_file_target_parent_import_and_fixture_decorators(
    tmp_path: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    # Single .py file target outside root, fallback when src/tests absent, parent-package import resolution
    flat = tmp_path / "flat_proj"
    write_files(
        flat,
        {
            "mod_a.py": "import typing as t\nclass C:\n    @t.override\n    def f(self): pass\n",
            "mod_b.py": "from mod_a.C import f\n",
            "test_f.py": (
                "import pytest\n"
                "@pytest.fixture()\n"
                "def fix_call(): return 1\n"
                "def fixture(fn): return fn\n"
                "@fixture\n"
                "def fix_bare(): return 2\n"
                "def test_ok(fix_call, fix_bare):\n"
                "    assert fix_call + fix_bare == 3\n"
            ),
        },
    )
    assert run_cli(["check", str(flat)])[0] == 0
    assert run_cli(["check", str(flat / "mod_a.py")])[0] == 0
