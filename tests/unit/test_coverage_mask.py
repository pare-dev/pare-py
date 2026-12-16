"""Unit tests for OS- and env-aware static branch masking in pare_py.rules.coverage."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from pare_py.config import PareConfig
from pare_py.index import RepoIndex
from pare_py.rules.coverage import analyze_os_coverage_mask, eval_guard_expr, run_coverage_rules


@pytest.mark.parametrize(
    ("host_platform", "host_os_name", "host_system", "expected_active_line", "expected_inactive"),
    [
        ("linux", "posix", "Linux", 5, {3, 7, 9}),
        ("darwin", "posix", "Darwin", 3, {5, 7, 9}),
        ("win32", "nt", "Windows", 7, {3, 5, 9}),
        ("freebsd14", "posix", "FreeBSD", 9, {3, 5, 7}),
    ],
)
def test_if_elif_os_guards_across_four_os_targets(
    tmp_path: Path,
    host_platform: str,
    host_os_name: str,
    host_system: str,
    expected_active_line: int,
    expected_inactive: set[int],
) -> None:
    src = tmp_path / "sample_os.py"
    src.write_text(
        "import os, platform, sys\n"
        "if sys.platform == 'darwin':\n"
        "    tag = 'mac'\n"
        "elif sys.platform.startswith('linux'):\n"
        "    tag = 'linux'\n"
        "elif os.name == 'nt':\n"
        "    tag = 'win'\n"
        "elif platform.system() == 'FreeBSD':\n"
        "    tag = 'bsd'\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(
        src,
        host_platform=host_platform,
        host_os_name=host_os_name,
        host_system=host_system,
    )
    assert expected_active_line not in mask.inactive_lines
    assert expected_inactive.issubset(mask.inactive_lines)


def test_local_os_alias_and_reassignment_invalidation(tmp_path: Path) -> None:
    src = tmp_path / "aliases.py"
    src.write_text(
        "import platform, sys\n"
        "def probe(override: str | None = None) -> str:\n"
        "    sys_name = platform.system().lower()\n"
        "    is_win = sys.platform == 'win32'\n"
        "    if sys_name == 'windows':\n"
        "        return 'win'\n"
        "    if is_win:\n"
        "        return 'win2'\n"
        "    if sys_name == 'linux':\n"
        "        res = 'linux'\n"
        "    sys_name = override or 'other'\n"
        "    if sys_name == 'windows':\n"
        "        return 'dynamic'\n"
        "    return res\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(
        src, host_platform="linux", host_os_name="posix", host_system="Linux"
    )
    assert 6 in mask.inactive_lines
    assert 8 in mask.inactive_lines
    assert mask.is_branch_inactive(5, 6)
    assert 10 not in mask.inactive_lines
    assert mask.is_branch_inactive(9, 11)
    assert not mask.is_branch_inactive(9, 10)
    assert 13 not in mask.inactive_lines


def test_inline_and_multiline_ternary_os_guards(tmp_path: Path) -> None:
    src = tmp_path / "ternary.py"
    src.write_text(
        "import os, sys\n"
        "exe = 'a.exe' if sys.platform == 'win32' else 'a'\n"
        "val = (\n"
        "    'win_only'\n"
        "    if os.name == 'nt'\n"
        "    else 'posix_only'\n"
        ")\n",
        encoding="utf-8",
    )
    linux_mask = analyze_os_coverage_mask(
        src, host_platform="linux", host_os_name="posix", host_system="Linux"
    )
    assert 2 in linux_mask.ternary_guard_lines
    assert linux_mask.is_branch_inactive(2, 2)
    assert not linux_mask.is_branch_inactive(2, 99)
    assert 4 in linux_mask.inactive_lines
    assert 6 not in linux_mask.inactive_lines

    win_mask = analyze_os_coverage_mask(
        src, host_platform="win32", host_os_name="nt", host_system="Windows"
    )
    assert 6 in win_mask.inactive_lines
    assert 4 not in win_mask.inactive_lines


def test_check_coverage_enforces_100_on_active_lines_only(tmp_path: Path) -> None:
    src = tmp_path / "strict_mod.py"
    src.write_text(
        "import sys\n"
        "def run(flag: bool) -> int:\n"
        "    if sys.platform == 'win32':\n"
        "        return 1\n"
        "    if flag:\n"
        "        return 2\n"
        "    return 3\n",
        encoding="utf-8",
    )
    cov_json = tmp_path / "coverage.json"
    cov_json.write_text(
        json.dumps(
            {
                "files": {
                    "strict_mod.py": {
                        "executed_lines": [1, 2, 3, 5, 6, 7],
                        "missing_lines": [4],
                        "executed_branches": [[3, 5], [5, 6], [5, 7]],
                        "missing_branches": [[3, 4]],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    cfg = PareConfig(
        root=tmp_path,
        project_min=100.0,
        file_min=100.0,
        coverage_env={"sys.platform": "linux", "os.name": "posix", "platform.system()": "Linux"},
    )
    assert run_coverage_rules(RepoIndex(root=tmp_path), cfg) == []

    # Missing an active branch (5->7) MUST fail the 100% gate
    cov_json.write_text(
        json.dumps(
            {
                "files": {
                    "strict_mod.py": {
                        "executed_lines": [1, 2, 3, 5, 6],
                        "missing_lines": [4, 7],
                        "executed_branches": [[3, 5], [5, 6]],
                        "missing_branches": [[3, 4], [5, 7]],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    diags = run_coverage_rules(RepoIndex(root=tmp_path), cfg)
    assert any(d.rule_id == "coverage/file-floor" and "strict_mod.py" in d.file for d in diags)
    assert any(d.rule_id == "coverage/project-floor" for d in diags)


@pytest.mark.parametrize(
    ("plat", "os_name", "system", "active_line", "inactive_lines"),
    [
        ("linux", "posix", "Linux", 9, {5, 7, 11}),
        ("darwin", "posix", "Darwin", 7, {5, 9, 11}),
        ("win32", "nt", "Windows", 5, {7, 9, 11}),
        ("freebsd14", "posix", "FreeBSD", 11, {5, 7, 9}),
    ],
)
def test_platform_override_or_sys_platform_di_alias(
    tmp_path: Path,
    plat: str,
    os_name: str,
    system: str,
    active_line: int,
    inactive_lines: set[int],
) -> None:
    src = tmp_path / "di_platform.py"
    src.write_text(
        "import sys\n"
        "def uninstall(platform_override: str | None = None) -> str:\n"
        "    platform_name = platform_override or sys.platform\n"
        "    if platform_name == 'win32':\n"
        "        return 'win'\n"
        "    elif platform_name == 'darwin':\n"
        "        return 'mac'\n"
        "    elif platform_name.startswith('linux'):\n"
        "        return 'linux'\n"
        "    elif platform_name.startswith(('freebsd', 'openbsd', 'netbsd')):\n"
        "        return 'bsd'\n"
        "    return 'other'\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(
        src, host_platform=plat, host_os_name=os_name, host_system=system
    )
    assert active_line not in mask.inactive_lines
    assert inactive_lines.issubset(mask.inactive_lines)


def test_control_flow_reassignment_invalidates_static_alias(tmp_path: Path) -> None:
    src = tmp_path / "alias_reassigned.py"
    src.write_text(
        "import sys\n"
        "\n"
        "def f(flag: bool) -> int:\n"
        "    plat = sys.platform\n"
        "    if flag:\n"
        "        plat = 'custom'\n"
        "    if plat == 'win32':\n"
        "        return 1\n"
        "    return 2\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(src, env={"sys.platform": "linux"})
    assert 8 not in mask.inactive_lines


def test_try_except_reassignment_invalidates_static_alias(tmp_path: Path) -> None:
    src = tmp_path / "try_alias.py"
    src.write_text(
        "import sys\n"
        "\n"
        "def f(fn) -> int:\n"
        "    plat = sys.platform\n"
        "    try:\n"
        "        fn()\n"
        "    except RuntimeError:\n"
        "        plat = 'win32'\n"
        "    if plat == 'win32':\n"
        "        return 1\n"
        "    return 2\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(src, env={"sys.platform": "linux"})
    assert 10 not in mask.inactive_lines


def test_decorated_first_statement_in_always_true_if_body(tmp_path: Path) -> None:
    src = tmp_path / "decorated.py"
    src.write_text(
        "import sys\n"
        "\n"
        "def dec(fn):\n"
        "    return fn\n"
        "\n"
        "if sys.platform == 'linux':\n"
        "    @dec\n"
        "    def active_fn():\n"
        "        return 1\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(src, env={"sys.platform": "linux"})
    assert not mask.is_branch_inactive(6, 7)
    assert mask.is_branch_inactive(6, -1)


def test_custom_coverage_env_android_switch_and_unknown(tmp_path: Path) -> None:
    expr_android = ast.parse("sys.getandroidapilevel() >= 37", mode="eval").body
    assert (
        eval_guard_expr(expr_android, {"sys.platform": "android", "sys.getandroidapilevel()": 34})
        is False
    )
    assert (
        eval_guard_expr(expr_android, {"sys.platform": "android", "sys.getandroidapilevel()": 37})
        is True
    )

    expr_switch = ast.parse("TARGET_PLATFORM == 'ios'", mode="eval").body
    assert eval_guard_expr(expr_switch, {"TARGET_PLATFORM": "switch"}) is False

    expr_unknown = ast.parse("RUNTIME_FEATURE_FLAG == 'enabled'", mode="eval").body
    assert eval_guard_expr(expr_unknown, {"sys.platform": "linux"}) is None

    src = tmp_path / "custom_env.py"
    src.write_text(
        "def run() -> int:\n"
        "    if RUNTIME_FEATURE_FLAG == 'enabled':\n"
        "        return 1\n"
        "    else:\n"
        "        return 2\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(src, env={"sys.platform": "linux"})
    assert 3 not in mask.inactive_lines
    assert 5 not in mask.inactive_lines


def test_coverage_evaluator_operators_private_helpers_and_disabled_rules(tmp_path: Path) -> None:
    from pare_py.rules.coverage import build_default_env, format_line_ranges

    env = {"A": 10, "B": "linux", "C": True, "D": ("a", "b")}
    for expr_str, expected in [
        ("not C", False),
        ("not UNKNOWN", None),
        ("C and False", False),
        ("C and True", True),
        ("C and UNKNOWN", None),
        ("C or UNKNOWN", True),
        ("False or False", False),
        ("False or UNKNOWN", None),
        ("A == 10", True),
        ("A != 10", False),
        ("A < 20", True),
        ("A <= 10", True),
        ("A > 5", True),
        ("A >= 10", True),
        ("'a' in D", True),
        ("'z' not in D", True),
        ("C is True", True),
        ("C is not False", True),
        ("A < 'str'", None),
    ]:
        node = ast.parse(expr_str, mode="eval").body
        assert eval_guard_expr(node, env) is expected

    assert format_line_ranges([]) == ""
    assert format_line_ranges([1, 2, 3, 5, 7, 8]) == "1-3, 5, 7-8"
    assert analyze_os_coverage_mask(tmp_path / "nonexistent.py").inactive_lines == frozenset()
    assert "sys.platform" in build_default_env()

    cov_src = tmp_path / "priv_helper.py"
    cov_src.write_text(
        "import sys\n"
        "def _win_only() -> int:\n"
        "    return 42\n"
        "def _active_only() -> int:\n"
        "    return 1\n"
        "def main() -> int:\n"
        "    is_linux: bool = sys.platform == 'linux'\n"
        "    if is_linux:\n"
        "        return _active_only()\n"
        "    return _win_only()\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(cov_src, env={"sys.platform": "linux"})
    assert 3 in mask.inactive_lines
    assert 10 in mask.inactive_lines

    cfg_off = PareConfig(root=tmp_path)
    cfg_off.rule_levels["coverage/project-floor"] = "off"
    cfg_off.rule_levels["coverage/file-floor"] = "off"
    assert run_coverage_rules(RepoIndex(root=tmp_path), cfg_off) == []


def test_build_default_env_android_api_level() -> None:
    import sys
    from unittest.mock import patch

    from pare_py.rules.coverage import build_default_env

    with patch.object(sys, "getandroidapilevel", return_value=34, create=True):
        assert build_default_env()["sys.getandroidapilevel()"] == 34

    with patch.object(sys, "getandroidapilevel", side_effect=RuntimeError("boom"), create=True):
        assert "sys.getandroidapilevel()" not in build_default_env()


def test_coverage_mask_remaining_ast_and_artifact_edges(tmp_path: Path) -> None:
    from pare_py.config import ConfigError
    from pare_py.rules.coverage import _expr_line_span

    # Non-located AST node
    assert _expr_line_span(ast.Module(body=[], type_ignores=[])) == set()

    # Unknown tuple element, unknown attribute, .lower() on int, .startswith(int), unknown Or, unhandled Compare
    env = {"NUM": 5, "STR": "linux"}
    for expr_str in [
        "(UNKNOWN, 'a') == ('a', 'a')",
        "unknown_obj.attr == 1",
        "NUM.lower() == '5'",
        "NUM.startswith('5')",
        "STR.startswith(123)",
        "STR.startswith((1, 2))",
        "(a or b) == 'x'",
    ]:
        assert eval_guard_expr(ast.parse(expr_str, mode="eval").body, env) is None

    # SyntaxError source file -> empty mask
    bad_src = tmp_path / "bad.py"
    bad_src.write_text("def broken(:\n", encoding="utf-8")
    assert analyze_os_coverage_mask(bad_src).inactive_lines == frozenset()

    # AnnAssign string alias, AnnAssign unknown alias, AugAssign & For inside dynamic block, decorated inactive fn
    edge_src = tmp_path / "edge.py"
    edge_src.write_text(
        "import sys\n"
        "def dec(fn): return fn\n"
        "def run(flag, items):\n"
        "    p: str = sys.platform\n"
        "    q: str = items[0]\n"
        "    if flag:\n"
        "        p += 'x'\n"
        "        items.x += 1\n"
        "        v = 1 if flag else 2\n"
        "        for p in items:\n"
        "            pass\n"
        "    if p == 'win32':\n"
        "        return 1\n"
        "    if sys.platform == 'win32':\n"
        "        @dec\n"
        "        def win_only():\n"
        "            return 2\n"
        "    return 0\n",
        encoding="utf-8",
    )
    mask = analyze_os_coverage_mask(edge_src, env={"sys.platform": "linux"})
    assert 13 not in mask.inactive_lines
    assert 15 in mask.inactive_lines

    # Invalid coverage.json schema -> ConfigError; non-dict file entry skipped
    cov_json = tmp_path / "coverage.json"
    cov_json.write_text(json.dumps({"files": "bad"}), encoding="utf-8")
    with pytest.raises(ConfigError):
        run_coverage_rules(RepoIndex(root=tmp_path), PareConfig(root=tmp_path))

    cov_json.write_text(json.dumps({"files": {"bad.py": "not-a-dict"}}), encoding="utf-8")
    assert run_coverage_rules(RepoIndex(root=tmp_path), PareConfig(root=tmp_path)) == []
