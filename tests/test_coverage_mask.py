"""Unit tests for OS- and env-aware static branch masking in pare_py.rules.coverage."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from pare_py.rules.coverage import analyze_os_coverage_mask, eval_guard_expr


@pytest.mark.parametrize(
    ("host_platform", "host_os_name", "host_system", "expected_active_line", "expected_inactive"),
    [
        ("linux", "posix", "Linux", 5, {7, 9, 11}),
        ("darwin", "posix", "Darwin", 7, {5, 9, 11}),
        ("win32", "nt", "Windows", 9, {5, 7, 11}),
        ("freebsd14", "posix", "FreeBSD", 11, {5, 7, 9}),
    ],
)
def test_os_platform_matrix_masking(
    tmp_path: Path,
    host_platform: str,
    host_os_name: str,
    host_system: str,
    expected_active_line: int,
    expected_inactive: set[int],
) -> None:
    src = tmp_path / "sample.py"
    src.write_text(
        "import sys\n"
        "\n"
        "def pick() -> str:\n"
        "    if sys.platform == 'linux':\n"
        "        return 'linux'\n"
        "    elif sys.platform == 'darwin':\n"
        "        return 'darwin'\n"
        "    elif sys.platform == 'win32':\n"
        "        return 'win32'\n"
        "    else:\n"
        "        return 'other'\n",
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
    # Because `plat` was reassigned in a dynamic `if flag:` branch,
    # line 8 (`return 1`) must NOT be masked as inactive.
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
    # Arc from line 6 (`if`) to decorator line 7 is active; arc to exit (-1) is inactive.
    assert not mask.is_branch_inactive(6, 7)
    assert mask.is_branch_inactive(6, -1)


def test_custom_coverage_env_android_switch_and_unknown(tmp_path: Path) -> None:
    # 1. Android SDK level
    expr_android = ast.parse("sys.getandroidapilevel() >= 37", mode="eval").body
    assert eval_guard_expr(expr_android, {"sys.platform": "android", "sys.getandroidapilevel()": 34}) is False
    assert eval_guard_expr(expr_android, {"sys.platform": "android", "sys.getandroidapilevel()": 37}) is True

    # 2. Custom device target
    expr_switch = ast.parse("TARGET_PLATFORM == 'ios'", mode="eval").body
    assert eval_guard_expr(expr_switch, {"TARGET_PLATFORM": "switch"}) is False

    # 3. Unknown runtime symbol -> None (neither branch masked)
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
