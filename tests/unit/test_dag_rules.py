"""Unit tests for dependency topology rules (dag/*)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path


def test_dag_import_cycle_and_type_checking_guard(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/a.py": "import pkg.b\n",
            "src/pkg/b.py": "import pkg.a\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1
    assert any(d["rule_id"] == "dag/import-cycle" for d in json.loads(out)["diagnostics"])

    write_files(
        tmp_repo,
        {
            "src/pkg/b.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import pkg.a\n",
        },
    )
    code2, out2, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code2 == 0
    assert not any(d["rule_id"] == "dag/import-cycle" for d in json.loads(out2)["diagnostics"])


def test_dag_layer_violation_and_import_budget(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": (
                "version = 1\n"
                "[rules.dag]\nmax_transitive_imports = 0\n"
                "[rules.dag.layers]\ncore = []\nui = ['core']\n"
            ),
            "src/pkg/core/__init__.py": "",
            "src/pkg/ui/__init__.py": "",
            "src/pkg/core/a.py": "import pkg.ui.b\n",
            "src/pkg/ui/b.py": "X = 1\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1
    ids = {d["rule_id"] for d in json.loads(out)["diagnostics"]}
    assert "dag/layer-violation" in ids
    assert "dag/import-budget" in ids


def test_dag_allowed_layers_and_disabled_rules(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": (
                "version = 1\n"
                "[rules.dag]\nimport-cycle = 'off'\nlayer-violation = 'error'\nimport-budget = 'off'\n"
                "[rules.dag.layers]\ncore = []\nui = ['core']\n"
            ),
            "src/pkg/core/__init__.py": "",
            "src/pkg/ui/__init__.py": "",
            "src/pkg/util.py": "import pkg.core.a\n",
            "src/pkg/core/a.py": "import os\nX = 1\n",
            "src/pkg/ui/b.py": "import pkg.core.a\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    assert json.loads(out)["diagnostics"] == []


def test_dag_cycle_and_layer_rules_disabled(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": (
                "version = 1\n"
                "[rules.dag]\nimport-cycle = 'off'\nlayer-violation = 'off'\n"
                "[rules.dag.layers]\ncore = []\nui = ['core']\n"
            ),
            "src/pkg/core/__init__.py": "",
            "src/pkg/ui/__init__.py": "",
            "src/pkg/core/a.py": "import pkg.ui.b\n",
            "src/pkg/ui/b.py": "import pkg.core.a\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    assert json.loads(out)["diagnostics"] == []


def test_dag_diamond_graph_and_non_layer_import(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": (
                "version = 1\n"
                "[rules.dag]\nmax_transitive_imports = 1\n"
                "[rules.dag.layers]\ncore = []\nui = ['core']\n"
            ),
            "src/pkg/core/__init__.py": "",
            "src/pkg/ui/__init__.py": "",
            "src/pkg/util.py": "X = 1\n",
            "src/pkg/core/a.py": "import pkg.util\nimport pkg.core.b\nimport pkg.core.c\n",
            "src/pkg/core/b.py": "import pkg.util\nimport pkg.core.c\n",
            "src/pkg/core/c.py": "import pkg.util\n",
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    assert any(d["rule_id"] == "dag/import-budget" for d in json.loads(out)["diagnostics"])


def test_dag_deferred_function_local_import_cycle_opt_in(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/a.py": "import pkg.b\nX = 1\n",
            "src/pkg/b.py": "def lazy():\n    import pkg.a\n    from pkg.a import X\n    return X\n",
        },
    )
    # Default (include_local_imports = False): lazy function-local import does NOT trigger cycle
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    assert not any(d["rule_id"] == "dag/import-cycle" for d in json.loads(out)["diagnostics"])

    # Opt-in (include_local_imports = True): triggers dag/import-cycle
    write_files(
        tmp_repo,
        {"pare.toml": "version = 1\n[languages.python.rules.dag]\ninclude_local_imports = true\n"},
    )
    code2, out2, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code2 == 1
    assert any(d["rule_id"] == "dag/import-cycle" for d in json.loads(out2)["diagnostics"])
