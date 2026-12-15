"""Unit tests for pare-py rules, config, directives, baseline, affected, map, and skill install."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pare_py.cli import main as cli_main
from pare_py.config import ConfigError, load_config
from pare_py.directives import parse_file_directives
from pare_py.skill_install import install_skill


def test_dag_import_cycle_and_type_checking_guard(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "src" / "pkg" / "a.py").write_text("import pkg.b\n", encoding="utf-8")
    (tmp_path / "src" / "pkg" / "b.py").write_text("import pkg.a\n", encoding="utf-8")

    code = cli_main(["check", str(tmp_path), "--format", "json"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert any(d["rule_id"] == "dag/import-cycle" for d in data["diagnostics"])

    # Moving import under `if TYPE_CHECKING:` clears the cycle
    (tmp_path / "src" / "pkg" / "b.py").write_text(
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import pkg.a\n",
        encoding="utf-8",
    )
    code2 = cli_main(["check", str(tmp_path), "--format", "json"])
    assert code2 == 0
    data2 = json.loads(capsys.readouterr().out)
    assert not any(d["rule_id"] == "dag/import-cycle" for d in data2["diagnostics"])


def test_dedup_exact_clone_and_burst_circuit_breaker(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "pare.toml").write_text(
        "version = 1\n[rules.dedup]\nmin_statements = 2\nburst_threshold = 2\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    body = "    a = x + 1\n    b = a * 2\n    return b\n"
    code_text = "\n".join(f"def fn_{i}(x):\n{body}" for i in range(5))
    (tmp_path / "src" / "pkg" / "clones.py").write_text(code_text, encoding="utf-8")

    code = cli_main(["check", str(tmp_path), "--format", "json"])
    assert code == 0  # Collapsed burst becomes a single strong warning
    data = json.loads(capsys.readouterr().out)
    exact = [d for d in data["diagnostics"] if d["rule_id"] == "dedup/exact-ast-clone"]
    assert len(exact) == 1
    assert "Burst circuit-breaker" in exact[0]["message"]


def test_hygiene_and_python_ext_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "tests").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "mod.py").write_text(
        "__all__ = ['present', 'missing_sym']\npresent = 1\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_mod.py").write_text(
        "import os\nfrom unittest.mock import patch\nimport pkg.mod\n\n"
        "def test_c1_bad(monkeypatch):\n"
        "    monkeypatch.setattr('os.name', 'nt')\n"
        "    with patch('os.killpg'):\n"
        "        pass\n"
        "    assert True\n",
        encoding="utf-8",
    )

    code = cli_main(["check", str(tmp_path), "--format", "json"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    ids = {d["rule_id"] for d in data["diagnostics"]}
    assert "python/invalid-dunder-all" in ids
    assert "python/global-os-name-monkeypatch" in ids
    assert "python/killpg-without-create" in ids
    assert "hygiene/tracker-test-name" in ids
    assert "hygiene/tautological-check" in ids


def test_ad_hoc_bypass_symmetry(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "byp.py").write_text(
        "a = 1  # type: ignore\n"
        "b = 2  # noqa: E501 -- long generated URL\n",
        encoding="utf-8",
    )
    code = cli_main(["check", str(tmp_path), "--format", "json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    byp = [d for d in data["diagnostics"] if d["rule_id"] == "hygiene/ad-hoc-bypass"]
    assert len(byp) == 2
    assert byp[0]["severity"] == "warning" and byp[0]["strength"] == "strong"
    assert byp[1]["severity"] == "note" and byp[1]["strength"] == "weak"
    assert byp[1]["suppression_reason"] == "long generated URL"


def test_config_strict_validation_and_directives(tmp_path: Path) -> None:
    bad = tmp_path / "pare.toml"
    bad.write_text("version = 1\nunknown_key = true\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tmp_path)

    fd = parse_file_directives(
        "# /// pare\n"
        "# [rules.dedup]\n"
        "# min_statements = 12\n"
        "# ///\n"
        "x = 1  # pare: ignore dedup/exact-ast-clone -- intentional\n"
    )
    assert fd.inline_metadata == {"rules": {"dedup": {"min_statements": 12}}}
    assert len(fd.directives) == 1
    assert fd.directives[0].reason == "intentional"


def test_baseline_affected_map_and_skill_install(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "tests").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "src" / "pkg" / "core.py").write_text("VAL = 1  # type: ignore\n", encoding="utf-8")
    (tmp_path / "tests" / "test_core.py").write_text(
        "from pkg.core import VAL\n\ndef test_val():\n    assert VAL == 1\n",
        encoding="utf-8",
    )

    # baseline
    assert cli_main(["baseline", str(tmp_path)]) == 0
    capsys.readouterr()
    assert (tmp_path / ".pare-baseline.json").is_file()
    assert cli_main(["check", str(tmp_path), "--format", "json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["diagnostics"] == []

    # affected
    assert cli_main(["affected", str(tmp_path / "src" / "pkg" / "core.py")]) == 0
    aff_out = capsys.readouterr().out.strip()
    assert "tests/test_core.py" in aff_out

    # map
    assert cli_main(["map", str(tmp_path), "--symbols", "--format", "json"]) == 0
    map_data = json.loads(capsys.readouterr().out)
    assert "pkg.core" in map_data["symbols"]

    # skill install
    dest = tmp_path / "skills_dest"
    written = install_skill(dest=dest)
    assert len(written) == 1
    assert written[0].is_file()
