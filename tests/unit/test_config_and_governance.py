"""Unit tests for pare-py configuration discovery, validation, merging, and governance locks."""

from __future__ import annotations

from pathlib import Path

import pytest

from pare_py.config import (
    ConfigError,
    GovernanceConfig,
    apply_inline_metadata,
    build_config_from_raw,
    discover_config_file,
    load_config,
)


def test_config_extend_merge_and_rule_selection(tmp_path: Path) -> None:
    base = tmp_path / "base.toml"
    base.write_text(
        "version = 1\n"
        "[project]\ninclude = ['src']\nexclude = ['build']\npreset = 'default'\nbaseline = '.b.json'\n"
        "[rules.dag]\nimport-cycle = 'error'\nlayer-violation = 'error'\nimport-budget = 'warn'\n"
        "max_transitive_imports = 10\nignore_guards = ['TYPE_CHECKING']\n"
        "[rules.dag.layers]\ncore = []\napp = ['core']\n"
        "[rules.dedup]\nexact-ast-clone = 'error'\nnear-ast-clone = 'warn'\nsimilar-signature = 'warn'\n"
        "duplicate-symbol = 'warn'\nmin_statements = 4\njaccard_threshold = 0.8\n"
        "name_similarity_threshold = 0.8\nparam_jaccard_threshold = 0.7\nmethod_mode = 'ignore-overrides'\n"
        "burst_threshold = 5\n"
        "[rules.hygiene]\nassertionless-test = 'error'\ntautological-check = 'error'\n"
        "untargeted-test = 'warn'\ntracker-test-name = 'warn'\nad-hoc-bypass = 'warn'\n"
        "forbidden_name_patterns = ['^test_x_']\nextra_assert_calls = ['my_check']\n"
        "[rules.coverage]\nproject-floor = 'error'\nfile-floor = 'warn'\nproject_min = 80.0\n"
        "file_min = 75.0\ngroups = { core = 90.0 }\nartifact = 'cov.json'\n"
        "[rules.coverage.env]\n'sys.platform' = 'linux'\n"
        "[languages.python.rules.dag]\nmax_transitive_imports = 15\n"
        "[languages.python.ext]\ninvalid-dunder-all = 'error'\n",
        encoding="utf-8",
    )
    child = tmp_path / "pare.toml"
    child.write_text("version = 1\nextend = 'base.toml'\n", encoding="utf-8")

    cfg = load_config(tmp_path)
    assert cfg.max_transitive_imports == 15
    assert cfg.method_mode == "ignore-overrides"
    assert cfg.effective_rule_level("dag/import-cycle") == "error"

    cfg.select = ["dag/*"]
    assert cfg.effective_rule_level("dag/import-cycle") == "error"
    assert cfg.effective_rule_level("dedup/exact-ast-clone") is None
    cfg.select = []
    cfg.ignore = ["dag/*"]
    assert cfg.effective_rule_level("dag/import-cycle") is None
    assert cfg.effective_rule_level("dedup/exact-ast-clone") == "error"
    cfg.ignore = []
    cfg.rule_levels["dag/import-cycle"] = "off"
    assert cfg.effective_rule_level("dag/import-cycle") is None
    cfg.preset = "strict"
    assert cfg.effective_rule_level("dag/import-budget") == "error"


def test_config_strict_validation_errors(tmp_path: Path) -> None:
    for bad_toml in [
        "version = 1\nunknown_key = true\n",
        "version = 2\n",
        "project = 'bad'\n",
        "[project]\npreset = 'nope'\n",
        "governance = 'bad'\n",
        "[governance]\ninline_config = 'nope'\n",
        "rules = 'bad'\n",
        "[rules.dag]\nimport-cycle = 'invalid'\n",
        "[rules.dedup]\nmethod_mode = 'invalid'\n",
        "languages = 'bad'\n",
        "[languages]\npython = 'bad'\n",
    ]:
        p = tmp_path / "bad.toml"
        p.write_text(bad_toml, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(tmp_path, explicit_config=p)


def test_pyproject_discovery_and_inline_governance_immutability(tmp_path: Path) -> None:
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / ".git").mkdir()
    (sub / "pyproject.toml").write_text(
        "[tool.pare]\nversion = 1\n[tool.pare.ext]\ninvalid-dunder-all = 'warn'\n",
        encoding="utf-8",
    )
    assert discover_config_file(sub) == sub / "pyproject.toml"
    sub_cfg = load_config(sub)
    assert sub_cfg.rule_levels["python/invalid-dunder-all"] == "warn"

    # Inline config forbid returns original config untouched
    sub_cfg.governance = GovernanceConfig(inline_config="forbid")
    assert apply_inline_metadata(sub_cfg, {"rules": {"dedup": {"min_statements": 1}}}) is sub_cfg

    # Inline metadata cannot relax any [governance] lock
    strict_cfg = build_config_from_raw(
        {
            "governance": {
                "inline_config": "allow",
                "forbid_inline_suppressions": True,
                "require_suppression_reason": True,
            }
        },
        root=tmp_path,
    )
    merged = apply_inline_metadata(
        strict_cfg,
        {
            "governance": {
                "inline_config": "allow",
                "forbid_inline_suppressions": False,
                "require_suppression_reason": False,
            }
        },
    )
    assert merged.governance == strict_cfg.governance


def test_config_remaining_validation_extend_and_inline_branches(tmp_path: Path) -> None:
    # 1. Invalid table types for rules.*, languages.python.*, extend, pyproject [tool.pare.ext]
    for bad_toml in [
        "[rules]\ndag = 'bad'\n",
        "[languages.python]\nrules = 'bad'\n",
        "[languages.python]\next = 'bad'\n",
        "extend = 123\n",
    ]:
        p = tmp_path / "bad2.toml"
        p.write_text(bad_toml, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(tmp_path, explicit_config=p)

    # 2. [languages.go] ignored; [languages.python] with only ext or only rules
    for ok_toml in [
        "[languages.go]\n",
        "[languages.python.rules.dag]\nimport-cycle = 'warn'\n",
        "[languages.python.ext]\ninvalid-dunder-all = 'warn'\n",
    ]:
        p = tmp_path / "ok.toml"
        p.write_text(ok_toml, encoding="utf-8")
        assert load_config(tmp_path, explicit_config=p) is not None

    # 3. Cyclic extend
    a_cfg = tmp_path / "a.toml"
    b_cfg = tmp_path / "b.toml"
    a_cfg.write_text("extend = 'b.toml'\n", encoding="utf-8")
    b_cfg.write_text("extend = 'a.toml'\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Cyclic"):
        load_config(tmp_path, explicit_config=a_cfg)

    # 4. pyproject.toml without [tool.pare], malformed pyproject.toml, and bad [tool.pare.ext]
    pp_dir = tmp_path / "pp"
    pp_dir.mkdir()
    (pp_dir / ".git").mkdir()
    pp = pp_dir / "pyproject.toml"
    pp.write_text("[project]\nname = 'x'\n", encoding="utf-8")
    assert discover_config_file(pp_dir) is None
    with pytest.raises(ConfigError, match="No \\[tool.pare\\]"):
        load_config(pp_dir, explicit_config=pp)

    pp.write_text("[tool.pare]\next = 'bad'\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="must be a table"):
        load_config(pp_dir, explicit_config=pp)

    pp.write_text("[broken\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Failed to parse"):
        discover_config_file(pp_dir)

    # 5. apply_inline_metadata with ext + languages.python.rules + languages.python.ext
    base = build_config_from_raw({}, root=tmp_path)
    merged = apply_inline_metadata(
        base,
        {
            "ext": {"killpg-without-create": "warn"},
            "languages": {
                "python": {
                    "rules": {"dag": {"import-cycle": "warn"}},
                    "ext": {"invalid-dunder-all": "note"},
                }
            },
        },
    )
    assert merged.rule_levels["python/killpg-without-create"] == "warn"
    assert merged.rule_levels["dag/import-cycle"] == "warn"
    assert merged.rule_levels["python/invalid-dunder-all"] == "note"
