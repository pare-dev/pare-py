"""Meta-tests verifying rule-ID parity, metadata parity, and zero non-stdlib imports."""

from __future__ import annotations

import ast
import json
import sys
import tomllib
from pathlib import Path

import jsonschema

from pare_py import SPEC_REF, __version__
from pare_py.config import DEFAULT_RULE_LEVELS
from pare_py.models import RULE_ID_RE, Diagnostic, Report, make_fingerprint

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "pare_py"
SCHEMA_PATH = REPO_ROOT.parent / "pare-spec" / "schemas" / "pare-report.schema.json"


def test_rule_id_parity_docs_and_schema() -> None:
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    skill_text = (REPO_ROOT / "skills" / "pare-py" / "SKILL.md").read_text(encoding="utf-8")

    # Every rule in DEFAULT_RULE_LEVELS must match the locked grammar and be documented in README.md
    for rule_id in sorted(DEFAULT_RULE_LEVELS):
        assert RULE_ID_RE.match(rule_id), f"Invalid rule ID format: {rule_id}"
        assert rule_id in readme_text, f"Rule {rule_id} missing from README.md"

    # SKILL.md must document the python/* namespace and core workflow
    assert "python/*" in skill_text
    assert "pare-py check" in skill_text

    # Every rule emits a diagnostic valid against pare-report.schema.json
    if SCHEMA_PATH.is_file():
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        diags = [
            Diagnostic(
                rule_id=rid,
                severity="error",
                strength="hard",
                file="src/pkg/mod.py",
                line=1,
                col=1,
                message=f"sample for {rid}",
                fingerprint=make_fingerprint(rid, "src/pkg/mod.py"),
            )
            for rid in sorted(DEFAULT_RULE_LEVELS)
        ]
        report = Report(tool_version=__version__, spec_ref=SPEC_REF, diagnostics=diags)
        jsonschema.validate(instance=report.to_dict(), schema=schema)


def test_metadata_parity_across_pyproject_init_changelog_and_spec_sync() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    spec_sync = tomllib.loads((REPO_ROOT / ".spec-sync.toml").read_text(encoding="utf-8"))
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert pyproject["project"]["version"] == __version__
    assert pyproject["project"]["name"] == spec_sync["tool_name"]
    assert f"## [{__version__}]" in changelog
    assert set(spec_sync["capabilities"]) == {"dag", "dedup", "hygiene", "coverage"}


def test_zero_non_stdlib_imports_in_src() -> None:
    stdlib = set(sys.stdlib_module_names)
    violations: list[str] = []

    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top != "pare_py" and top not in stdlib:
                        violations.append(f"{py_file.name}:{node.lineno} imports {top}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top != "pare_py" and top not in stdlib:
                    violations.append(f"{py_file.name}:{node.lineno} imports {top}")

    assert violations == [], f"Non-stdlib imports found: {violations}"


def test_zero_pragma_no_cover_in_src() -> None:
    offenders: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        for idx, line in enumerate(py_file.read_text(encoding="utf-8").splitlines(), start=1):
            if "pragma: no cover" in line:
                offenders.append(f"{py_file.name}:{idx}")
    assert offenders == [], f"Forbidden pragma: no cover found in src: {offenders}"


def test_skill_md_has_valid_yaml_frontmatter() -> None:
    lines = (REPO_ROOT / "skills" / "pare-py" / "SKILL.md").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "---"
    end_idx = lines.index("---", 1)
    fm_lines = lines[1:end_idx]
    assert any(line.strip() == "name: pare-py" for line in fm_lines)
    assert any(line.strip().startswith("description:") and len(line.strip()) > 15 for line in fm_lines)
