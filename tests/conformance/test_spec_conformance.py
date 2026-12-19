"""Conformance tests against ../pare-spec/conformance/cases/*.json and pare-report.schema.json."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import jsonschema
import pytest

from pare_py.cli import main as cli_main
from pare_py.config import GovernanceConfig, apply_inline_metadata, build_config_from_raw
from pare_py.directives import apply_suppression, parse_directive_comment
from pare_py.models import Diagnostic, make_fingerprint
from pare_py.rules.coverage import analyze_os_coverage_mask, eval_guard_expr

SPEC_ROOT = Path(__file__).resolve().parents[3] / "pare-spec"
CONFORMANCE_DIR = SPEC_ROOT / "conformance" / "cases"
SCHEMA_PATH = SPEC_ROOT / "schemas" / "pare-report.schema.json"

pytestmark = pytest.mark.skipif(
    not CONFORMANCE_DIR.is_dir() or not SCHEMA_PATH.is_file(),
    reason="Sibling ../pare-spec repository not present",
)


def test_exit_codes_conformance(tmp_path: Path) -> None:
    suite = json.loads((CONFORMANCE_DIR / "exit-codes.json").read_text(encoding="utf-8"))
    for case in suite["cases"]:
        cid = case["id"]
        expected = case["expected_exit_code"]
        if cid == "invalid-config-or-unknown-flag-exits-two":
            code = cli_main(["check", *case["flags"]])
            assert code == expected
        elif cid == "clean-repo-exits-zero":
            repo = tmp_path / cid
            (repo / "src" / "pkg").mkdir(parents=True)
            (repo / "src" / "pkg" / "__init__.py").write_text("X = 1\n", encoding="utf-8")
            code = cli_main(["check", str(repo)])
            assert code == expected
        elif cid == "policy-error-exits-one":
            repo = tmp_path / cid
            (repo / "tests").mkdir(parents=True)
            (repo / "tests" / "test_bad.py").write_text(
                "def test_empty():\n    x = 1\n", encoding="utf-8"
            )
            code = cli_main(["check", str(repo)])
            assert code == expected
        elif cid in (
            "strong-warnings-without-fail-on-warn-exits-zero",
            "strong-warnings-with-fail-on-warn-exits-one",
        ):
            repo = tmp_path / cid
            (repo / "src" / "pkg").mkdir(parents=True)
            (repo / "src" / "pkg" / "a.py").write_text("x = 1  # type: ignore\n", encoding="utf-8")
            code = cli_main(["check", str(repo), *case["flags"]])
            assert code == expected


def test_suppression_visibility_conformance() -> None:
    suite = json.loads(
        (CONFORMANCE_DIR / "suppression-visibility.json").read_text(encoding="utf-8")
    )
    for case in suite["cases"]:
        gov = GovernanceConfig(require_suppression_reason=case["require_suppression_reason"])
        rule_id = case.get("rule_id", "dedup/near-ast-clone")
        directive = parse_directive_comment(case["directive"], line=10)
        assert directive is not None
        assert directive.matches(rule_id)

        raw = Diagnostic(
            rule_id=rule_id,
            severity="error",
            strength="hard",
            file="src/pkg/a.py",
            line=10,
            col=1,
            message="sample",
            fingerprint=make_fingerprint(rule_id, "src/pkg/a.py"),
        )
        res = apply_suppression(raw, directive, gov)
        exp = case["expected"]
        assert res.suppressed is exp["suppressed"]
        assert res.suppression_reason == exp["suppression_reason"]
        assert res.severity == exp["severity"]
        assert res.strength == exp["strength"]
        if not exp["suppression_reason"]:
            assert res.hint is not None


def test_governance_locks_conformance(tmp_path: Path) -> None:
    import tomllib

    suite = json.loads((CONFORMANCE_DIR / "governance-locks.json").read_text(encoding="utf-8"))
    for case in suite["cases"]:
        base_cfg = build_config_from_raw(case["repo_config"], root=tmp_path)
        inline_raw = tomllib.loads(case["inline_metadata_block"])
        merged = apply_inline_metadata(base_cfg, inline_raw)

        # Governance must remain locked
        assert merged.governance == base_cfg.governance

        if case["directive"] is not None:
            directive = parse_directive_comment(case["directive"], line=5)
            raw = Diagnostic(
                rule_id="dedup/similar-signature",
                severity="error",
                strength="hard",
                file="src/pkg/a.py",
                line=5,
                col=1,
                message="sample",
                fingerprint=make_fingerprint("dedup/similar-signature", "src/pkg/a.py"),
            )
            res = apply_suppression(raw, directive, merged.governance)
            assert res.severity == case["expected_severity"]
            assert res.strength == case["expected_strength"]
        else:
            # Non-governance rule override is allowed
            assert merged.effective_rule_level("dedup/similar-signature") == "warn"


def test_coverage_env_masking_conformance(tmp_path: Path) -> None:
    suite = json.loads((CONFORMANCE_DIR / "coverage-env-masking.json").read_text(encoding="utf-8"))
    for case in suite["cases"]:
        expr = ast.parse(case["guard_expr"], mode="eval").body
        val = eval_guard_expr(expr, case["env"])
        assert val is case["expected_guard_value"]

        src = tmp_path / f"{case['id']}.py"
        src.write_text(
            f"def check() -> int:\n"
            f"    if {case['guard_expr']}:\n"
            f"        return 1\n"
            f"    else:\n"
            f"        return 2\n",
            encoding="utf-8",
        )
        mask = analyze_os_coverage_mask(src, env=case["env"])
        assert (3 in mask.inactive_lines) is case["expected_then_branch_masked"]
        assert (5 in mask.inactive_lines) is case["expected_else_branch_masked"]


def test_json_report_matches_schema(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    repo = tmp_path / "sample_repo"
    (repo / "src" / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "pkg" / "a.py").write_text("x = 1  # type: ignore\n", encoding="utf-8")
    (repo / "tests" / "test_a.py").write_text(
        "import pkg.a\n\ndef test_c1_bad():\n    assert True\n",
        encoding="utf-8",
    )

    code = cli_main(["check", str(repo), "--format", "json"])
    assert code == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    jsonschema.validate(instance=payload, schema=schema)


def test_tautological_check_conformance() -> None:
    from pare_py.rules.hygiene import _has_tautological_assert

    case_file = CONFORMANCE_DIR / "tautological-check.json"
    if not case_file.is_file():
        pytest.skip("tautological-check.json not present in sibling pare-spec")
    suite = json.loads(case_file.read_text(encoding="utf-8"))
    for case in suite["cases"]:
        if "expr" not in case:
            continue
        expr = case["expr"]
        stmt = expr if expr.startswith("assert ") else f"assert {expr}"
        fn = ast.parse(f"def test_case(x, got, want):\n    {stmt}\n").body[0]
        assert isinstance(fn, ast.FunctionDef)
        assert (_has_tautological_assert(fn) is not None) is case["expected_violation"]
