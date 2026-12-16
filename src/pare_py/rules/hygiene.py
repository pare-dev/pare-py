"""Test integrity and ad-hoc bypass rules (hygiene/*)."""

from __future__ import annotations

import ast
import io
import re
import tokenize

from pare_py.config import PareConfig
from pare_py.index import IndexedFile, RepoIndex
from pare_py.models import SEVERITY_TO_STRENGTH, Diagnostic, make_fingerprint, normalize_severity

_BYPASS_RE = re.compile(
    r"#\s*(?P<kind>type:\s*ignore|noqa|pylint:\s*disable|pyright:\s*ignore)"
    r"(?P<codes>\[[^\]]+\]|:\s*[A-Za-z0-9_,-]+)?"
    r"(?P<rest>.*)$",
    re.IGNORECASE,
)


def _is_assertion_node(
    node: ast.AST,
    *,
    helper_names: set[str],
) -> bool:
    if isinstance(node, ast.Assert):
        return True
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name):
            if func.id.startswith(("assert_", "verify_", "check_")) or func.id in helper_names:
                return True
        elif isinstance(func, ast.Attribute):
            if (
                func.attr.startswith(("assert_", "assert", "verify_", "check_"))
                or func.attr in helper_names
            ):
                return True
            if (
                isinstance(func.value, ast.Name)
                and func.value.id == "pytest"
                and func.attr in {"raises", "warns", "fail", "approx"}
            ):
                return True
    return False


def _has_tautological_assert(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int] | None:
    for node in ast.walk(fn):
        if not isinstance(node, ast.Assert):
            continue
        test = node.test
        if isinstance(test, ast.Constant) and isinstance(test.value, bool):
            return node.lineno, node.col_offset + 1
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], (ast.Eq, ast.Is))
            and len(test.comparators) == 1
        ):
            left_dump = ast.dump(test.left, include_attributes=False)
            right_dump = ast.dump(test.comparators[0], include_attributes=False)
            if left_dump == right_dump:
                return node.lineno, node.col_offset + 1
    return None


def _scan_ad_hoc_bypasses(ifile: IndexedFile, config: PareConfig) -> list[Diagnostic]:
    level = config.effective_rule_level("hygiene/ad-hoc-bypass")
    if level is None:
        return []
    diags: list[Diagnostic] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(ifile.source).readline))
    except (tokenize.TokenError, IndentationError):
        return []

    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        if tok.string.lstrip("#").strip().startswith("pare:"):
            continue
        m = _BYPASS_RE.search(tok.string)
        if not m:
            continue
        codes = (m.group("codes") or "").strip()
        rest = (m.group("rest") or "").strip()
        # Extract optional rationale after `--` or `#` or non-empty explanation text
        reason: str | None = None
        if "--" in rest:
            candidate = rest.split("--", 1)[1].strip()
            reason = candidate or None
        elif codes and rest:
            reason = rest.lstrip("#-: ").strip() or None

        kind = m.group("kind").strip()
        line, col = tok.start[0], tok.start[1] + 1
        fp = make_fingerprint("hygiene/ad-hoc-bypass", ifile.rel_path, kind, codes or "bare")

        if reason:
            diags.append(
                Diagnostic(
                    rule_id="hygiene/ad-hoc-bypass",
                    severity="note",
                    strength="weak",
                    suppressed=True,
                    suppression_reason=reason,
                    file=ifile.rel_path,
                    line=line,
                    col=col,
                    message=f"Documented ad-hoc bypass `{kind}{codes}`",
                    fingerprint=fp,
                )
            )
        else:
            bypass_hint = (
                "Attach a rationale using `-- <reason>`."
                if codes
                else "Specify the exact error code and attach a rationale using `-- <reason>`."
            )
            if config.governance.require_suppression_reason or level == "error":
                diags.append(
                    Diagnostic(
                        rule_id="hygiene/ad-hoc-bypass",
                        severity="error",
                        strength="hard",
                        suppressed=False,
                        suppression_reason=None,
                        file=ifile.rel_path,
                        line=line,
                        col=col,
                        message=f"Bare/unexplained ad-hoc bypass `{kind}{codes}`",
                        fingerprint=fp,
                        hint=bypass_hint,
                    )
                )
            else:
                diags.append(
                    Diagnostic(
                        rule_id="hygiene/ad-hoc-bypass",
                        severity="warning",
                        strength="strong",
                        suppressed=False,
                        suppression_reason=None,
                        file=ifile.rel_path,
                        line=line,
                        col=col,
                        message=f"Bare/unexplained ad-hoc bypass `{kind}{codes}`",
                        fingerprint=fp,
                        hint=bypass_hint,
                    )
                )
    return diags


def run_hygiene_rules(
    index: RepoIndex,
    config: PareConfig,
    file_configs: dict[str, PareConfig],
) -> list[Diagnostic]:
    """Evaluate hygiene/* rules across test files and ad-hoc bypasses across all files."""
    diagnostics: list[Diagnostic] = []

    # Ad-hoc bypasses apply to all indexed files
    for ifile in index.files:
        fcfg = file_configs.get(ifile.rel_path, config)
        diagnostics.extend(_scan_ad_hoc_bypasses(ifile, fcfg))

    for ifile in index.test_files:
        if ifile.is_conftest:
            continue
        fcfg = file_configs.get(ifile.rel_path, config)
        helper_names = set(index.assert_helpers) | set(fcfg.extra_assert_calls)
        tracker_res = [re.compile(p) for p in fcfg.forbidden_name_patterns]

        # 1. hygiene/untargeted-test (file-level)
        untargeted_level = fcfg.effective_rule_level("hygiene/untargeted-test")
        if untargeted_level is not None and index.package_names:
            uses_pkg = any(pkg in ifile.source for pkg in index.package_names)
            uses_fixture = any(
                arg.arg in index.conftest_fixtures
                for fn in ifile.functions
                if fn.name.startswith("test_") and fn.node is not None
                for arg in fn.node.args.args
            )
            if (
                not uses_pkg
                and not uses_fixture
                and any(fn.name.startswith("test_") for fn in ifile.functions)
            ):
                sev = normalize_severity(untargeted_level)
                diagnostics.append(
                    Diagnostic(
                        rule_id="hygiene/untargeted-test",
                        severity=sev,
                        strength=SEVERITY_TO_STRENGTH[sev],
                        file=ifile.rel_path,
                        line=1,
                        col=1,
                        message=(
                            f"Test file '{ifile.rel_path}' does not reference any "
                            f"discovered package ({', '.join(sorted(index.package_names))})"
                        ),
                        fingerprint=make_fingerprint("hygiene/untargeted-test", ifile.rel_path),
                        hint=(
                            "Import or exercise the target package, or inject it "
                            "via a conftest.py fixture."
                        ),
                    )
                )

        # Per-test-function checks
        for fn in ifile.functions:
            if not fn.name.startswith("test_") or fn.node is None:
                continue

            # 2. hygiene/tracker-test-name
            tracker_level = fcfg.effective_rule_level("hygiene/tracker-test-name")
            if tracker_level is not None and any(r.search(fn.name) for r in tracker_res):
                sev = normalize_severity(tracker_level)
                diagnostics.append(
                    Diagnostic(
                        rule_id="hygiene/tracker-test-name",
                        severity=sev,
                        strength=SEVERITY_TO_STRENGTH[sev],
                        file=ifile.rel_path,
                        line=fn.line,
                        col=fn.col,
                        message=(
                            f"Test '{fn.qualname}' uses a forbidden tracker/scratch name prefix"
                        ),
                        fingerprint=make_fingerprint(
                            "hygiene/tracker-test-name", ifile.rel_path, fn.qualname
                        ),
                        hint="Rename the test to describe the behavior under test.",
                    )
                )

            # 3. hygiene/assertionless-test
            assert_level = fcfg.effective_rule_level("hygiene/assertionless-test")
            if assert_level is not None:
                has_assert = any(
                    _is_assertion_node(n, helper_names=helper_names) for n in ast.walk(fn.node)
                )
                if not has_assert:
                    sev = normalize_severity(assert_level)
                    diagnostics.append(
                        Diagnostic(
                            rule_id="hygiene/assertionless-test",
                            severity=sev,
                            strength=SEVERITY_TO_STRENGTH[sev],
                            file=ifile.rel_path,
                            line=fn.line,
                            col=fn.col,
                            message=f"Test '{fn.qualname}' contains no recognized assertions",
                            fingerprint=make_fingerprint(
                                "hygiene/assertionless-test", ifile.rel_path, fn.qualname
                            ),
                            hint=(
                                "Add an `assert`, `pytest.raises`, or register custom helpers "
                                "in `extra_assert_calls`."
                            ),
                        )
                    )

            # 4. hygiene/tautological-check
            taut_level = fcfg.effective_rule_level("hygiene/tautological-check")
            if taut_level is not None:
                taut_pos = _has_tautological_assert(fn.node)
                if taut_pos is not None:
                    sev = normalize_severity(taut_level)
                    diagnostics.append(
                        Diagnostic(
                            rule_id="hygiene/tautological-check",
                            severity=sev,
                            strength=SEVERITY_TO_STRENGTH[sev],
                            file=ifile.rel_path,
                            line=taut_pos[0],
                            col=taut_pos[1],
                            message=f"Test '{fn.qualname}' contains a tautological assertion",
                            fingerprint=make_fingerprint(
                                "hygiene/tautological-check", ifile.rel_path, fn.qualname
                            ),
                            hint=(
                                "Assert a real behavioral postcondition instead of "
                                "a constant or self-equality."
                            ),
                        )
                    )

    return diagnostics


__all__ = ["run_hygiene_rules"]
