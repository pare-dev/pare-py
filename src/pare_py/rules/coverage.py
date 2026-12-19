"""Platform- and environment-aware static branch masking and coverage governance (coverage/*)."""

from __future__ import annotations

import ast
import contextlib
import json
import os
import platform
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pare_py.config import ConfigError, PareConfig
from pare_py.index import RepoIndex
from pare_py.models import (
    SEVERITY_TO_STRENGTH,
    CoverageSummary,
    Diagnostic,
    FileCoverageSummary,
    make_fingerprint,
    normalize_severity,
)


@dataclass(frozen=True)
class OsCoverageMask:
    """Inactive lines and branch-arc guards for statically unreachable branches."""

    inactive_lines: frozenset[int]
    always_true_if_bodies: dict[int, tuple[int, int]]
    ternary_guard_lines: frozenset[int]

    def is_branch_inactive(self, src: int, dst: int) -> bool:
        """Return True if a coverage.py branch arc (src -> dst) belongs to an inactive branch."""
        if src in self.inactive_lines or dst in self.inactive_lines:
            return True
        body_span = self.always_true_if_bodies.get(src)
        if body_span is not None:
            b_start, b_end = body_span
            if not (b_start <= dst <= b_end):
                return True
        return bool(src in self.ternary_guard_lines and dst in self.ternary_guard_lines)


def build_default_env() -> dict[str, Any]:
    """Infer default host runtime constants for [rules.coverage.env]."""
    env: dict[str, Any] = {
        "sys.platform": sys.platform,
        "os.name": os.name,
        "platform.system()": platform.system(),
        "sys.version_info": tuple(sys.version_info[:3]),
    }
    get_android = getattr(sys, "getandroidapilevel", None)
    if callable(get_android):
        with contextlib.suppress(Exception):
            env["sys.getandroidapilevel()"] = int(get_android())
    return env


def _expr_line_span(node: ast.AST) -> set[int]:
    start = getattr(node, "lineno", None)
    if start is None:
        return set()
    end = getattr(node, "end_lineno", start) or start
    decs = getattr(node, "decorator_list", None)
    if decs:
        start = min(start, *(d.lineno for d in decs))
    return set(range(start, end + 1))


def _stmt_start_line(stmt: ast.stmt) -> int:
    start = stmt.lineno
    decs = getattr(stmt, "decorator_list", None)
    if decs:
        start = min(start, *(d.lineno for d in decs))
    return start


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


def _eval_static_value(
    node: ast.AST,
    env: dict[str, Any],
    aliases: dict[str, Any],
) -> tuple[bool, Any]:
    """Evaluate a static expression to (known, value). Unknown returns (False, None)."""
    if isinstance(node, ast.Constant):
        return True, node.value

    if isinstance(node, (ast.Tuple, ast.List)):
        items: list[Any] = []
        for elt in node.elts:
            ok, val = _eval_static_value(elt, env, aliases)
            if not ok:
                return False, None
            items.append(val)
        return True, tuple(items) if isinstance(node, ast.Tuple) else items

    if isinstance(node, ast.Name):
        if node.id in aliases:
            return True, aliases[node.id]
        if node.id in env:
            return True, env[node.id]
        return False, None

    if isinstance(node, ast.Attribute):
        dotted = _dotted_name(node)
        if dotted is not None and dotted in env:
            return True, env[dotted]
        return False, None

    if isinstance(node, ast.Call):
        if not node.args and not node.keywords:
            dotted = _dotted_name(node.func)
            if dotted is not None:
                call_key = f"{dotted}()"
                if call_key in env:
                    return True, env[call_key]
            # Handle .lower() on a known string
            if isinstance(node.func, ast.Attribute) and node.func.attr == "lower":
                ok, base_val = _eval_static_value(node.func.value, env, aliases)
                if ok and isinstance(base_val, str):
                    return True, base_val.lower()
        # Handle .startswith(...) on a known string
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and len(node.args) == 1
            and not node.keywords
        ):
            ok_base, base_val = _eval_static_value(node.func.value, env, aliases)
            ok_arg, arg_val = _eval_static_value(node.args[0], env, aliases)
            if (
                ok_base
                and ok_arg
                and isinstance(base_val, str)
                and (
                    isinstance(arg_val, str)
                    or (isinstance(arg_val, tuple) and all(isinstance(x, str) for x in arg_val))
                )
            ):
                return True, base_val.startswith(arg_val)
        return False, None

    if (
        isinstance(node, ast.BoolOp)
        and isinstance(node.op, ast.Or)
        and len(node.values) == 2
        and not isinstance(node.values[1], ast.Constant)
    ):
        # Support DI fallback pattern: `platform_override or sys.platform`
        ok_l, _ = _eval_static_value(node.values[0], env, aliases)
        ok_r, right_val = _eval_static_value(node.values[1], env, aliases)
        if not ok_l and ok_r and isinstance(right_val, str):
            return True, right_val
        return False, None

    return False, None


def eval_guard_expr(
    node: ast.AST,
    env: dict[str, Any],
    aliases: dict[str, Any] | None = None,
) -> bool | None:
    """Three-valued static guard evaluator: returns True, False, or None (unknown)."""
    alias_map = aliases if aliases is not None else {}

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = eval_guard_expr(node.operand, env, alias_map)
        return None if inner is None else (not inner)

    if isinstance(node, ast.BoolOp):
        vals = [eval_guard_expr(v, env, alias_map) for v in node.values]
        if isinstance(node.op, ast.And):
            if any(v is False for v in vals):
                return False
            if all(v is True for v in vals):
                return True
            return None
        if any(v is True for v in vals):
            return True
        if all(v is False for v in vals):
            return False
        return None

    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        ok_l, left = _eval_static_value(node.left, env, alias_map)
        ok_r, right = _eval_static_value(node.comparators[0], env, alias_map)
        if not (ok_l and ok_r):
            return None
        op = node.ops[0]
        try:
            if isinstance(op, ast.Eq):
                return bool(left == right)
            if isinstance(op, ast.NotEq):
                return bool(left != right)
            if isinstance(op, ast.Lt):
                return bool(left < right)
            if isinstance(op, ast.LtE):
                return bool(left <= right)
            if isinstance(op, ast.Gt):
                return bool(left > right)
            if isinstance(op, ast.GtE):
                return bool(left >= right)
            if isinstance(op, ast.In):
                return bool(left in right)
            if isinstance(op, ast.NotIn):
                return bool(left not in right)
            if isinstance(op, ast.Is):
                return bool(left is right)
            return bool(left is not right)
        except TypeError:
            return None

    ok, val = _eval_static_value(node, env, alias_map)
    if ok and isinstance(val, bool):
        return val
    return None


def _collect_assigned_names(stmts: list[ast.stmt]) -> set[str]:
    """Collect all variable names assigned anywhere within *stmts* (excluding nested defs)."""
    assigned: set[str] = set()

    def _walk(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assigned.add(node.name)
            return
        if isinstance(node, ast.Assign):
            for t in node.targets:
                for sub in ast.walk(t):
                    if isinstance(sub, ast.Name):
                        assigned.add(sub.id)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if isinstance(node.target, ast.Name):
                assigned.add(node.target.id)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    assigned.add(sub.id)
        for child in ast.iter_child_nodes(node):
            _walk(child)

    for st in stmts:
        _walk(st)
    return assigned


def analyze_os_coverage_mask(
    source_path: Path,
    *,
    env: dict[str, Any] | None = None,
    host_platform: str | None = None,
    host_os_name: str | None = None,
    host_system: str | None = None,
) -> OsCoverageMask:
    """Return inactive lines and branch-arc guards for branches unreachable under *env*."""
    empty = OsCoverageMask(frozenset(), {}, frozenset())
    if not source_path.is_file():
        return empty
    try:
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, SyntaxError, RecursionError):
        return empty

    effective_env = build_default_env() if env is None else dict(env)
    if host_platform is not None:
        effective_env["sys.platform"] = host_platform
    if host_os_name is not None:
        effective_env["os.name"] = host_os_name
    if host_system is not None:
        effective_env["platform.system()"] = host_system

    inactive: set[int] = set()
    always_true_if_bodies: dict[int, tuple[int, int]] = {}
    ternary_guard_lines: set[int] = set()

    def _add_stmts(stmts: list[ast.stmt]) -> None:
        for st in stmts:
            inactive.update(_expr_line_span(st))

    def _visit_exprs(node: ast.AST, aliases: dict[str, Any]) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.IfExp):
                res = eval_guard_expr(sub.test, effective_env, aliases)
                if res is not None:
                    test_lines = _expr_line_span(sub.test)
                    body_lines = _expr_line_span(sub.body)
                    else_lines = _expr_line_span(sub.orelse)
                    if res is False:
                        inactive.update(body_lines - test_lines - else_lines)
                    else:
                        inactive.update(else_lines - test_lines - body_lines)
                    ternary_guard_lines.update(_expr_line_span(sub))

    def _visit_block(stmts: list[ast.stmt], parent_aliases: dict[str, Any]) -> None:
        aliases = dict(parent_aliases)
        for idx, stmt in enumerate(stmts):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _visit_block(stmt.body, aliases)
                continue

            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                _visit_exprs(stmt.value, aliases)
                name = stmt.targets[0].id
                ok_val, val = _eval_static_value(stmt.value, effective_env, aliases)
                if ok_val:
                    aliases[name] = val
                else:
                    bool_val = eval_guard_expr(stmt.value, effective_env, aliases)
                    if bool_val is not None:
                        aliases[name] = bool_val
                    else:
                        aliases.pop(name, None)
                continue

            if (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.value is not None
            ):
                _visit_exprs(stmt.value, aliases)
                name = stmt.target.id
                ok_val, val = _eval_static_value(stmt.value, effective_env, aliases)
                if ok_val:
                    aliases[name] = val
                else:
                    bool_val = eval_guard_expr(stmt.value, effective_env, aliases)
                    if bool_val is not None:
                        aliases[name] = bool_val
                    else:
                        aliases.pop(name, None)
                continue

            if isinstance(stmt, ast.If):
                _visit_exprs(stmt.test, aliases)
                res = eval_guard_expr(stmt.test, effective_env, aliases)
                if res is False:
                    _add_stmts(stmt.body)
                    _visit_block(stmt.orelse, aliases)
                    for name in _collect_assigned_names(stmt.orelse):
                        aliases.pop(name, None)
                elif res is True:
                    _add_stmts(stmt.orelse)
                    b_start = _stmt_start_line(stmt.body[0])
                    b_end = max(getattr(s, "end_lineno", s.lineno) or s.lineno for s in stmt.body)
                    for ln in _expr_line_span(stmt.test) | {stmt.lineno}:
                        always_true_if_bodies[ln] = (b_start, b_end)
                    _visit_block(stmt.body, aliases)
                    for name in _collect_assigned_names(stmt.body):
                        aliases.pop(name, None)
                    if stmt.body and isinstance(
                        stmt.body[-1], (ast.Return, ast.Raise, ast.Break, ast.Continue)
                    ):
                        _add_stmts(stmts[idx + 1 :])
                        break
                else:
                    _visit_block(stmt.body, aliases)
                    _visit_block(stmt.orelse, aliases)
                    for name in _collect_assigned_names(stmt.body) | _collect_assigned_names(
                        stmt.orelse
                    ):
                        aliases.pop(name, None)
                continue

            _visit_exprs(stmt, aliases)
            mutated: set[str] = set()
            for child_body in ("body", "orelse", "finalbody"):
                sub_stmts = getattr(stmt, child_body, None)
                if isinstance(sub_stmts, list) and sub_stmts and isinstance(sub_stmts[0], ast.stmt):
                    _visit_block(sub_stmts, aliases)
                    mutated.update(_collect_assigned_names(sub_stmts))
            if isinstance(stmt, ast.Try):
                for handler in stmt.handlers:
                    _visit_block(handler.body, aliases)
                    mutated.update(_collect_assigned_names(handler.body))
            for name in mutated:
                aliases.pop(name, None)

    _visit_block(tree.body, {})

    # Exclude bodies of module-level private helpers whose only references lie in inactive blocks.
    private_fns: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        stmt.name: stmt
        for stmt in tree.body
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("_")
    }
    if private_fns:
        fn_spans = {name: _expr_line_span(fn) for name, fn in private_fns.items()}
        refs: dict[str, set[int]] = {name: set() for name in private_fns}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Name)
                and node.id in refs
                and node.lineno not in fn_spans[node.id]
            ):
                refs[node.id].add(node.lineno)
        changed = True
        while changed:
            changed = False
            for name, fn in private_fns.items():
                ref_lines = refs[name]
                if ref_lines and ref_lines.issubset(inactive):
                    before = len(inactive)
                    _add_stmts(fn.body)
                    changed = changed or len(inactive) > before

    return OsCoverageMask(
        inactive_lines=frozenset(inactive),
        always_true_if_bodies=always_true_if_bodies,
        ternary_guard_lines=frozenset(ternary_guard_lines),
    )


def format_line_ranges(lines: list[int] | set[int]) -> str:
    """Format sorted line numbers into compact ranges like '10-12, 15, 20-22'."""
    if not lines:
        return ""
    ordered = sorted(set(lines))
    ranges: list[str] = []
    start = prev = ordered[0]
    for ln in ordered[1:]:
        if ln == prev + 1:
            prev = ln
        else:
            ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
            start = prev = ln
    ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
    return ", ".join(ranges)


def run_coverage_rules_with_summary(
    index: RepoIndex, config: PareConfig
) -> tuple[list[Diagnostic], CoverageSummary | None]:
    """Evaluate coverage/* rules and build a default per-file CoverageSummary when ingested."""
    proj_level = config.effective_rule_level("coverage/project-floor")
    file_level = config.effective_rule_level("coverage/file-floor")
    if proj_level is None and file_level is None:
        return [], None

    artifact_path = (index.root / config.coverage_artifact).resolve()
    if not artifact_path.is_file():
        return [], None

    try:
        payload = json.loads(artifact_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Corrupted coverage artifact {artifact_path}: {exc}") from exc

    files_data = payload.get("files") if isinstance(payload, dict) else None
    if not isinstance(files_data, dict):
        raise ConfigError(f"Invalid coverage artifact schema in {artifact_path}")

    env = build_default_env()
    env.update(config.coverage_env)

    diagnostics: list[Diagnostic] = []
    file_summaries: list[FileCoverageSummary] = []
    total_lines_cov = 0
    total_lines_num = 0
    total_branches_cov = 0
    total_branches_num = 0
    total_covered = 0
    total_num = 0

    for rel_key, fdata in sorted(files_data.items()):
        if not isinstance(fdata, dict):
            continue
        source_path = (index.root / rel_key).resolve()
        mask = analyze_os_coverage_mask(source_path, env=env)

        executed = set(fdata.get("executed_lines", []))
        missing = set(fdata.get("missing_lines", [])) - mask.inactive_lines
        executed_branches = [
            tuple(b)
            for b in fdata.get("executed_branches", [])
            if isinstance(b, list) and len(b) == 2
        ]
        missing_branches = [
            tuple(b)
            for b in fdata.get("missing_branches", [])
            if isinstance(b, list) and len(b) == 2 and not mask.is_branch_inactive(b[0], b[1])
        ]

        lines_cov = len(executed)
        lines_tot = lines_cov + len(missing)
        line_pct = 100.0 if lines_tot == 0 else (lines_cov / lines_tot) * 100.0

        br_cov = len(executed_branches)
        br_tot = br_cov + len(missing_branches)
        br_pct = 100.0 if br_tot == 0 else (br_cov / br_tot) * 100.0

        total_lines_cov += lines_cov
        total_lines_num += lines_tot
        total_branches_cov += br_cov
        total_branches_num += br_tot

        covered = lines_cov + br_cov
        denom = lines_tot + br_tot
        total_covered += covered
        total_num += denom
        pct = 100.0 if denom == 0 else (covered / denom) * 100.0

        norm_rel = rel_key.replace("\\", "/")
        file_summaries.append(
            FileCoverageSummary(
                file=norm_rel,
                lines_covered=lines_cov,
                lines_total=lines_tot,
                line_percent=line_pct,
                branches_covered=br_cov,
                branches_total=br_tot,
                branch_percent=br_pct,
                uncovered_lines=sorted(missing),
            )
        )

        if file_level is not None and pct < config.file_min:
            sev = normalize_severity(file_level)
            first_missing = min(missing) if missing else 1
            diagnostics.append(
                Diagnostic(
                    rule_id="coverage/file-floor",
                    severity=sev,
                    strength=SEVERITY_TO_STRENGTH[sev],
                    file=norm_rel,
                    line=first_missing,
                    col=1,
                    message=(
                        f"File coverage {pct:.1f}% is below floor {config.file_min:.1f}% "
                        f"(missing lines: {format_line_ranges(missing) or 'branch-only'})"
                    ),
                    fingerprint=make_fingerprint("coverage/file-floor", norm_rel),
                    hint="Add tests for active branches or configure [rules.coverage.env].",
                )
            )

    proj_pct = 100.0 if total_num == 0 else (total_covered / total_num) * 100.0
    if proj_level is not None and proj_pct < config.project_min:
        sev = normalize_severity(proj_level)
        diagnostics.append(
            Diagnostic(
                rule_id="coverage/project-floor",
                severity=sev,
                strength=SEVERITY_TO_STRENGTH[sev],
                file=config.coverage_artifact,
                line=1,
                col=1,
                message=(
                    f"Project coverage {proj_pct:.1f}% is below floor {config.project_min:.1f}%"
                ),
                fingerprint=make_fingerprint("coverage/project-floor", config.coverage_artifact),
                hint="Increase test coverage or adjust [rules.coverage].project_min.",
            )
        )

    cov_summary = CoverageSummary(
        files=file_summaries,
        lines_covered=total_lines_cov,
        lines_total=total_lines_num,
        line_percent=100.0 if total_lines_num == 0 else (total_lines_cov / total_lines_num) * 100.0,
        branches_covered=total_branches_cov,
        branches_total=total_branches_num,
        branch_percent=(
            100.0 if total_branches_num == 0 else (total_branches_cov / total_branches_num) * 100.0
        ),
    )
    return diagnostics, cov_summary


def run_coverage_rules(index: RepoIndex, config: PareConfig) -> list[Diagnostic]:
    """Evaluate coverage/project-floor and coverage/file-floor against coverage.json if present."""
    return run_coverage_rules_with_summary(index, config)[0]


__all__ = [
    "OsCoverageMask",
    "analyze_os_coverage_mask",
    "build_default_env",
    "eval_guard_expr",
    "format_line_ranges",
    "run_coverage_rules",
    "run_coverage_rules_with_summary",
]
