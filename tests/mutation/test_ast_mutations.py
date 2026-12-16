"""Deterministic stdlib AST mutation test suite targeting critical decision logic in src/pare_py/."""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"

# Targeted critical decision sites: (rel_src_path, function_name, test_file)
MUTATION_TARGETS: list[tuple[str, str, str]] = [
    ("pare_py/config.py", "effective_rule_level", "tests/unit/test_config_and_governance.py"),
    ("pare_py/directives.py", "apply_suppression", "tests/conformance/test_spec_conformance.py"),
    ("pare_py/rules/dag.py", "_find_cycles", "tests/unit/test_dag_rules.py"),
    ("pare_py/rules/dedup.py", "_apply_burst_circuit_breaker", "tests/unit/test_dedup_rules.py"),
    (
        "pare_py/rules/hygiene.py",
        "_has_tautological_assert",
        "tests/unit/test_hygiene_and_python_rules.py",
    ),
    ("pare_py/rules/coverage.py", "is_branch_inactive", "tests/unit/test_coverage_mask.py"),
    ("pare_py/report.py", "filter_baseline", "tests/unit/test_report_and_baseline.py"),
]


def _mutate_first_decision(func_node: ast.FunctionDef) -> list[tuple[str, ast.FunctionDef]]:
    """Generate deterministic mutants for comparison and boolean operators inside *func_node*."""
    mutants: list[tuple[str, ast.FunctionDef]] = []

    # Collect mutable Compare and BoolOp sites
    sites: list[tuple[str, int]] = []
    for idx, node in enumerate(ast.walk(func_node)):
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            if isinstance(
                op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)
            ):
                sites.append(("cmp", idx))
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            sites.append(("bool", idx))

    # Cap to 2 distinct high-signal mutants per target function so the suite stays fast & deterministic
    for kind, target_idx in sites[:2]:
        cloned = deepcopy(func_node)
        for idx, node in enumerate(ast.walk(cloned)):
            if idx != target_idx:
                continue
            if kind == "cmp" and isinstance(node, ast.Compare):
                op = node.ops[0]
                if isinstance(op, ast.Eq):
                    node.ops[0] = ast.NotEq()
                elif isinstance(op, ast.NotEq):
                    node.ops[0] = ast.Eq()
                elif isinstance(op, ast.Lt):
                    node.ops[0] = ast.GtE()
                elif isinstance(op, ast.LtE):
                    node.ops[0] = ast.Gt()
                elif isinstance(op, ast.Gt):
                    node.ops[0] = ast.LtE()
                elif isinstance(op, ast.GtE):
                    node.ops[0] = ast.Lt()
                elif isinstance(op, ast.In):
                    node.ops[0] = ast.NotIn()
                elif isinstance(op, ast.NotIn):
                    node.ops[0] = ast.In()
                mutants.append((f"{func_node.name}@cmp#{target_idx}", cloned))
            elif kind == "bool" and isinstance(node, ast.BoolOp):
                node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
                mutants.append((f"{func_node.name}@bool#{target_idx}", cloned))
            break
    return mutants


def _replace_function_in_tree(
    tree: ast.Module, func_name: str, replacement: ast.FunctionDef
) -> ast.Module:
    new_tree = deepcopy(tree)

    class _Replacer(ast.NodeTransformer):
        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
            if node.name == func_name:
                return replacement
            return self.generic_visit(node)

    return _Replacer().visit(new_tree)


def test_deterministic_ast_mutations_achieve_100_percent_kill_score(tmp_path: Path) -> None:
    survived: list[str] = []
    total_mutants = 0

    for rel_src, func_name, test_file in MUTATION_TARGETS:
        orig_file = SRC_DIR / rel_src
        source = orig_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(orig_file))

        target_fn: ast.FunctionDef | None = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == func_name:
                target_fn = node
                break
        assert target_fn is not None, f"Function {func_name} not found in {rel_src}"

        mutants = _mutate_first_decision(target_fn)
        assert mutants, f"No mutants generated for {rel_src}:{func_name}"

        for label, mutated_fn in mutants:
            total_mutants += 1
            mut_src_root = tmp_path / label.replace("@", "_").replace("#", "_")
            shutil.copytree(SRC_DIR / "pare_py", mut_src_root / "pare_py")
            mutated_tree = _replace_function_in_tree(tree, func_name, mutated_fn)
            ast.fix_missing_locations(mutated_tree)
            (mut_src_root / rel_src).write_text(ast.unparse(mutated_tree) + "\n", encoding="utf-8")

            env = dict(os.environ)
            env["PYTHONPATH"] = str(mut_src_root)
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-x", str(REPO_ROOT / test_file)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                survived.append(f"{rel_src}:{label} survived {test_file}")

    assert total_mutants >= 10
    assert survived == [], f"Surviving mutants ({len(survived)}/{total_mutants}):\n" + "\n".join(
        survived
    )
