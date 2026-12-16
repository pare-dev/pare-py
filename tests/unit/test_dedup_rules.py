"""Unit tests for structural deduplication rules (dedup/*) and burst circuit-breaker."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from pare_py.rules.dedup import _jaccard


def test_jaccard_helper_edge_cases() -> None:
    assert _jaccard(frozenset(), frozenset()) == 1.0
    assert _jaccard(frozenset({"a"}), frozenset()) == 0.0


def test_dedup_exact_clone_and_burst_boundary(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    body = "    a = x + 1\n    return a * 2\n"
    write_files(
        tmp_repo,
        {
            "pare.toml": "version = 1\n[rules.dedup]\nmin_statements = 2\nburst_threshold = 2\n",
            "src/pkg/c.py": "\n".join(f"def fn_{i}(x):\n{body}" for i in range(3)),
        },
    )
    # 2 duplicates == threshold -> NOT collapsed (exit 1)
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 1
    exact_2 = [d for d in json.loads(out)["diagnostics"] if d["rule_id"] == "dedup/exact-ast-clone"]
    assert len(exact_2) == 2

    # 3 duplicates > threshold -> collapsed into 1 summary warning (exit 0)
    write_files(tmp_repo, {"src/pkg/c.py": "\n".join(f"def fn_{i}(x):\n{body}" for i in range(4))})
    code2, out2, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code2 == 0
    exact_3 = [
        d for d in json.loads(out2)["diagnostics"] if d["rule_id"] == "dedup/exact-ast-clone"
    ]
    assert len(exact_3) == 1
    assert "Burst circuit-breaker" in exact_3[0]["message"]


def test_dedup_near_clone_similar_signature_and_duplicate_symbol(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": (
                "version = 1\n[rules.dedup]\nmin_statements = 3\njaccard_threshold = 0.5\n"
                "name_similarity_threshold = 0.7\nparam_jaccard_threshold = 0.5\n"
            ),
            "src/pkg/a.py": (
                "def compute_total(alpha, beta):\n"
                "    x = alpha + beta\n"
                "    y = x * 2\n"
                "    return y + 1\n"
                "def shared_helper(v):\n    return v\n"
            ),
            "src/pkg/b.py": (
                "def compute_totals(alpha, beta):\n"
                "    x = alpha + beta\n"
                "    y = x * 3\n"
                "    z = y - 1\n"
                "    return z\n"
                "def shared_helper(v):\n    return v + 1\n"
            ),
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    ids = {d["rule_id"] for d in json.loads(out)["diagnostics"]}
    assert "dedup/similar-signature" in ids
    assert "dedup/duplicate-symbol" in ids

    # method_mode flags
    assert run_cli(["check", str(tmp_repo), "--dedup-methods", "off"])[0] == 0
    assert run_cli(["check", str(tmp_repo), "--dedup-methods", "ignore-overrides"])[0] == 0


def test_dedup_methods_override_and_near_clone(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": (
                "version = 1\n[rules.dedup]\nmin_statements = 4\njaccard_threshold = 0.6\n"
                "exact-ast-clone = 'off'\nsimilar-signature = 'off'\nduplicate-symbol = 'off'\n"
            ),
            "src/pkg/m.py": (
                "from typing import override\n"
                "class Base:\n"
                "    def work(self, x):\n"
                "        a = x + 1\n"
                "        b = a * 2\n"
                "        c = b + 3\n"
                "        return c\n"
                "class Sub(Base):\n"
                "    @override\n"
                "    def work(self, x):\n"
                "        a = x + 1\n"
                "        b = a * 2\n"
                "        c = b + 3\n"
                "        d = c + 4\n"
                "        return d\n"
            ),
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    assert any(d["rule_id"] == "dedup/near-ast-clone" for d in json.loads(out)["diagnostics"])
    assert run_cli(["check", str(tmp_repo), "--dedup-methods", "off"])[0] == 0
    assert run_cli(["check", str(tmp_repo), "--dedup-methods", "ignore-overrides"])[0] == 0


def test_dedup_disabled_rules_private_same_file_and_signature_edge_cases(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": "version = 1\n[rules.dedup]\nmin_statements = 3\njaccard_threshold = 0.6\n",
            "src/pkg/x.py": (
                "def _private_fn():\n    return 1\n"
                "def do_alpha():\n    return 1\n"
                "def do_alphas():\n    return 2\n"
                "def calc_item(alpha):\n    return alpha\n"
                "def calc_items(alpha, beta, gamma, delta):\n    return alpha + beta + gamma + delta\n"
                "def dup_local(v):\n    return v\n"
                "def dup_local(v):\n    return v + 1\n"
                "class C1:\n    def run_a(self, v):\n        return v\n"
                "class C2:\n    def run_b(self, v):\n        return v\n"
                "def exact_1(x):\n    a = x + 1\n    b = a + 2\n    return b\n"
                "def exact_2(y):\n    a = y + 1\n    b = a + 2\n    return b\n"
                "def near_1(x):\n    a = x + 1\n    b = a + 2\n    c = b + 3\n    return c\n"
                "def near_2(x):\n    a = x + 1\n    b = a + 2\n    c = b + 3\n    d = c + 4\n    return d\n"
                "def short_y(x):\n    a = x + 1\n    del a\n    yield x\n"
                "def med_y(x):\n    a = [x]\n    b = {x}\n    yield (a, b)\n"
                "def long_y(x):\n    a = x + 1\n    b = a * 2\n    c = b - 3\n    d = c / 4\n    e = d // 5\n    f = e % 6\n    g = f ** 7\n    h = g | 8\n    del a\n    yield h\n"
            ),
            "src/pkg/y.py": "def dup_local(v):\n    return v + 2\n",
        },
    )
    # Run with all dedup rules enabled (exercises private, same-file dup, zero-param, disjoint-param, cross-class)
    code_on, _out_on, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code_on == 1

    # Run with all dedup rules disabled (exercises level is None skips for all 4 dedup rules)
    code_off, out_off, _ = run_cli(
        ["check", str(tmp_repo), "--format", "json", "--ignore", "dedup/*"]
    )
    assert code_off == 0
    assert not any(d["rule_id"].startswith("dedup/") for d in json.loads(out_off)["diagnostics"])


def test_dedup_ignores_entrypoint_main_and_symmetric_crud_pairs(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "pare.toml": "version = 1\n[rules.dedup]\nignore_symbols = ['main', 'cli']\n",
            "src/pkg/a.py": (
                "def main():\n    return 0\n"
                "def mask_value(secret, token):\n"
                "    if not secret:\n        return ''\n"
                "    return '*' * len(token)\n"
            ),
            "src/pkg/b.py": (
                "def main():\n    return 1\n"
                "def unmask_value(secret, token):\n"
                "    for ch in token:\n        secret = secret.replace(ch, '')\n"
                "    return {secret: len(token)}\n"
            ),
        },
    )
    code, out, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code == 0
    ids = {d["rule_id"] for d in json.loads(out)["diagnostics"]}
    assert "dedup/duplicate-symbol" not in ids
    assert "dedup/similar-signature" not in ids
