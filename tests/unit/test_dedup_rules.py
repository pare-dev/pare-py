"""Unit tests for structural deduplication rules (dedup/*) and burst circuit-breaker."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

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
    exact_3 = [d for d in json.loads(out2)["diagnostics"] if d["rule_id"] == "dedup/exact-ast-clone"]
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
