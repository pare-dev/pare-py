"""Memory and scale stress tests for pare-py single-pass indexing, DAG, dedup, and coverage."""

from __future__ import annotations

import gc
import json
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path

import pytest

from pare_py.config import PareConfig
from pare_py.index import RepoIndex, build_repo_index
from pare_py.rules import run_all_rules
from pare_py.rules.coverage import run_coverage_rules


@pytest.mark.memory
def test_repeated_sequential_runs_no_ast_retention_leak(tmp_path: Path) -> None:
    """Run pare-py check 5 times over 250 modules and verify negligible heap growth between run 2 and run 5."""
    src = tmp_path / "src" / "bigpkg"
    src.mkdir(parents=True)
    (src / "__init__.py").write_text("", encoding="utf-8")
    for idx in range(250):
        imp = f"import bigpkg.mod_{idx - 1}\n" if idx > 0 else ""
        (src / f"mod_{idx}.py").write_text(
            f"{imp}def compute_{idx}(val: int) -> int:\n    return val + {idx}\n",
            encoding="utf-8",
        )

    cfg = PareConfig(root=tmp_path)
    gc.collect()
    tracemalloc.start()
    samples: list[int] = []
    try:
        for _ in range(5):
            index = build_repo_index(cfg)
            diags = run_all_rules(index, cfg)
            assert isinstance(diags, list)
            del index, diags
            gc.collect()
            current, _peak = tracemalloc.get_traced_memory()
            samples.append(current)
    finally:
        tracemalloc.stop()

    growth_bytes = samples[4] - samples[1]
    assert growth_bytes < 5 * 1024 * 1024, (
        f"Heap grew by {growth_bytes / (1024 * 1024):.2f} MiB between runs 2 and 5"
    )


@pytest.mark.memory
def test_dense_300_module_import_dag_check_affected_and_map(
    tmp_path: Path,
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    """300-module layered DAG with fan-out chains: verify check, affected, and map --symbols stay bounded."""
    src = tmp_path / "src" / "densepkg"
    tests_dir = tmp_path / "tests"
    src.mkdir(parents=True)
    tests_dir.mkdir(parents=True)
    (src / "__init__.py").write_text("", encoding="utf-8")

    for idx in range(300):
        imports = []
        if idx > 0:
            imports.append(f"import densepkg.m_{idx - 1}")
        if idx >= 5:
            imports.append(f"import densepkg.m_{idx - 5}")
        if idx >= 15:
            imports.append(f"import densepkg.m_{idx - 15}")
        imp_block = "\n".join(imports) + ("\n" if imports else "")
        (src / f"m_{idx}.py").write_text(
            f"{imp_block}CONST_{idx} = {idx}\n",
            encoding="utf-8",
        )
    (tests_dir / "test_tip.py").write_text(
        "import densepkg.m_299\ndef test_tip():\n    assert densepkg.m_299.CONST_299 == 299\n",
        encoding="utf-8",
    )

    tracemalloc.start()
    start = time.perf_counter()
    try:
        code_chk, _out_chk, _ = run_cli(["check", str(tmp_path), "--format", "json"])
        code_aff, out_aff, _ = run_cli(["affected", str(src / "m_0.py")])
        code_map, out_map, _ = run_cli(["map", str(tmp_path), "--symbols", "--format", "json"])
        elapsed = time.perf_counter() - start
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert code_chk == 0
    assert code_aff == 0 and "tests/test_tip.py" in out_aff
    assert code_map == 0 and len(json.loads(out_map)["symbols"]) >= 300
    assert elapsed < 20.0, f"Dense DAG workflow took {elapsed:.2f}s"
    assert peak < 192 * 1024 * 1024, f"Peak memory {peak / (1024 * 1024):.1f} MiB exceeded limit"


@pytest.mark.memory
def test_high_clone_density_and_burst_circuit_breaker(tmp_path: Path) -> None:
    """200 modules with isolated clones + 50-class protocol override hierarchy stays bounded via burst collapse."""
    src = tmp_path / "src" / "clonepkg"
    src.mkdir(parents=True)
    (src / "__init__.py").write_text("", encoding="utf-8")

    # 50 classes with identical protocol method bodies (triggers burst circuit-breaker)
    proto_body = "\n".join(f"        v{i} = x + {i}" for i in range(8)) + "\n        return v7\n"
    for c in range(50):
        (src / f"impl_{c}.py").write_text(
            f"class Impl{c}:\n    def handle(self, x: int) -> int:\n{proto_body}",
            encoding="utf-8",
        )
    # 150 distinct small modules
    for m in range(150):
        (src / f"mod_{m}.py").write_text(
            f"def unique_{m}(a: int) -> int:\n    return a + {m}\n", encoding="utf-8"
        )

    cfg = PareConfig(root=tmp_path, min_statements=8, burst_threshold=10)
    tracemalloc.start()
    start = time.perf_counter()
    try:
        index = build_repo_index(cfg)
        diags = run_all_rules(index, cfg)
        elapsed = time.perf_counter() - start
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    exact = [d for d in diags if d.rule_id == "dedup/exact-ast-clone"]
    assert len(exact) == 1
    assert "Burst circuit-breaker" in exact[0].message
    assert elapsed < 20.0, f"High-clone-density check took {elapsed:.2f}s"
    assert peak < 192 * 1024 * 1024, f"Peak memory {peak / (1024 * 1024):.1f} MiB exceeded limit"


@pytest.mark.memory
def test_large_coverage_json_with_platform_branch_masking(tmp_path: Path) -> None:
    """Multi-thousand-line coverage.json paired with platform-guarded modules completes with bounded memory."""
    src = tmp_path / "src" / "covpkg"
    src.mkdir(parents=True)
    files_map: dict[str, dict[str, object]] = {}

    for idx in range(40):
        rel = f"src/covpkg/m_{idx}.py"
        lines = ["import sys\n", "def run() -> int:\n", "    total = 0\n"]
        executed = [1, 2, 3]
        missing = []
        ln = 4
        for block in range(25):
            lines.append("    if sys.platform == 'win32':\n")
            executed.append(ln)
            ln += 1
            lines.append(f"        total += {block + 1}\n")
            missing.append(ln)
            ln += 1
            lines.append("    else:\n")
            ln += 1
            lines.append(f"        total += {block + 2}\n")
            executed.append(ln)
            ln += 1
        lines.append("    return total\n")
        executed.append(ln)
        (tmp_path / rel).write_text("".join(lines), encoding="utf-8")
        files_map[rel] = {
            "executed_lines": executed,
            "missing_lines": missing,
            "executed_branches": [],
            "missing_branches": [],
        }

    (tmp_path / "coverage.json").write_text(json.dumps({"files": files_map}), encoding="utf-8")
    cfg = PareConfig(
        root=tmp_path,
        project_min=100.0,
        file_min=100.0,
        coverage_env={"sys.platform": "linux", "os.name": "posix", "platform.system()": "Linux"},
    )

    tracemalloc.start()
    start = time.perf_counter()
    try:
        diags = run_coverage_rules(RepoIndex(root=tmp_path), cfg)
        elapsed = time.perf_counter() - start
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert diags == []
    assert elapsed < 15.0, f"Large coverage.json check took {elapsed:.2f}s"
    assert peak < 128 * 1024 * 1024, f"Peak memory {peak / (1024 * 1024):.1f} MiB exceeded limit"


@pytest.mark.memory
def test_populated_venv_is_pruned_with_low_memory_and_fast_runtime(
    tmp_path: Path,
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    """A populated fake .venv (300 files) + dense repo functions must be pruned rapidly with low memory."""
    src = tmp_path / "src" / "app"
    venv = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    src.mkdir(parents=True)
    venv.mkdir(parents=True)
    (src / "__init__.py").write_text("", encoding="utf-8")
    for idx in range(50):
        (src / f"m_{idx}.py").write_text(
            f"def work_{idx}(a: int, b: int) -> int:\n    return a + b + {idx}\n",
            encoding="utf-8",
        )
    for idx in range(300):
        (venv / f"dep_{idx}.py").write_text(
            f"def site_fn_{idx}(x, y, z):\n    return x + y + z + {idx}\n" * 5,
            encoding="utf-8",
        )

    tracemalloc.start()
    start = time.perf_counter()
    try:
        code, _out, _err = run_cli(["check", str(tmp_path), "--format", "json"])
        elapsed = time.perf_counter() - start
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert code == 0
    assert elapsed < 3.0, f"Check with populated .venv took {elapsed:.2f}s"
    assert peak < 64 * 1024 * 1024, f"Peak memory {peak / (1024 * 1024):.1f} MiB exceeded 64 MiB"
