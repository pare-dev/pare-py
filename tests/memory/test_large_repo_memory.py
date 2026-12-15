"""Memory and scale soak test for pare-py single-pass indexing."""

from __future__ import annotations

from pathlib import Path
import time
import tracemalloc

import pytest

from pare_py.config import PareConfig
from pare_py.index import build_repo_index
from pare_py.rules import run_all_rules


@pytest.mark.memory
def test_large_repo_single_pass_indexing_stays_bounded(tmp_path: Path) -> None:
    src = tmp_path / "src" / "bigpkg"
    src.mkdir(parents=True)
    (src / "__init__.py").write_text("", encoding="utf-8")

    num_modules = 250
    for idx in range(num_modules):
        imp = f"import bigpkg.mod_{idx - 1}\n" if idx > 0 else ""
        (src / f"mod_{idx}.py").write_text(
            f"{imp}"
            f"def compute_{idx}(val: int) -> int:\n"
            f"    return val + {idx}\n",
            encoding="utf-8",
        )

    cfg = PareConfig(root=tmp_path)
    tracemalloc.start()
    start = time.perf_counter()
    try:
        index = build_repo_index(cfg)
        diags = run_all_rules(index, cfg)
        elapsed = time.perf_counter() - start
        _current, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(index.source_files) == num_modules + 1
    assert isinstance(diags, list)
    assert elapsed < 15.0, f"Indexing 250 modules took too long: {elapsed:.2f}s"
    assert peak_bytes < 128 * 1024 * 1024, f"Peak traced memory too high: {peak_bytes / (1024 * 1024):.1f} MiB"
