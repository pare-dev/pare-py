"""End-to-end workflow tests for `pare-py check` and `pare-py baseline`."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path


def test_workflow_check_formats_flags_and_baseline(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    assert run_cli(["--version"])[0] == 0
    assert run_cli([])[0] == 0

    write_files(tmp_repo, {"src/pkg/core.py": "VAL = 1  # type: ignore\n"})

    # SARIF + CLI filter flags
    code_sarif, out_sarif, _ = run_cli(
        [
            "check",
            str(tmp_repo),
            "--format",
            "sarif",
            "--select",
            "hygiene/*",
            "--ignore",
            "dag/*",
            "--dedup-methods",
            "off",
            "--preset",
            "default",
        ]
    )
    assert code_sarif == 0
    assert json.loads(out_sarif)["version"] == "2.1.0"

    # Strict mode escalates strong warning to error (exit 1)
    assert run_cli(["check", str(tmp_repo), "--strict", "--forbid-inline", "--no-baseline"])[0] == 1

    # Baseline workflow silences known diagnostics on subsequent check
    assert run_cli(["baseline", str(tmp_repo)])[0] == 0
    assert (tmp_repo / ".pare-baseline.json").is_file()
    code_after, out_after, _ = run_cli(["check", str(tmp_repo), "--format", "json"])
    assert code_after == 0
    assert json.loads(out_after)["diagnostics"] == []
