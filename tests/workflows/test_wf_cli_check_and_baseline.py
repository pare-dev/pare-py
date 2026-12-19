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


def test_workflow_coverage_summary_emitted_by_default_in_text_and_json(
    tmp_repo: Path,
    write_files: Callable[[Path, dict[str, str | bytes]], None],
    run_cli: Callable[[list[str]], tuple[int, str, str]],
) -> None:
    write_files(
        tmp_repo,
        {
            "src/pkg/full.py": "A = 1\nB = 2\n",
            "src/pkg/partial.py": "def f(x):\n    if x:\n        return 1\n    return 2\n",
        },
    )
    cov_path = tmp_repo / "custom_cov.json"
    # 1. Passing 100% coverage -> coverage_summary still emitted in text and JSON
    cov_path.write_text(
        json.dumps(
            {
                "files": {
                    "src/pkg/full.py": {
                        "executed_lines": [1, 2],
                        "missing_lines": [],
                        "executed_branches": [],
                        "missing_branches": [],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    code_txt, out_txt, _ = run_cli(["check", str(tmp_repo), "--coverage", str(cov_path)])
    assert code_txt == 0
    assert "Coverage summary:" in out_txt
    assert "src/pkg/full.py: lines 2/2 (100.0%), branches 0/0 (100.0%)" in out_txt
    assert "TOTAL: lines 2/2 (100.0%), branches 0/0 (100.0%)" in out_txt
    assert "uncovered lines:" not in out_txt

    code_json, out_json, _ = run_cli(
        ["check", str(tmp_repo), "--coverage", str(cov_path), "--show-missing", "--format", "json"]
    )
    assert code_json == 0
    payload = json.loads(out_json)
    assert payload["coverage_summary"]["lines_covered"] == 2
    assert payload["coverage_summary"]["files"][0]["uncovered_lines"] == []

    # 2. Below 100% -> shows uncovered lines in both text and JSON
    cov_path.write_text(
        json.dumps(
            {
                "files": {
                    "src/pkg/partial.py": {
                        "executed_lines": [1, 2, 3],
                        "missing_lines": [4],
                        "executed_branches": [[2, 3]],
                        "missing_branches": [[2, 4]],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    code_fail_txt, out_fail_txt, _ = run_cli(["check", str(tmp_repo), "--coverage", str(cov_path)])
    assert code_fail_txt == 1
    assert "src/pkg/partial.py: lines 3/4 (75.0%), branches 1/2 (50.0%) | uncovered lines: 4" in out_fail_txt

    code_fail_json, out_fail_json, _ = run_cli(
        ["check", str(tmp_repo), "--coverage", str(cov_path), "--format", "json"]
    )
    assert code_fail_json == 1
    fail_payload = json.loads(out_fail_json)
    assert fail_payload["coverage_summary"]["files"][0]["uncovered_lines"] == [4]
    assert fail_payload["coverage_summary"]["branches_covered"] == 1
    assert fail_payload["coverage_summary"]["branches_total"] == 2
