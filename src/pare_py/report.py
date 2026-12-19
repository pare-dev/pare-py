"""Report renderers (text, JSON v0.1, SARIF 2.1.0) and baseline lockfile helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pare_py.config import ConfigError
from pare_py.io_utils import atomic_write_text
from pare_py.models import Diagnostic, Report


def load_baseline(path: Path) -> set[tuple[str, str, str]]:
    """Load known (rule_id, file, fingerprint) entries from .pare-baseline.json."""
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Corrupted baseline file {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries", []), list):
        raise ConfigError(f"Invalid baseline schema in {path}")
    entries: set[tuple[str, str, str]] = set()
    for item in data.get("entries", []):
        if isinstance(item, dict):
            rid = item.get("rule_id")
            f = item.get("file")
            fp = item.get("fingerprint")
            if isinstance(rid, str) and isinstance(f, str) and isinstance(fp, str):
                entries.add((rid, f, fp))
    return entries


def save_baseline(path: Path, diagnostics: list[Diagnostic]) -> int:
    """Write a deterministic .pare-baseline.json lockfile and return entry count."""
    unique = sorted(
        {(d.rule_id, d.file, d.fingerprint) for d in diagnostics},
        key=lambda t: (t[1], t[0], t[2]),
    )
    payload = {
        "schema_version": "0.1",
        "entries": [{"rule_id": rid, "file": f, "fingerprint": fp} for rid, f, fp in unique],
    }
    atomic_write_text(path, json.dumps(payload, indent=2) + "\n")
    return len(unique)


def filter_baseline(
    diagnostics: list[Diagnostic],
    baseline_entries: set[tuple[str, str, str]],
) -> list[Diagnostic]:
    """Filter out diagnostics matching a baseline (rule_id, file, fingerprint) entry."""
    if not baseline_entries:
        return diagnostics
    return [d for d in diagnostics if (d.rule_id, d.file, d.fingerprint) not in baseline_entries]


def render_text(report: Report) -> str:
    """Render human-readable text output."""
    lines: list[str] = []
    for d in report.diagnostics:
        label = "warn" if d.severity == "warning" else d.severity
        suffix = ""
        if d.suppressed:
            suffix = (
                f" [suppressed: {d.suppression_reason}]"
                if d.suppression_reason
                else " [suppressed: unreasoned]"
            )
        lines.append(f"{d.file}:{d.line}:{d.col} [{label}] {d.rule_id}: {d.message}{suffix}")
        if d.hint:
            lines.append(f"  hint: {d.hint}")
    if report.coverage_summary is not None:
        cov = report.coverage_summary
        lines.append("Coverage summary:")
        for f in cov.files:
            missing = (
                f" | uncovered lines: {', '.join(str(n) for n in f.uncovered_lines)}"
                if f.uncovered_lines
                else ""
            )
            lines.append(
                f"  {f.file}: lines {f.lines_covered}/{f.lines_total} ({f.line_percent:.1f}%), "
                f"branches {f.branches_covered}/{f.branches_total} ({f.branch_percent:.1f}%)"
                f"{missing}"
            )
        lines.append(
            f"  TOTAL: lines {cov.lines_covered}/{cov.lines_total} ({cov.line_percent:.1f}%), "
            f"branches {cov.branches_covered}/{cov.branches_total} ({cov.branch_percent:.1f}%)"
        )
    s = report.summary
    lines.append(
        f"pare-py: {s.errors} error(s), {s.strong_warnings} strong warning(s), "
        f"{s.weak_warnings} weak warning(s)"
    )
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    """Render canonical pare-report.schema.json (v0.1) envelope."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_sarif(report: Report) -> str:
    """Render SARIF 2.1.0 output."""
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for d in report.diagnostics:
        if d.rule_id not in rules_seen:
            rules_seen[d.rule_id] = {"id": d.rule_id}
        region: dict[str, Any] = {"startLine": d.line, "startColumn": d.col}
        if d.end_line is not None:
            region["endLine"] = d.end_line
        if d.end_col is not None:
            region["endColumn"] = d.end_col
        results.append(
            {
                "ruleId": d.rule_id,
                "level": d.severity,
                "message": {"text": d.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": d.file},
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {"pare": d.fingerprint},
                "properties": {
                    "strength": d.strength,
                    "suppressed": d.suppressed,
                    "suppression_reason": d.suppression_reason,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.tool_version,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


__all__ = [
    "filter_baseline",
    "load_baseline",
    "render_json",
    "render_sarif",
    "render_text",
    "save_baseline",
]
