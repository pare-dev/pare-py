"""Core data models for pare-py diagnostics, summaries, and reports."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal

__version__ = "0.1.1"
SPEC_REF = "v0.1.0"

Severity = Literal["error", "warning", "note"]
Strength = Literal["hard", "strong", "weak"]

RULE_ID_RE = re.compile(r"^[a-z][a-z0-9]*/[a-z][a-z0-9-]*$")
FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

SEVERITY_TO_STRENGTH: dict[str, Strength] = {
    "error": "hard",
    "warning": "strong",
    "warn": "strong",
    "note": "weak",
}


def normalize_severity(level: str) -> Severity:
    """Normalize config/rule severity ('warn' -> 'warning') to schema enum."""
    low = level.strip().lower()
    if low == "error":
        return "error"
    if low in ("warn", "warning"):
        return "warning"
    if low == "note":
        return "note"
    raise ValueError(f"Unsupported severity level: {level!r}")


def make_fingerprint(*parts: str) -> str:
    """Return a deterministic sha256 fingerprint from structural parts (never line numbers)."""
    h = hashlib.sha256()
    for idx, part in enumerate(parts):
        if idx:
            h.update(b"\x1f")
        h.update(part.encode("utf-8"))
    return f"sha256:{h.hexdigest()}"


@dataclass(frozen=True)
class Diagnostic:
    """A single pare-py diagnostic matching pare-report.schema.json (v0.1)."""

    rule_id: str
    severity: Severity
    strength: Strength
    file: str
    line: int
    col: int
    message: str
    fingerprint: str
    suppressed: bool = False
    suppression_reason: str | None = None
    end_line: int | None = None
    end_col: int | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "strength": self.strength,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
            "file": self.file,
            "line": max(1, int(self.line)),
            "col": max(1, int(self.col)),
            "message": self.message,
            "fingerprint": self.fingerprint,
        }
        if self.end_line is not None:
            payload["end_line"] = max(1, int(self.end_line))
        if self.end_col is not None:
            payload["end_col"] = max(1, int(self.end_col))
        if self.hint is not None:
            payload["hint"] = self.hint
        return payload


@dataclass(frozen=True)
class Summary:
    """Aggregate diagnostic counts matching pare-report.schema.json (v0.1)."""

    errors: int = 0
    strong_warnings: int = 0
    weak_warnings: int = 0
    suppressed_unreasoned: int = 0
    suppressed_reasoned: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "errors": self.errors,
            "strong_warnings": self.strong_warnings,
            "weak_warnings": self.weak_warnings,
            "suppressed_unreasoned": self.suppressed_unreasoned,
            "suppressed_reasoned": self.suppressed_reasoned,
        }


@dataclass(frozen=True)
class FileCoverageSummary:
    """Per-file coverage summary matching pare-spec ERGONOMICS-DRAFT."""

    file: str
    lines_covered: int
    lines_total: int
    line_percent: float
    branches_covered: int
    branches_total: int
    branch_percent: float
    uncovered_lines: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "lines_covered": self.lines_covered,
            "lines_total": self.lines_total,
            "line_percent": round(self.line_percent, 2),
            "branches_covered": self.branches_covered,
            "branches_total": self.branches_total,
            "branch_percent": round(self.branch_percent, 2),
            "uncovered_lines": list(self.uncovered_lines),
        }


@dataclass(frozen=True)
class CoverageSummary:
    """Project-wide and per-file coverage summary attached when coverage is ingested."""

    files: list[FileCoverageSummary]
    lines_covered: int
    lines_total: int
    line_percent: float
    branches_covered: int
    branches_total: int
    branch_percent: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "files": [f.to_dict() for f in self.files],
            "lines_covered": self.lines_covered,
            "lines_total": self.lines_total,
            "line_percent": round(self.line_percent, 2),
            "branches_covered": self.branches_covered,
            "branches_total": self.branches_total,
            "branch_percent": round(self.branch_percent, 2),
        }


@dataclass(frozen=True)
class Report:
    """Top-level report envelope matching pare-report.schema.json (v0.1)."""

    tool_version: str
    spec_ref: str
    diagnostics: list[Diagnostic] = field(default_factory=list)
    coverage_summary: CoverageSummary | None = None
    schema_version: str = "0.1"
    tool: str = "pare-py"

    @property
    def summary(self) -> Summary:
        errors = 0
        strong_warnings = 0
        weak_warnings = 0
        suppressed_unreasoned = 0
        suppressed_reasoned = 0
        for diag in self.diagnostics:
            if diag.severity == "error":
                errors += 1
            elif diag.severity == "warning":
                strong_warnings += 1
            else:
                weak_warnings += 1
            if diag.suppressed:
                if diag.suppression_reason:
                    suppressed_reasoned += 1
                else:
                    suppressed_unreasoned += 1
        return Summary(
            errors=errors,
            strong_warnings=strong_warnings,
            weak_warnings=weak_warnings,
            suppressed_unreasoned=suppressed_unreasoned,
            suppressed_reasoned=suppressed_reasoned,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "spec_ref": self.spec_ref,
            "summary": self.summary.to_dict(),
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }
        if self.coverage_summary is not None:
            payload["coverage_summary"] = self.coverage_summary.to_dict()
        return payload


__all__ = [
    "FINGERPRINT_RE",
    "RULE_ID_RE",
    "SEVERITY_TO_STRENGTH",
    "CoverageSummary",
    "Diagnostic",
    "FileCoverageSummary",
    "Report",
    "Severity",
    "Strength",
    "Summary",
    "make_fingerprint",
    "normalize_severity",
]
