"""Unit tests for Diagnostic/Report models, renderers, baseline lockfile, and atomic I/O."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from pare_py.config import ConfigError
from pare_py.io_utils import atomic_write_bytes, atomic_write_text
from pare_py.models import Diagnostic, Report, make_fingerprint, normalize_severity
from pare_py.report import (
    filter_baseline,
    load_baseline,
    render_json,
    render_sarif,
    render_text,
    save_baseline,
)


def test_models_severity_and_renderers(tmp_path: Path) -> None:
    assert normalize_severity("error") == "error"
    assert normalize_severity("warn") == "warning"
    assert normalize_severity("warning") == "warning"
    assert normalize_severity("note") == "note"
    with pytest.raises(ValueError):
        normalize_severity("fatal")

    d_err = Diagnostic(
        rule_id="dag/import-cycle",
        severity="error",
        strength="hard",
        file="a.py",
        line=1,
        col=1,
        end_line=2,
        end_col=5,
        message="cycle",
        fingerprint=make_fingerprint("dag/import-cycle", "a.py"),
        hint="fix it",
    )
    d_warn = Diagnostic(
        rule_id="hygiene/ad-hoc-bypass",
        severity="warning",
        strength="strong",
        suppressed=True,
        suppression_reason=None,
        file="b.py",
        line=3,
        col=1,
        message="bare",
        fingerprint=make_fingerprint("hygiene/ad-hoc-bypass", "b.py"),
    )
    d_note = Diagnostic(
        rule_id="hygiene/ad-hoc-bypass",
        severity="note",
        strength="weak",
        suppressed=True,
        suppression_reason="reason",
        file="c.py",
        line=4,
        col=1,
        end_col=4,
        message="doc",
        fingerprint=make_fingerprint("hygiene/ad-hoc-bypass", "c.py"),
    )
    rep = Report(tool_version="0.1.0", spec_ref="v0.1.0", diagnostics=[d_err, d_warn, d_note])
    assert rep.summary.errors == 1
    assert rep.summary.strong_warnings == 1
    assert rep.summary.weak_warnings == 1
    assert rep.summary.suppressed_unreasoned == 1
    assert rep.summary.suppressed_reasoned == 1

    txt = render_text(rep)
    assert "[error]" in txt and "[warn]" in txt and "[note]" in txt
    assert "[suppressed: unreasoned]" in txt and "[suppressed: reason]" in txt
    assert "hint: fix it" in txt

    parsed_json = json.loads(render_json(rep))
    assert parsed_json["schema_version"] == "0.1"
    sarif = json.loads(render_sarif(rep))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3

    # Baseline save/load/filter edge cases
    assert load_baseline(tmp_path / "missing.json") == set()
    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"entries": "not-a-list"}), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_baseline(bad_schema)

    partial = tmp_path / "partial.json"
    partial.write_text(
        json.dumps(
            {
                "entries": [
                    "skip",
                    {"rule_id": "a/b"},
                    {"rule_id": "a/b", "file": "a.py", "fingerprint": "fp"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert load_baseline(partial) == {("a/b", "a.py", "fp")}
    assert filter_baseline([d_err], set()) == [d_err]

    saved = tmp_path / ".pare-baseline.json"
    assert save_baseline(saved, [d_err]) == 1
    assert filter_baseline([d_err], load_baseline(saved)) == []


def test_atomic_write_helpers_and_error_cleanup(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    assert atomic_write_text(target, "hello", skip_if_unchanged=True) is True
    assert atomic_write_text(target, "hello", skip_if_unchanged=True) is False
    assert atomic_write_text(target, "world", skip_if_unchanged=True) is True

    with patch.object(Path, "read_bytes", side_effect=OSError("unreadable")):
        assert atomic_write_bytes(target, b"world", skip_if_unchanged=True) is True

    with (
        patch("os.replace", side_effect=OSError("disk full")),
        patch.object(Path, "unlink", side_effect=OSError("no unlink")),pytest.raises(OSError)
    ):
        atomic_write_bytes(target, b"fail")

    with patch("tempfile.mkstemp", side_effect=OSError("no tmp")), pytest.raises(OSError):
        atomic_write_bytes(tmp_path / "x.bin", b"1")
