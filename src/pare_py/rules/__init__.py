"""Rule evaluation modules for pare-py."""

from __future__ import annotations

from pare_py.config import PareConfig, apply_inline_metadata
from pare_py.directives import apply_suppression
from pare_py.index import IndexedFile, RepoIndex
from pare_py.models import CoverageSummary, Diagnostic
from pare_py.rules.coverage import run_coverage_rules_with_summary
from pare_py.rules.dag import run_dag_rules
from pare_py.rules.dedup import run_dedup_rules
from pare_py.rules.hygiene import run_hygiene_rules
from pare_py.rules.python_ext import run_python_ext_rules


def _file_config_map(index: RepoIndex, base_config: PareConfig) -> dict[str, PareConfig]:
    mapping: dict[str, PareConfig] = {}
    for ifile in index.files:
        if ifile.directives.inline_metadata is not None:
            mapping[ifile.rel_path] = apply_inline_metadata(
                base_config, ifile.directives.inline_metadata
            )
        else:
            mapping[ifile.rel_path] = base_config
    return mapping


def run_all_rules_with_coverage(
    index: RepoIndex, config: PareConfig
) -> tuple[list[Diagnostic], CoverageSummary | None]:
    """Run all enabled rules, returning diagnostics and optional CoverageSummary."""
    file_configs = _file_config_map(index, config)
    file_by_rel: dict[str, IndexedFile] = {f.rel_path: f for f in index.files}

    raw: list[Diagnostic] = []
    raw.extend(run_dag_rules(index, config, file_configs))
    raw.extend(run_dedup_rules(index, config, file_configs))
    raw.extend(run_hygiene_rules(index, config, file_configs))
    raw.extend(run_python_ext_rules(index, config, file_configs))
    cov_diags, cov_summary = run_coverage_rules_with_summary(index, config)
    raw.extend(cov_diags)

    processed: list[Diagnostic] = []
    for diag in raw:
        ifile = file_by_rel.get(diag.file)
        if ifile is not None and not diag.suppressed:
            directive = ifile.directives.find_matching_directive(diag.rule_id, diag.line)
            diag = apply_suppression(diag, directive, config.governance)
        processed.append(diag)

    processed.sort(key=lambda d: (d.file, d.line, d.col, d.rule_id, d.fingerprint))
    return processed, cov_summary


def run_all_rules(index: RepoIndex, config: PareConfig) -> list[Diagnostic]:
    """Run all enabled rules and apply never-silent inline suppression visibility."""
    return run_all_rules_with_coverage(index, config)[0]


__all__ = ["run_all_rules", "run_all_rules_with_coverage"]
