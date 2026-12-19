"""Command-line interface for pare-py."""

from __future__ import annotations

import argparse
import json
import sys
from collections import deque
from pathlib import Path

from pare_py.config import ConfigError, GovernanceConfig, PareConfig, load_config
from pare_py.index import RepoIndex, build_repo_index
from pare_py.models import SPEC_REF, Report, __version__
from pare_py.report import (
    filter_baseline,
    load_baseline,
    render_json,
    render_sarif,
    render_text,
    save_baseline,
)
from pare_py.rules import run_all_rules, run_all_rules_with_coverage
from pare_py.skill_install import install_skill


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pare-py",
        description="Deterministic, zero-config structural hygiene for Python.",
    )
    parser.add_argument("-V", "--version", action="store_true", help="Print version and exit.")
    sub = parser.add_subparsers(dest="command")

    # check
    p_check = sub.add_parser("check", help="Run structural hygiene checks.")
    p_check.add_argument("paths", nargs="*", help="Optional files or directories to check.")
    p_check.add_argument("--config", type=Path, default=None, help="Explicit config file path.")
    p_check.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_check.add_argument("--fail-on-warn", action="store_true", help="Exit 1 on strong warnings.")
    p_check.add_argument("--preset", choices=("default", "strict"), default=None)
    p_check.add_argument("--strict", action="store_true", help="Shorthand for --preset strict.")
    p_check.add_argument("--forbid-inline", action="store_true", help="Forbid inline suppressions.")
    p_check.add_argument("--select", action="append", default=[], help="Rule pattern(s) to select.")
    p_check.add_argument("--ignore", action="append", default=[], help="Rule pattern(s) to ignore.")
    p_check.add_argument(
        "--dedup-methods",
        choices=("scan", "ignore-overrides", "off"),
        default=None,
        help="Override [rules.dedup].method_mode.",
    )
    p_check.add_argument("--no-baseline", action="store_true", help="Ignore .pare-baseline.json.")
    p_check.add_argument(
        "--coverage", type=str, default=None, help="Path to coverage.json artifact."
    )
    p_check.add_argument(
        "--show-missing",
        action="store_true",
        help="Show per-file missing line numbers (enabled by default when coverage is ingested).",
    )

    # affected
    p_aff = sub.add_parser("affected", help="List tests impacted by changed source files.")
    p_aff.add_argument("files", nargs="+", help="Changed file paths.")
    p_aff.add_argument("--config", type=Path, default=None)

    # map
    p_map = sub.add_parser("map", help="Output module import DAG and symbol map.")
    p_map.add_argument("paths", nargs="*")
    p_map.add_argument("--config", type=Path, default=None)
    p_map.add_argument("--symbols", action="store_true", help="Include exported/top-level symbols.")
    p_map.add_argument("--format", choices=("json", "text"), default="json")

    # baseline
    p_base = sub.add_parser("baseline", help="Generate or update .pare-baseline.json.")
    p_base.add_argument("paths", nargs="*")
    p_base.add_argument("--config", type=Path, default=None)
    p_base.add_argument("--output", type=Path, default=None)

    # skill install
    p_skill = sub.add_parser("skill", help="Manage bundled agent skill.")
    skill_sub = p_skill.add_subparsers(dest="skill_command")
    p_skill_inst = skill_sub.add_parser("install", help="Install bundled SKILL.md.")
    p_skill_inst.add_argument("--dest", type=Path, default=None)
    p_skill_inst.add_argument("--dry-run", action="store_true")

    return parser


def _apply_cli_overrides(config: PareConfig, args: argparse.Namespace) -> PareConfig:
    if getattr(args, "strict", False) or getattr(args, "preset", None) == "strict":
        config.preset = "strict"
    elif getattr(args, "preset", None) == "default":
        config.preset = "default"
    if getattr(args, "forbid_inline", False):
        config.governance = GovernanceConfig(
            inline_config="forbid",
            forbid_inline_suppressions=True,
            require_suppression_reason=config.governance.require_suppression_reason,
        )
    if getattr(args, "select", None):
        config.select = list(args.select)
    if getattr(args, "ignore", None):
        config.ignore = list(args.ignore)
    if getattr(args, "dedup_methods", None):
        config.method_mode = args.dedup_methods
    if getattr(args, "coverage", None):
        config.coverage_artifact = args.coverage
    return config


def _compute_affected_tests(index: RepoIndex, changed_paths: list[Path]) -> list[str]:
    changed_mods: set[str] = set()
    direct_tests: set[str] = set()
    resolved_changed = {p.resolve() for p in changed_paths}

    for ifile in index.files:
        if ifile.path.resolve() in resolved_changed:
            if ifile.is_test:
                direct_tests.add(ifile.rel_path)
            changed_mods.add(ifile.module)

    # Reverse graph: target -> importers
    rev_graph: dict[str, set[str]] = {}
    for mod, targets in index.import_graph.items():
        for t in targets:
            rev_graph.setdefault(t, set()).add(mod)

    impacted_mods: set[str] = set(changed_mods)
    queue: deque[str] = deque(changed_mods)
    while queue:
        cur = queue.popleft()
        for importer in rev_graph.get(cur, ()):
            if importer not in impacted_mods:
                impacted_mods.add(importer)
                queue.append(importer)

    affected_tests: set[str] = set(direct_tests)
    for tfile in index.test_files:
        if tfile.is_conftest:
            continue
        for imp in tfile.all_imports:
            if imp in impacted_mods or any(
                imp.startswith(m + ".") or m.startswith(imp + ".") for m in impacted_mods
            ):
                affected_tests.add(tfile.rel_path)
                break
    return sorted(affected_tests)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.version:
        print(f"pare-py {__version__}")
        return 0

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "skill":
        if args.skill_command == "install":
            try:
                written = install_skill(dest=args.dest, dry_run=args.dry_run)
            except Exception as exc:
                print(f"pare-py: skill install error: {exc}", file=sys.stderr)
                return 2
            for p in written:
                action = "would install" if args.dry_run else "installed"
                print(f"pare-py: {action} {p}")
            return 0
        print("pare-py: expected `pare-py skill install`", file=sys.stderr)
        return 2

    target_paths = [Path(p) for p in getattr(args, "paths", [])]
    if args.command == "affected" and getattr(args, "files", None):
        anchor = Path(args.files[0])
    else:
        anchor = target_paths[0] if target_paths else Path.cwd()
    try:
        config = load_config(anchor, explicit_config=getattr(args, "config", None))
    except ConfigError as exc:
        print(f"pare-py: config error: {exc}", file=sys.stderr)
        return 2

    if args.command == "check":
        config = _apply_cli_overrides(config, args)
        try:
            index = build_repo_index(config, targets=target_paths)
            diagnostics, cov_summary = run_all_rules_with_coverage(index, config)
            if not args.no_baseline and config.baseline:
                baseline_entries = load_baseline(config.root / config.baseline)
                diagnostics = filter_baseline(diagnostics, baseline_entries)
        except ConfigError as exc:
            print(f"pare-py: config error: {exc}", file=sys.stderr)
            return 2
        report = Report(
            tool_version=__version__,
            spec_ref=SPEC_REF,
            diagnostics=diagnostics,
            coverage_summary=cov_summary,
        )
        if args.format == "json":
            sys.stdout.write(render_json(report))
        elif args.format == "sarif":
            sys.stdout.write(render_sarif(report))
        else:
            sys.stdout.write(render_text(report))
        s = report.summary
        if s.errors > 0:
            return 1
        if args.fail_on_warn and s.strong_warnings > 0:
            return 1
        return 0

    if args.command == "affected":
        changed = [Path(p) for p in args.files]
        index = build_repo_index(config)
        for rel in _compute_affected_tests(index, changed):
            print(rel)
        return 0

    if args.command == "map":
        index = build_repo_index(config, targets=target_paths)
        payload: dict[str, object] = {
            "root": str(index.root),
            "modules": {
                mod: sorted(targets) for mod, targets in sorted(index.import_graph.items())
            },
        }
        if args.symbols:
            payload["symbols"] = {
                f.module or f.rel_path: sorted(f.defined_symbols) for f in index.source_files
            }
        if args.format == "json":
            print(json.dumps(payload, indent=2))
        else:
            for mod, targets in sorted(index.import_graph.items()):
                print(f"{mod}: {', '.join(sorted(targets))}")
        return 0

    else:
        index = build_repo_index(config, targets=target_paths)
        diagnostics = run_all_rules(index, config)
        out_path = args.output or (config.root / (config.baseline or ".pare-baseline.json"))
        count = save_baseline(out_path, diagnostics)
        print(f"pare-py: wrote {count} baseline entry(ies) to {out_path}")
        return 0


__all__ = ["main"]
