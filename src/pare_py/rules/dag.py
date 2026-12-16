"""Dependency topology rules (dag/*)."""

from __future__ import annotations

from collections import deque

from pare_py.config import PareConfig
from pare_py.index import RepoIndex
from pare_py.models import SEVERITY_TO_STRENGTH, Diagnostic, make_fingerprint, normalize_severity


def _make_diag(
    rule_id: str,
    level: str,
    *,
    file: str,
    line: int,
    col: int,
    message: str,
    fp_parts: tuple[str, ...],
    hint: str | None = None,
) -> Diagnostic:
    sev = normalize_severity(level)
    return Diagnostic(
        rule_id=rule_id,
        severity=sev,
        strength=SEVERITY_TO_STRENGTH[sev],
        file=file,
        line=line,
        col=col,
        message=message,
        fingerprint=make_fingerprint(rule_id, *fp_parts),
        hint=hint,
    )


def _find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Find deterministic elementary cycles in a directed graph."""
    cycles_by_key: dict[tuple[str, ...], list[str]] = {}
    visited: set[str] = set()
    on_stack: set[str] = set()
    stack: list[str] = []

    def _dfs(node: str) -> None:
        visited.add(node)
        on_stack.add(node)
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt not in visited:
                _dfs(nxt)
            elif nxt in on_stack:
                idx = stack.index(nxt)
                cyc = stack[idx:]
                min_idx = cyc.index(min(cyc))
                canonical = tuple(cyc[min_idx:] + cyc[:min_idx])
                cycles_by_key[canonical] = [*list(canonical), canonical[0]]
        stack.pop()
        on_stack.remove(node)

    for mod in sorted(graph.keys()):
        if mod not in visited:
            _dfs(mod)
    return list(cycles_by_key.values())


def _transitive_imports(graph: dict[str, set[str]], start: str) -> set[str]:
    seen: set[str] = set()
    queue: deque[str] = deque(graph.get(start, ()))
    while queue:
        cur = queue.popleft()
        if cur in seen or cur == start:
            continue
        seen.add(cur)
        queue.extend(graph.get(cur, set()) - seen)
    return seen


def run_dag_rules(
    index: RepoIndex,
    config: PareConfig,
    file_configs: dict[str, PareConfig],
) -> list[Diagnostic]:
    """Evaluate dag/import-cycle, dag/layer-violation, and dag/import-budget."""
    diagnostics: list[Diagnostic] = []
    source_mods = {f.module for f in index.source_files if f.module}
    source_graph = {
        mod: {t for t in targets if t in source_mods}
        for mod, targets in index.import_graph.items()
        if mod in source_mods
    }
    cycle_raw_graph = (
        index.import_graph if config.include_local_imports else index.module_import_graph
    )
    cycle_graph = {
        mod: {t for t in targets if t in source_mods}
        for mod, targets in cycle_raw_graph.items()
        if mod in source_mods
    }

    # 1. dag/import-cycle
    for cycle in _find_cycles(cycle_graph):
        head = cycle[0]
        ifile = index.module_to_file[head]
        fcfg = file_configs.get(ifile.rel_path, config)
        level = fcfg.effective_rule_level("dag/import-cycle")
        if level is None:
            continue
        chain = " -> ".join(cycle)
        target_next = cycle[1]
        line, col = next(
            (
                (imp_ln, imp_col)
                for imp_mod, imp_ln, imp_col in ifile.runtime_imports
                if imp_mod == target_next or imp_mod.startswith(target_next + ".")
            ),
            (1, 1),
        )
        diagnostics.append(
            _make_diag(
                "dag/import-cycle",
                level,
                file=ifile.rel_path,
                line=line,
                col=col,
                message=f"Runtime import cycle detected: {chain}",
                fp_parts=(ifile.rel_path, chain),
                hint="Move type-only imports under `if TYPE_CHECKING:` or extract shared types.",
            )
        )

    # 2. dag/layer-violation
    if config.layers:
        for ifile in index.source_files:
            fcfg = file_configs.get(ifile.rel_path, config)
            level = fcfg.effective_rule_level("dag/layer-violation")
            if level is None or not ifile.module:
                continue
            mod_layer = None
            for layer_name in fcfg.layers:
                if (
                    ifile.module == layer_name
                    or ifile.module.endswith("." + layer_name)
                    or f".{layer_name}." in ifile.module
                ):
                    mod_layer = layer_name
                    break
            if mod_layer is None:
                continue
            allowed = set(fcfg.layers[mod_layer]) | {mod_layer}
            for target_mod, ln, col in ifile.runtime_imports:
                if target_mod not in source_mods:
                    continue
                for other_layer in fcfg.layers:
                    if other_layer in allowed:
                        continue
                    if (
                        target_mod == other_layer
                        or target_mod.endswith("." + other_layer)
                        or f".{other_layer}." in target_mod
                    ):
                        diagnostics.append(
                            _make_diag(
                                "dag/layer-violation",
                                level,
                                file=ifile.rel_path,
                                line=ln,
                                col=col,
                                message=(
                                f"Layer '{mod_layer}' must not import from "
                                f"'{other_layer}' ({target_mod})"
                            ),
                                fp_parts=(ifile.rel_path, mod_layer, target_mod),
                                hint=f"Allowed layers for '{mod_layer}': {sorted(allowed)}",
                            )
                        )
                        break

    # 3. dag/import-budget
    for ifile in index.source_files:
        fcfg = file_configs.get(ifile.rel_path, config)
        level = fcfg.effective_rule_level("dag/import-budget")
        if level is None or not ifile.module:
            continue
        trans = _transitive_imports(source_graph, ifile.module)
        if len(trans) > fcfg.max_transitive_imports:
            diagnostics.append(
                _make_diag(
                    "dag/import-budget",
                    level,
                    file=ifile.rel_path,
                    line=1,
                    col=1,
                    message=(
                        f"Module '{ifile.module}' has {len(trans)} transitive internal imports "
                        f"(budget: {fcfg.max_transitive_imports})"
                    ),
                    fp_parts=(ifile.rel_path, ifile.module),
                    hint="Reduce runtime coupling or increase [rules.dag].max_transitive_imports.",
                )
            )

    return diagnostics


__all__ = ["run_dag_rules"]
