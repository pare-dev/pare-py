"""Cross-unit structural deduplication rules (dedup/*) with burst circuit-breaker."""

from __future__ import annotations

from collections import defaultdict
from difflib import SequenceMatcher

from pare_py.config import PareConfig
from pare_py.index import IndexedFunction, RepoIndex
from pare_py.models import SEVERITY_TO_STRENGTH, Diagnostic, make_fingerprint, normalize_severity


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _filter_functions(funcs: list[IndexedFunction], method_mode: str) -> list[IndexedFunction]:
    out: list[IndexedFunction] = []
    for fn in funcs:
        if fn.name.startswith("__") and fn.name.endswith("__"):
            continue
        if fn.is_method:
            if method_mode == "off":
                continue
            if method_mode == "ignore-overrides" and fn.is_override:
                continue
        out.append(fn)
    return out


def _apply_burst_circuit_breaker(
    diagnostics: list[Diagnostic],
    rule_id: str,
    threshold: int,
) -> list[Diagnostic]:
    if threshold <= 0 or len(diagnostics) <= threshold:
        return diagnostics
    first = diagnostics[0]
    return [
        Diagnostic(
            rule_id=rule_id,
            severity="warning",
            strength="strong",
            file=first.file,
            line=first.line,
            col=first.col,
            message=(
                f"Burst circuit-breaker triggered for {rule_id}: {len(diagnostics)} findings "
                f"exceeded burst_threshold={threshold} (collapsed into 1 summary warning)"
            ),
            fingerprint=make_fingerprint(rule_id, "burst", first.file),
            hint=(
                "Tune method scanning with `--dedup-methods=ignore-overrides|off` or "
                '`[rules.dedup] method_mode = "ignore-overrides"` / `burst_threshold`.'
            ),
        )
    ]


def run_dedup_rules(
    index: RepoIndex,
    config: PareConfig,
    file_configs: dict[str, PareConfig],
) -> list[Diagnostic]:
    """Evaluate dedup/* rules (exact/near AST clones, similar signatures, duplicate symbols)."""
    source_funcs: list[IndexedFunction] = []
    top_level_funcs: list[IndexedFunction] = []
    for ifile in index.source_files:
        source_funcs.extend(ifile.functions)
        top_level_funcs.extend(ifile.top_level_functions)

    candidates = _filter_functions(source_funcs, config.method_mode)

    exact_diags: list[Diagnostic] = []
    near_diags: list[Diagnostic] = []
    sig_diags: list[Diagnostic] = []
    dup_sym_diags: list[Diagnostic] = []

    # 1. dedup/exact-ast-clone
    exact_groups: dict[str, list[IndexedFunction]] = defaultdict(list)
    for fn in candidates:
        if fn.stmt_count >= config.min_statements and fn.normalized_body:
            exact_groups[fn.normalized_body].append(fn)

    exact_pairs: set[tuple[str, str]] = set()
    for _body, group in exact_groups.items():
        if len(group) < 2:
            continue
        group_sorted = sorted(group, key=lambda f: (f.file, f.qualname))
        canonical = group_sorted[0]
        for dup in group_sorted[1:]:
            fcfg = file_configs.get(dup.file, config)
            level = fcfg.effective_rule_level("dedup/exact-ast-clone")
            if level is None:
                continue
            exact_pairs.add(
                (canonical.file + ":" + canonical.qualname, dup.file + ":" + dup.qualname)
            )
            sev = normalize_severity(level)
            exact_diags.append(
                Diagnostic(
                    rule_id="dedup/exact-ast-clone",
                    severity=sev,
                    strength=SEVERITY_TO_STRENGTH[sev],
                    file=dup.file,
                    line=dup.line,
                    col=dup.col,
                    end_line=dup.end_line,
                    message=(
                        f"Function '{dup.qualname}' has an identical normalized AST body to "
                        f"'{canonical.qualname}' in {canonical.file}"
                    ),
                    fingerprint=make_fingerprint(
                        "dedup/exact-ast-clone", dup.file, dup.qualname, canonical.qualname
                    ),
                    hint="Extract shared logic into a common helper or mixin.",
                )
            )

    # 2. dedup/near-ast-clone (indexed by rarest k-gram buckets + length-ratio bound)
    eligible_near = [
        f for f in candidates if f.stmt_count >= config.min_statements and len(f.kgrams) >= 5
    ]
    kgram_df: dict[str, int] = defaultdict(int)
    for fn in eligible_near:
        for kg in fn.kgrams:
            kgram_df[kg] += 1

    near_buckets: dict[str, list[int]] = defaultdict(list)
    for idx, fn in enumerate(eligible_near):
        # Index by up to 8 rarest shared k-grams (df >= 2) to avoid O(N^2) all-pairs scanning
        rarest = sorted(
            (kg for kg in fn.kgrams if kgram_df[kg] >= 2), key=lambda kg: (kgram_df[kg], kg)
        )[:8]
        for kg in rarest:
            near_buckets[kg].append(idx)

    near_candidate_pairs: set[tuple[int, int]] = set()
    for bucket in near_buckets.values():
        for bi in range(len(bucket)):
            for bj in range(bi + 1, len(bucket)):
                i, j = bucket[bi], bucket[bj]
                near_candidate_pairs.add((i, j) if i < j else (j, i))

    for i, j in sorted(near_candidate_pairs):
        a = eligible_near[i]
        b = eligible_near[j]
        len_a, len_b = len(a.kgrams), len(b.kgrams)
        if min(len_a, len_b) / max(len_a, len_b) < config.jaccard_threshold:
            continue
        pair_key = (a.file + ":" + a.qualname, b.file + ":" + b.qualname)
        rev_key = (b.file + ":" + b.qualname, a.file + ":" + a.qualname)
        if pair_key in exact_pairs or rev_key in exact_pairs:
            continue
        if a.normalized_body == b.normalized_body:
            continue
        sim = _jaccard(a.kgrams, b.kgrams)
        if sim >= config.jaccard_threshold:
            fcfg = file_configs.get(b.file, config)
            level = fcfg.effective_rule_level("dedup/near-ast-clone")
            if level is None:
                continue
            sev = normalize_severity(level)
            near_diags.append(
                Diagnostic(
                    rule_id="dedup/near-ast-clone",
                    severity=sev,
                    strength=SEVERITY_TO_STRENGTH[sev],
                    file=b.file,
                    line=b.line,
                    col=b.col,
                    end_line=b.end_line,
                    message=(
                        f"Function '{b.qualname}' is a near-AST clone ({sim:.2f} Jaccard) of "
                        f"'{a.qualname}' in {a.file}"
                    ),
                    fingerprint=make_fingerprint(
                        "dedup/near-ast-clone", b.file, b.qualname, a.qualname
                    ),
                    hint="Consolidate duplicated branches or parameterize a shared helper.",
                )
            )

    # 3. dedup/similar-signature (indexed by shared parameter name tokens)
    param_buckets: dict[str, list[int]] = defaultdict(list)
    for idx, fn in enumerate(candidates):
        for p in fn.params:
            param_buckets[p].append(idx)

    sig_candidate_pairs: set[tuple[int, int]] = set()
    for bucket in param_buckets.values():
        if len(bucket) < 2:
            continue
        for bi in range(len(bucket)):
            for bj in range(bi + 1, len(bucket)):
                i, j = bucket[bi], bucket[bj]
                sig_candidate_pairs.add((i, j) if i < j else (j, i))

    for i, j in sorted(sig_candidate_pairs):
        a = candidates[i]
        b = candidates[j]
        if a.name == b.name:
            continue
        if a.is_method and b.is_method and a.class_name != b.class_name:
            continue
        name_sim = SequenceMatcher(None, a.name, b.name).ratio()
        if name_sim < config.name_similarity_threshold:
            continue
        param_sim = _jaccard(a.params, b.params)
        if param_sim >= config.param_jaccard_threshold and _jaccard(a.kgrams, b.kgrams) >= 0.35:
            fcfg = file_configs.get(b.file, config)
            level = fcfg.effective_rule_level("dedup/similar-signature")
            if level is None:
                continue
            sev = normalize_severity(level)
            sig_diags.append(
                Diagnostic(
                    rule_id="dedup/similar-signature",
                    severity=sev,
                    strength=SEVERITY_TO_STRENGTH[sev],
                    file=b.file,
                    line=b.line,
                    col=b.col,
                    end_line=b.end_line,
                    message=(
                        f"Function '{b.qualname}' has a similar name ({name_sim:.2f}) and "
                        f"parameters ({param_sim:.2f}) to '{a.qualname}' in {a.file}"
                    ),
                    fingerprint=make_fingerprint(
                        "dedup/similar-signature", b.file, b.qualname, a.qualname
                    ),
                    hint=(
                        "Verify whether these functions can be unified "
                        "or more clearly differentiated."
                    ),
                )
            )

    # 4. dedup/duplicate-symbol (exact module-level free-function name collisions across modules)
    ignored_syms = set(config.ignore_symbols)
    by_name: dict[str, list[IndexedFunction]] = defaultdict(list)
    for fn in top_level_funcs:
        if fn.name.startswith("_") or fn.name in ignored_syms:
            continue
        by_name[fn.name].append(fn)

    for name, group in sorted(by_name.items()):
        if len(group) < 2:
            continue
        group_sorted = sorted(group, key=lambda f: (f.file, f.line))
        first = group_sorted[0]
        for dup in group_sorted[1:]:
            if dup.file == first.file:
                continue
            fcfg = file_configs.get(dup.file, config)
            level = fcfg.effective_rule_level("dedup/duplicate-symbol")
            if level is None:
                continue
            sev = normalize_severity(level)
            dup_sym_diags.append(
                Diagnostic(
                    rule_id="dedup/duplicate-symbol",
                    severity=sev,
                    strength=SEVERITY_TO_STRENGTH[sev],
                    file=dup.file,
                    line=dup.line,
                    col=dup.col,
                    end_line=dup.end_line,
                    message=(f"Top-level function '{name}' is also defined in {first.file}"),
                    fingerprint=make_fingerprint(
                        "dedup/duplicate-symbol", dup.file, name, first.file
                    ),
                    hint="Reuse the existing helper or make module-local helpers private (`_`).",
                )
            )

    out: list[Diagnostic] = []
    out.extend(
        _apply_burst_circuit_breaker(exact_diags, "dedup/exact-ast-clone", config.burst_threshold)
    )
    out.extend(
        _apply_burst_circuit_breaker(near_diags, "dedup/near-ast-clone", config.burst_threshold)
    )
    out.extend(
        _apply_burst_circuit_breaker(sig_diags, "dedup/similar-signature", config.burst_threshold)
    )
    out.extend(
        _apply_burst_circuit_breaker(
            dup_sym_diags, "dedup/duplicate-symbol", config.burst_threshold
        )
    )
    return out


__all__ = ["run_dedup_rules"]
