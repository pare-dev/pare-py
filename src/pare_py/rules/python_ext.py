"""Python-native extension rules (python/*)."""

from __future__ import annotations

import ast

from pare_py.config import PareConfig
from pare_py.index import RepoIndex
from pare_py.models import SEVERITY_TO_STRENGTH, Diagnostic, make_fingerprint, normalize_severity


def _has_global_os_name_mutation(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[int, int] | None:
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "setattr"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "monkeypatch"
            and node.args
        ):
            first = node.args[0]
            if isinstance(first, ast.Constant) and first.value == "os.name":
                return node.lineno, node.col_offset + 1
            if (
                len(node.args) >= 2
                and isinstance(first, ast.Name)
                and first.id == "os"
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == "name"
            ):
                return node.lineno, node.col_offset + 1
    return None


def _has_unguarded_killpg_patch(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[int, int] | None:
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        is_patch = (isinstance(func, ast.Name) and func.id == "patch") or (
            isinstance(func, ast.Attribute) and func.attr == "patch"
        )
        if not is_patch:
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and first.value == "os.killpg":
            has_create_true = any(
                kw.arg == "create" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if not has_create_true:
                return node.lineno, node.col_offset + 1
    return None


def _has_unstubbed_termios_or_tty(
    has_file_platform_guard: bool, fn: ast.FunctionDef | ast.AsyncFunctionDef
) -> bool:
    src = ast.unparse(fn)
    if "termios" not in src and "tty." not in src:
        return False
    if "sys.modules" in src or "sys.platform" in src or "os.name" in src:
        return False
    return not has_file_platform_guard


def run_python_ext_rules(
    index: RepoIndex,
    config: PareConfig,
    file_configs: dict[str, PareConfig],
) -> list[Diagnostic]:
    """Evaluate python/global-os-name-monkeypatch, python/killpg-without-create,
    python/unstubbed-termios-tty, and static AST python/invalid-dunder-all.
    """
    diagnostics: list[Diagnostic] = []

    # 1. Static AST python/invalid-dunder-all across all files
    for ifile in index.files:
        fcfg = file_configs.get(ifile.rel_path, config)
        level = fcfg.effective_rule_level("python/invalid-dunder-all")
        if level is None or ifile.dunder_all is None:
            continue
        exported_names, ln, col = ifile.dunder_all
        missing = [name for name in exported_names if name not in ifile.defined_symbols]
        if missing:
            sev = normalize_severity(level)
            diagnostics.append(
                Diagnostic(
                    rule_id="python/invalid-dunder-all",
                    severity=sev,
                    strength=SEVERITY_TO_STRENGTH[sev],
                    file=ifile.rel_path,
                    line=ln,
                    col=col,
                    message=f"__all__ exports undefined symbol(s): {', '.join(missing)}",
                    fingerprint=make_fingerprint(
                        "python/invalid-dunder-all", ifile.rel_path, *sorted(missing)
                    ),
                    hint="Remove stale names from __all__ or define/import them at module scope.",
                )
            )

    # 2. Cross-OS test safety rules across test files
    for ifile in index.test_files:
        fcfg = file_configs.get(ifile.rel_path, config)
        for fn in ifile.functions:
            if not fn.name.startswith("test_") or fn.node is None:
                continue

            os_level = fcfg.effective_rule_level("python/global-os-name-monkeypatch")
            if os_level is not None:
                pos = _has_global_os_name_mutation(fn.node)
                if pos is not None:
                    sev = normalize_severity(os_level)
                    diagnostics.append(
                        Diagnostic(
                            rule_id="python/global-os-name-monkeypatch",
                            severity=sev,
                            strength=SEVERITY_TO_STRENGTH[sev],
                            file=ifile.rel_path,
                            line=pos[0],
                            col=pos[1],
                            message=f"Global monkeypatch.setattr on os.name in '{fn.qualname}'",
                            fingerprint=make_fingerprint(
                                "python/global-os-name-monkeypatch", ifile.rel_path, fn.qualname
                            ),
                            hint="Use scoped `unittest.mock.patch('os.name', ...)` instead.",
                        )
                    )

            killpg_level = fcfg.effective_rule_level("python/killpg-without-create")
            if killpg_level is not None:
                pos = _has_unguarded_killpg_patch(fn.node)
                if pos is not None:
                    sev = normalize_severity(killpg_level)
                    diagnostics.append(
                        Diagnostic(
                            rule_id="python/killpg-without-create",
                            severity=sev,
                            strength=SEVERITY_TO_STRENGTH[sev],
                            file=ifile.rel_path,
                            line=pos[0],
                            col=pos[1],
                            message=(
                                f"patch('os.killpg', ...) without create=True in '{fn.qualname}'"
                            ),
                            fingerprint=make_fingerprint(
                                "python/killpg-without-create", ifile.rel_path, fn.qualname
                            ),
                            hint="Pass `create=True` so the test passes on Windows.",
                        )
                    )

            tty_level = fcfg.effective_rule_level("python/unstubbed-termios-tty")
            if (
                tty_level is not None
                and fn.node is not None
                and _has_unstubbed_termios_or_tty(ifile.has_sys_platform_guard, fn.node)
            ):
                sev = normalize_severity(tty_level)
                diagnostics.append(
                    Diagnostic(
                        rule_id="python/unstubbed-termios-tty",
                        severity=sev,
                        strength=SEVERITY_TO_STRENGTH[sev],
                        file=ifile.rel_path,
                        line=fn.line,
                        col=fn.col,
                        message=(
                            f"Unstubbed termios/tty usage in '{fn.qualname}' "
                            "without sys.modules or platform guard"
                        ),
                        fingerprint=make_fingerprint(
                            "python/unstubbed-termios-tty", ifile.rel_path, fn.qualname
                        ),
                        hint="Stub `sys.modules` or guard with `sys.platform`.",
                    )
                )

    return diagnostics


__all__ = ["run_python_ext_rules"]
