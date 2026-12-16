"""Single-pass Python repository walker and AST indexer."""

from __future__ import annotations

import ast
import fnmatch
import os
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path

from pare_py.config import PareConfig
from pare_py.directives import FileDirectives, parse_file_directives


class _AstNormalizer(ast.NodeTransformer):
    """Normalize local variable and parameter identifiers for structural clone detection."""

    def visit_Name(self, node: ast.Name) -> ast.AST:
        return ast.copy_location(ast.Name(id="VAR", ctx=node.ctx), node)

    def visit_arg(self, node: ast.arg) -> ast.AST:
        return ast.copy_location(ast.arg(arg="ARG", annotation=None), node)


def normalize_ast_body(body: list[ast.stmt]) -> str:
    """Return a deterministic identifier-normalized AST dump of *body* (excluding docstrings)."""
    stmts = list(body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    norm = _AstNormalizer()
    dumped: list[str] = []
    for stmt in stmts:
        cloned = norm.visit(deepcopy(stmt))
        dumped.append(ast.dump(cloned, include_attributes=False))
    return "\n".join(dumped)


def extract_ast_kgrams(body: list[ast.stmt], k: int = 3) -> frozenset[str]:
    """Extract normalized AST node-type k-grams for near-clone Jaccard comparison."""
    stmts = list(body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    tokens: list[str] = []
    for stmt in stmts:
        for node in ast.walk(stmt):
            tokens.append(type(node).__name__)
    if len(tokens) < k:
        return frozenset(["|".join(tokens)]) if tokens else frozenset()
    return frozenset("|".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1))


def extract_param_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
    """Return parameter names excluding `self` and `cls`."""
    names: set[str] = set()
    args = node.args
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        if arg.arg not in ("self", "cls"):
            names.add(arg.arg)
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return frozenset(names)


def _count_body_statements(body: list[ast.stmt]) -> int:
    stmts = list(body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    count = 0
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.stmt):
                count += 1
    return count


def _is_override_method(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "override":
            return True
        if isinstance(dec, ast.Attribute) and dec.attr == "override":
            return True
    return False


def _is_ignored_guard(test: ast.expr, ignore_guards: set[str]) -> bool:
    if isinstance(test, ast.Name) and test.id in ignore_guards:
        return True
    return bool(isinstance(test, ast.Attribute) and test.attr in ignore_guards)


def _resolve_relative_module(
    current_module: str, is_pkg_init: bool, level: int, target: str | None
) -> str:
    parts = current_module.split(".") if current_module else []
    if not is_pkg_init and parts:
        parts = parts[:-1]
    drop = max(0, level - 1)
    if drop > len(parts):
        base: list[str] = []
    else:
        base = parts[: len(parts) - drop]
    if target:
        base.extend(target.split("."))
    return ".".join(p for p in base if p)


@dataclass(frozen=True)
class IndexedFunction:
    """Metadata and normalized AST representation for a function or method."""

    file: str
    module: str
    qualname: str
    name: str
    is_method: bool
    is_override: bool
    class_name: str | None
    line: int
    end_line: int
    col: int
    params: frozenset[str]
    stmt_count: int
    normalized_body: str
    kgrams: frozenset[str]
    node: ast.FunctionDef | ast.AsyncFunctionDef | None = None


@dataclass
class IndexedFile:
    """Single-pass indexed representation of a Python source file."""

    path: Path
    rel_path: str
    module: str
    is_test: bool
    is_conftest: bool
    source: str
    directives: FileDirectives
    has_sys_platform_guard: bool = False
    runtime_imports: list[tuple[str, int, int]] = field(default_factory=list)
    module_runtime_imports: list[tuple[str, int, int]] = field(default_factory=list)
    all_imports: set[str] = field(default_factory=set)
    functions: list[IndexedFunction] = field(default_factory=list)
    top_level_functions: list[IndexedFunction] = field(default_factory=list)
    defined_symbols: set[str] = field(default_factory=set)
    imported_names: set[str] = field(default_factory=set)
    dunder_all: tuple[list[str], int, int] | None = None
    fixtures: set[str] = field(default_factory=set)


@dataclass
class RepoIndex:
    """Repository-wide structural index built in a single pass."""

    root: Path
    files: list[IndexedFile] = field(default_factory=list)
    package_names: set[str] = field(default_factory=set)
    module_to_file: dict[str, IndexedFile] = field(default_factory=dict)
    import_graph: dict[str, set[str]] = field(default_factory=dict)
    module_import_graph: dict[str, set[str]] = field(default_factory=dict)
    conftest_fixtures: set[str] = field(default_factory=set)
    assert_helpers: set[str] = field(default_factory=set)

    @property
    def source_files(self) -> list[IndexedFile]:
        return [f for f in self.files if not f.is_test]

    @property
    def test_files(self) -> list[IndexedFile]:
        return [f for f in self.files if f.is_test]


ALWAYS_PRUNE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        ".env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "node_modules",
        "build",
        "dist",
        "target",
    }
)


def _should_prune_dir(dir_path: Path, rel_posix: str, exclude: list[str]) -> bool:
    name = dir_path.name
    if name in ALWAYS_PRUNE_DIRS or name.endswith(".egg-info"):
        return True
    if (dir_path / "pyvenv.cfg").is_file():
        return True
    return _is_excluded(rel_posix, exclude)


def _load_gitignore_patterns(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.is_file():
        return []
    patterns: list[str] = []
    try:
        for raw in gi.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            patterns.append(line.rstrip("/"))
    except OSError:
        return []
    return patterns


def _is_excluded(rel_posix: str, exclude_patterns: list[str]) -> bool:
    parts = rel_posix.split("/")
    for pat in exclude_patterns:
        norm = pat.strip().lstrip("./").rstrip("/")
        if not norm:
            continue
        if fnmatch.fnmatch(rel_posix, norm) or fnmatch.fnmatch(rel_posix, f"*/{norm}"):
            return True
        if any(fnmatch.fnmatch(part, norm) for part in parts):
            return True
    return False


def _module_name_for_path(root: Path, path: Path) -> str:
    try:
        rel = path.relative_to(root)
    except ValueError:
        return "" if path.name == "__init__.py" else path.stem
    parts = list(rel.parts)
    if parts[0] == "src" and len(parts) > 1:
        parts = parts[1:]
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1][:-3]
    return ".".join(p for p in parts if p)


def _is_test_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    name = parts[-1]
    if "tests" in parts or "test" in parts:
        return True
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


def _collect_imports(
    stmts: list[ast.stmt],
    *,
    current_module: str,
    is_pkg_init: bool,
    ignore_guards: set[str],
    runtime_out: list[tuple[str, int, int]],
    module_runtime_out: list[tuple[str, int, int]],
    all_out: set[str],
    in_ignored_guard: bool = False,
    in_function: bool = False,
) -> None:
    for stmt in stmts:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                all_out.add(alias.name)
                if not in_ignored_guard:
                    entry = (alias.name, stmt.lineno, stmt.col_offset + 1)
                    runtime_out.append(entry)
                    if not in_function:
                        module_runtime_out.append(entry)
        elif isinstance(stmt, ast.ImportFrom):
            resolved = (
                _resolve_relative_module(current_module, is_pkg_init, stmt.level, stmt.module)
                if stmt.level > 0
                else (stmt.module or "")
            )
            if resolved:
                all_out.add(resolved)
                if not in_ignored_guard:
                    entry = (resolved, stmt.lineno, stmt.col_offset + 1)
                    runtime_out.append(entry)
                    if not in_function:
                        module_runtime_out.append(entry)
        elif isinstance(stmt, ast.If):
            guarded = in_ignored_guard or _is_ignored_guard(stmt.test, ignore_guards)
            _collect_imports(
                stmt.body,
                current_module=current_module,
                is_pkg_init=is_pkg_init,
                ignore_guards=ignore_guards,
                runtime_out=runtime_out,
                module_runtime_out=module_runtime_out,
                all_out=all_out,
                in_ignored_guard=guarded,
                in_function=in_function,
            )
            _collect_imports(
                stmt.orelse,
                current_module=current_module,
                is_pkg_init=is_pkg_init,
                ignore_guards=ignore_guards,
                runtime_out=runtime_out,
                module_runtime_out=module_runtime_out,
                all_out=all_out,
                in_ignored_guard=in_ignored_guard,
                in_function=in_function,
            )
        else:
            child_in_fn = in_function or isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
            for attr in ("body", "orelse", "finalbody"):
                sub = getattr(stmt, attr, None)
                if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                    _collect_imports(
                        sub,
                        current_module=current_module,
                        is_pkg_init=is_pkg_init,
                        ignore_guards=ignore_guards,
                        runtime_out=runtime_out,
                        module_runtime_out=module_runtime_out,
                        all_out=all_out,
                        in_ignored_guard=in_ignored_guard,
                        in_function=child_in_fn,
                    )
            if isinstance(stmt, ast.Try):
                for handler in stmt.handlers:
                    _collect_imports(
                        handler.body,
                        current_module=current_module,
                        is_pkg_init=is_pkg_init,
                        ignore_guards=ignore_guards,
                        runtime_out=runtime_out,
                        module_runtime_out=module_runtime_out,
                        all_out=all_out,
                        in_ignored_guard=in_ignored_guard,
                        in_function=child_in_fn,
                    )


def _extract_dunder_all(tree: ast.Module) -> tuple[list[str], int, int] | None:
    for stmt in tree.body:
        target_is_all = False
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name) and t.id == "__all__":
                    target_is_all = True
                    value = stmt.value
                    break
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "__all__"
        ):
            target_is_all = True
            value = stmt.value
        if target_is_all and isinstance(value, (ast.List, ast.Tuple)):
            names: list[str] = []
            for elt in value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    names.append(elt.value)
            return names, stmt.lineno, stmt.col_offset + 1
    return None


def _extract_module_symbols(tree: ast.Module) -> tuple[set[str], set[str], set[str]]:
    defined: set[str] = set()
    imported: set[str] = set()
    fixtures: set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defined.add(stmt.name)
            for dec in stmt.decorator_list:
                if (
                    (isinstance(dec, ast.Attribute) and dec.attr == "fixture")
                    or (
                        isinstance(dec, ast.Call)
                        and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr == "fixture"
                    )
                    or (isinstance(dec, ast.Name) and dec.id == "fixture")
                ):
                    fixtures.add(stmt.name)
        elif isinstance(stmt, ast.ClassDef):
            defined.add(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    defined.add(t.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            defined.add(stmt.target.id)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                name = alias.asname or alias.name.split(".")[0]
                imported.add(name)
                defined.add(name)
        elif isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                name = alias.asname or alias.name
                imported.add(name)
                defined.add(name)
    return defined, imported, fixtures


def _index_functions(
    stmts: list[ast.stmt],
    *,
    rel_path: str,
    module: str,
    class_name: str | None,
    keep_test_nodes: bool,
    out_all: list[IndexedFunction],
    out_top: list[IndexedFunction],
) -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qual = f"{class_name}.{stmt.name}" if class_name else stmt.name
            fn = IndexedFunction(
                file=rel_path,
                module=module,
                qualname=qual,
                name=stmt.name,
                is_method=class_name is not None,
                is_override=_is_override_method(stmt),
                class_name=class_name,
                line=stmt.lineno,
                end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                col=stmt.col_offset + 1,
                params=extract_param_names(stmt),
                stmt_count=_count_body_statements(stmt.body),
                normalized_body=normalize_ast_body(stmt.body),
                kgrams=extract_ast_kgrams(stmt.body),
                node=stmt if (keep_test_nodes and stmt.name.startswith("test_")) else None,
            )
            out_all.append(fn)
            if class_name is None:
                out_top.append(fn)
        elif isinstance(stmt, ast.ClassDef):
            nested_name = f"{class_name}.{stmt.name}" if class_name else stmt.name
            _index_functions(
                stmt.body,
                rel_path=rel_path,
                module=module,
                class_name=nested_name,
                keep_test_nodes=keep_test_nodes,
                out_all=out_all,
                out_top=out_top,
            )


def _discover_python_files(root: Path, targets: list[Path], config: PareConfig) -> list[Path]:
    exclude = list(config.exclude) + _load_gitignore_patterns(root)
    search_roots: list[Path] = []
    if targets:
        search_roots = [t.resolve() for t in targets]
    else:
        for inc in config.include:
            candidate = (root / inc).resolve()
            if candidate.exists():
                search_roots.append(candidate)
        if not search_roots:
            search_roots = [root]

    discovered: list[Path] = []
    seen: set[Path] = set()
    for sr in search_roots:
        if sr.is_file():
            if sr.suffix == ".py" and sr not in seen:
                seen.add(sr)
                discovered.append(sr)
            continue
        if not sr.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(sr):
            cur_dir = Path(dirpath)
            pruned: list[str] = []
            for d in sorted(dirnames):
                child = cur_dir / d
                try:
                    rel = child.relative_to(root).as_posix()
                except ValueError:
                    rel = d
                if not _should_prune_dir(child, rel, exclude):
                    pruned.append(d)
            dirnames[:] = pruned
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                fpath = cur_dir / fname
                try:
                    rel = fpath.relative_to(root).as_posix()
                except ValueError:
                    rel = fname
                if _is_excluded(rel, exclude):
                    continue
                if fpath not in seen:
                    seen.add(fpath)
                    discovered.append(fpath)
    return sorted(discovered)


def build_repo_index(
    config: PareConfig,
    *,
    targets: list[Path] | None = None,
) -> RepoIndex:
    """Walk the repository and build a single-pass AST index."""
    root = config.root.resolve()
    ignore_guards = set(config.ignore_guards)
    py_files = _discover_python_files(root, targets or [], config)

    index = RepoIndex(root=root)

    for fpath in py_files:
        try:
            source = fpath.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(fpath))
        except (OSError, UnicodeDecodeError, ValueError, SyntaxError, RecursionError):
            continue

        try:
            rel_path = fpath.relative_to(root).as_posix()
        except ValueError:
            rel_path = fpath.name

        module = _module_name_for_path(root, fpath)
        is_test = _is_test_path(rel_path)
        is_conftest = fpath.name == "conftest.py"
        is_pkg_init = fpath.name == "__init__.py"

        directives = parse_file_directives(source)
        runtime_imports: list[tuple[str, int, int]] = []
        module_runtime_imports: list[tuple[str, int, int]] = []
        all_imports: set[str] = set()
        _collect_imports(
            tree.body,
            current_module=module,
            is_pkg_init=is_pkg_init,
            ignore_guards=ignore_guards,
            runtime_out=runtime_imports,
            module_runtime_out=module_runtime_imports,
            all_out=all_imports,
        )

        defined, imported, fixtures = _extract_module_symbols(tree)
        dunder_all = _extract_dunder_all(tree)

        funcs: list[IndexedFunction] = []
        top_funcs: list[IndexedFunction] = []
        _index_functions(
            tree.body,
            rel_path=rel_path,
            module=module,
            class_name=None,
            keep_test_nodes=is_test and not is_conftest,
            out_all=funcs,
            out_top=top_funcs,
        )

        ifile = IndexedFile(
            path=fpath,
            rel_path=rel_path,
            module=module,
            is_test=is_test,
            is_conftest=is_conftest,
            source=source,
            directives=directives,
            has_sys_platform_guard="sys.platform" in source,
            runtime_imports=runtime_imports,
            module_runtime_imports=module_runtime_imports,
            all_imports=all_imports,
            functions=funcs,
            top_level_functions=top_funcs,
            defined_symbols=defined,
            imported_names=imported,
            dunder_all=dunder_all,
            fixtures=fixtures,
        )
        index.files.append(ifile)
        if module:
            index.module_to_file[module] = ifile
        if not is_test and module:
            index.package_names.add(module.split(".")[0])
        if is_conftest:
            index.conftest_fixtures.update(fixtures)
        for fn in funcs:
            if fn.name.startswith(("assert_", "verify_", "check_")):
                index.assert_helpers.add(fn.name)

    # Build internal runtime import graphs (all runtime + module-scope only)
    known_modules = set(index.module_to_file.keys())

    def _resolve_edges(mod: str, imports: list[tuple[str, int, int]]) -> set[str]:
        edges: set[str] = set()
        for target, _ln, _col in imports:
            if target in known_modules and target != mod:
                edges.add(target)
            else:
                parts = target.split(".")
                while len(parts) > 1:
                    parts.pop()
                    cand = ".".join(parts)
                    if cand in known_modules and cand != mod:
                        edges.add(cand)
                        break
        return edges

    for ifile in index.files:
        if not ifile.module:
            continue
        index.import_graph[ifile.module] = _resolve_edges(ifile.module, ifile.runtime_imports)
        index.module_import_graph[ifile.module] = _resolve_edges(
            ifile.module, ifile.module_runtime_imports
        )

    return index


__all__ = [
    "IndexedFile",
    "IndexedFunction",
    "RepoIndex",
    "build_repo_index",
    "extract_ast_kgrams",
    "extract_param_names",
    "normalize_ast_body",
]
