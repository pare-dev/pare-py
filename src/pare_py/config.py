"""Configuration discovery, validation, and governance locks for pare-py."""

from __future__ import annotations

import fnmatch
import tomllib
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    """Raised when configuration is invalid or unreadable (CLI exit code 2)."""


VALID_TOP_LEVEL_KEYS = frozenset(
    {"version", "extend", "project", "governance", "rules", "languages"}
)
VALID_PROJECT_KEYS = frozenset({"include", "exclude", "preset", "baseline"})
VALID_GOVERNANCE_KEYS = frozenset(
    {"inline_config", "forbid_inline_suppressions", "require_suppression_reason"}
)
VALID_RULE_SECTIONS = frozenset({"dag", "dedup", "hygiene", "coverage"})
VALID_RULE_LEVELS = frozenset({"error", "warn", "warning", "note", "off"})

VALID_DAG_KEYS = frozenset(
    {
        "import-cycle",
        "layer-violation",
        "import-budget",
        "max_transitive_imports",
        "ignore_guards",
        "include_local_imports",
        "layers",
    }
)
VALID_DEDUP_KEYS = frozenset(
    {
        "exact-ast-clone",
        "near-ast-clone",
        "similar-signature",
        "duplicate-symbol",
        "min_statements",
        "jaccard_threshold",
        "name_similarity_threshold",
        "param_jaccard_threshold",
        "method_mode",
        "burst_threshold",
        "ignore_symbols",
    }
)
VALID_HYGIENE_KEYS = frozenset(
    {
        "assertionless-test",
        "tautological-check",
        "untargeted-test",
        "tracker-test-name",
        "ad-hoc-bypass",
        "forbidden_name_patterns",
        "extra_assert_calls",
    }
)
VALID_COVERAGE_KEYS = frozenset(
    {
        "project-floor",
        "file-floor",
        "project_min",
        "file_min",
        "groups",
        "env",
        "artifact",
    }
)
VALID_PYTHON_EXT_KEYS = frozenset(
    {
        "global-os-name-monkeypatch",
        "killpg-without-create",
        "unstubbed-termios-tty",
        "invalid-dunder-all",
    }
)

DEFAULT_RULE_LEVELS: dict[str, str] = {
    "dag/import-cycle": "error",
    "dag/layer-violation": "error",
    "dag/import-budget": "warn",
    "dedup/exact-ast-clone": "error",
    "dedup/near-ast-clone": "warn",
    "dedup/similar-signature": "warn",
    "dedup/duplicate-symbol": "warn",
    "hygiene/assertionless-test": "error",
    "hygiene/tautological-check": "error",
    "hygiene/untargeted-test": "warn",
    "hygiene/tracker-test-name": "warn",
    "hygiene/ad-hoc-bypass": "warn",
    "coverage/project-floor": "error",
    "coverage/file-floor": "warn",
    "python/global-os-name-monkeypatch": "error",
    "python/killpg-without-create": "error",
    "python/unstubbed-termios-tty": "warn",
    "python/invalid-dunder-all": "error",
}


@dataclass(frozen=True)
class GovernanceConfig:
    """Immutable [governance] locks (cannot be relaxed by inline blocks)."""

    inline_config: str = "allow"  # "allow" | "warn" | "forbid"
    forbid_inline_suppressions: bool = False
    require_suppression_reason: bool = False


@dataclass
class PareConfig:
    """Resolved pare-py configuration."""

    root: Path
    config_path: Path | None = None
    include: list[str] = field(default_factory=lambda: ["src", "tests"])
    exclude: list[str] = field(
        default_factory=lambda: [
            ".git",
            ".venv",
            "venv",
            "__pycache__",
            "build",
            "dist",
            ".eggs",
            "*.egg-info",
            ".reference",
            "node_modules",
        ]
    )
    preset: str = "default"
    baseline: str | None = ".pare-baseline.json"
    governance: GovernanceConfig = field(default_factory=GovernanceConfig)
    rule_levels: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_RULE_LEVELS))
    max_transitive_imports: int = 25
    ignore_guards: list[str] = field(default_factory=lambda: ["TYPE_CHECKING"])
    include_local_imports: bool = False
    layers: dict[str, list[str]] = field(default_factory=dict)
    min_statements: int = 8
    jaccard_threshold: float = 0.85
    name_similarity_threshold: float = 0.80
    param_jaccard_threshold: float = 0.75
    method_mode: str = "scan"
    burst_threshold: int = 10
    ignore_symbols: list[str] = field(default_factory=lambda: ["main"])
    forbidden_name_patterns: list[str] = field(
        default_factory=lambda: [r"^test_(?:c\d+_|cluster_|phase_)"]
    )
    extra_assert_calls: list[str] = field(default_factory=list)
    project_min: float = 80.0
    file_min: float = 75.0
    coverage_groups: dict[str, Any] = field(default_factory=dict)
    coverage_env: dict[str, Any] = field(default_factory=dict)
    coverage_artifact: str = "coverage.json"
    select: list[str] = field(default_factory=list)
    ignore: list[str] = field(default_factory=list)

    def effective_rule_level(self, rule_id: str) -> str | None:
        """Return effective level ('error' | 'warn' | 'note') or None if disabled."""
        if self.select and not any(fnmatch.fnmatch(rule_id, pat) for pat in self.select):
            return None
        if self.ignore and any(fnmatch.fnmatch(rule_id, pat) for pat in self.ignore):
            return None
        level = self.rule_levels.get(rule_id, "warn")
        if level == "off":
            return None
        if self.preset == "strict" and level in ("warn", "warning"):
            return "error"
        return "warn" if level == "warning" else level


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deep-merge tables; lists and scalars replace."""
    merged = deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = deepcopy(val)
    return merged


def _validate_keys(data: dict[str, Any], allowed: frozenset[str], section: str) -> None:
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ConfigError(f"Unknown key(s) in {section}: {', '.join(unknown)}")


def _validate_rule_level(value: Any, rule_name: str) -> str:
    if not isinstance(value, str) or value.lower() not in VALID_RULE_LEVELS:
        raise ConfigError(
            f"Invalid rule level for {rule_name!r}: {value!r} "
            f"(expected one of {sorted(VALID_RULE_LEVELS)})"
        )
    return value.lower()


def _validate_raw_config(raw: dict[str, Any], *, allow_ext_shortcut: bool = False) -> None:
    allowed_top = VALID_TOP_LEVEL_KEYS | ({"ext"} if allow_ext_shortcut else set())
    _validate_keys(raw, allowed_top, "top-level config")

    if "version" in raw and raw["version"] != 1:
        raise ConfigError(f"Unsupported config version: {raw['version']!r} (expected 1)")

    if "project" in raw:
        proj = raw["project"]
        if not isinstance(proj, dict):
            raise ConfigError("[project] must be a table")
        _validate_keys(proj, VALID_PROJECT_KEYS, "[project]")
        if "preset" in proj and proj["preset"] not in ("default", "strict"):
            raise ConfigError(f"Invalid [project].preset: {proj['preset']!r}")

    if "governance" in raw:
        gov = raw["governance"]
        if not isinstance(gov, dict):
            raise ConfigError("[governance] must be a table")
        _validate_keys(gov, VALID_GOVERNANCE_KEYS, "[governance]")
        if "inline_config" in gov and gov["inline_config"] not in ("allow", "warn", "forbid"):
            raise ConfigError(f"Invalid [governance].inline_config: {gov['inline_config']!r}")

    if "rules" in raw:
        rules = raw["rules"]
        if not isinstance(rules, dict):
            raise ConfigError("[rules] must be a table")
        _validate_keys(rules, VALID_RULE_SECTIONS, "[rules]")
        _validate_rules_table(rules, "[rules]")

    if "ext" in raw:
        ext = raw["ext"]
        if not isinstance(ext, dict):
            raise ConfigError("[tool.pare.ext] must be a table")
        _validate_keys(ext, VALID_PYTHON_EXT_KEYS, "[tool.pare.ext]")
        for k, v in ext.items():
            _validate_rule_level(v, f"python/{k}")

    if "languages" in raw:
        langs = raw["languages"]
        if not isinstance(langs, dict):
            raise ConfigError("[languages] must be a table")
        if "python" in langs:
            py_tbl = langs["python"]
            if not isinstance(py_tbl, dict):
                raise ConfigError("[languages.python] must be a table")
            _validate_keys(py_tbl, frozenset({"rules", "ext"}), "[languages.python]")
            if "rules" in py_tbl:
                if not isinstance(py_tbl["rules"], dict):
                    raise ConfigError("[languages.python.rules] must be a table")
                _validate_keys(py_tbl["rules"], VALID_RULE_SECTIONS, "[languages.python.rules]")
                _validate_rules_table(py_tbl["rules"], "[languages.python.rules]")
            if "ext" in py_tbl:
                if not isinstance(py_tbl["ext"], dict):
                    raise ConfigError("[languages.python.ext] must be a table")
                _validate_keys(py_tbl["ext"], VALID_PYTHON_EXT_KEYS, "[languages.python.ext]")
                for k, v in py_tbl["ext"].items():
                    _validate_rule_level(v, f"python/{k}")


def _validate_rules_table(rules: dict[str, Any], prefix: str) -> None:
    section_map = {
        "dag": VALID_DAG_KEYS,
        "dedup": VALID_DEDUP_KEYS,
        "hygiene": VALID_HYGIENE_KEYS,
        "coverage": VALID_COVERAGE_KEYS,
    }
    for sec_name, allowed_keys in section_map.items():
        if sec_name not in rules:
            continue
        sec = rules[sec_name]
        if not isinstance(sec, dict):
            raise ConfigError(f"{prefix}.{sec_name} must be a table")
        _validate_keys(sec, allowed_keys, f"{prefix}.{sec_name}")
        for k, v in sec.items():
            if "-" in k:
                _validate_rule_level(v, f"{sec_name}/{k}")


def find_vcs_root(start: Path) -> Path:
    """Walk upward to find the nearest VCS/project root, or return start."""
    cur = start.resolve()
    if cur.is_file():
        cur = cur.parent
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return parent
    for parent in (cur, *cur.parents):
        if any(
            (parent / marker).is_file() for marker in ("pare.toml", ".pare.toml", "pyproject.toml")
        ):
            return parent
    for parent in (cur, *cur.parents):
        if (parent / "src").is_dir() and (parent / "tests").is_dir():
            return parent
    return cur


def discover_config_file(start: Path) -> Path | None:
    """Walk upward to VCS root; stop at first pare.toml / .pare.toml / pyproject.toml."""
    cur = start.resolve()
    if cur.is_file():
        cur = cur.parent
    vcs_root = find_vcs_root(cur)
    parent = cur
    while True:
        for name in ("pare.toml", ".pare.toml"):
            candidate = parent / name
            if candidate.is_file():
                return candidate
        pyproject = parent / "pyproject.toml"
        if pyproject.is_file():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ConfigError(f"Failed to parse {pyproject}: {exc}") from exc
            if isinstance(data.get("tool"), dict) and "pare" in data["tool"]:
                return pyproject
        if parent == vcs_root:
            return None
        parent = parent.parent


def _read_raw_toml(path: Path, seen: set[Path]) -> tuple[dict[str, Any], bool]:
    resolved = path.resolve()
    if resolved in seen:
        raise ConfigError(f"Cyclic config extend detected: {resolved}")
    seen.add(resolved)
    try:
        data = tomllib.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to read config {resolved}: {exc}") from exc

    allow_ext_shortcut = False
    if resolved.name == "pyproject.toml":
        tool_pare = data.get("tool", {}).get("pare")
        if not isinstance(tool_pare, dict):
            raise ConfigError(f"No [tool.pare] table found in {resolved}")
        raw = dict(tool_pare)
        allow_ext_shortcut = True
    else:
        raw = data

    _validate_raw_config(raw, allow_ext_shortcut=allow_ext_shortcut)

    extend_ref = raw.get("extend")
    if extend_ref is not None:
        if not isinstance(extend_ref, str):
            raise ConfigError("'extend' must be a string path")
        base_path = (resolved.parent / extend_ref).resolve()
        base_raw, _ = _read_raw_toml(base_path, seen)
        merged = _deep_merge(base_raw, {k: v for k, v in raw.items() if k != "extend"})
        return merged, allow_ext_shortcut

    return raw, allow_ext_shortcut


def build_config_from_raw(
    raw: dict[str, Any],
    *,
    root: Path,
    config_path: Path | None = None,
) -> PareConfig:
    """Build a validated PareConfig from a raw parsed TOML dictionary."""
    cfg = PareConfig(root=root.resolve(), config_path=config_path)

    proj = raw.get("project", {})
    if "include" in proj:
        cfg.include = list(proj["include"])
    if "exclude" in proj:
        cfg.exclude = list(proj["exclude"])
    if "preset" in proj:
        cfg.preset = str(proj["preset"])
    if "baseline" in proj:
        cfg.baseline = str(proj["baseline"]) if proj["baseline"] else None

    gov = raw.get("governance", {})
    cfg.governance = GovernanceConfig(
        inline_config=str(gov.get("inline_config", "allow")),
        forbid_inline_suppressions=bool(gov.get("forbid_inline_suppressions", False)),
        require_suppression_reason=bool(gov.get("require_suppression_reason", False)),
    )

    rules = deepcopy(raw.get("rules", {}))
    py_lang = raw.get("languages", {}).get("python", {})
    if isinstance(py_lang.get("rules"), dict):
        rules = _deep_merge(rules, py_lang["rules"])

    _apply_rules_to_config(cfg, rules)

    ext = dict(raw.get("ext", {}))
    if isinstance(py_lang.get("ext"), dict):
        ext.update(py_lang["ext"])
    for slug, level in ext.items():
        cfg.rule_levels[f"python/{slug}"] = _validate_rule_level(level, f"python/{slug}")

    return cfg


def _apply_rules_to_config(cfg: PareConfig, rules: dict[str, Any]) -> None:
    dag = rules.get("dag", {})
    for slug in ("import-cycle", "layer-violation", "import-budget"):
        if slug in dag:
            cfg.rule_levels[f"dag/{slug}"] = _validate_rule_level(dag[slug], f"dag/{slug}")
    if "max_transitive_imports" in dag:
        cfg.max_transitive_imports = int(dag["max_transitive_imports"])
    if "ignore_guards" in dag:
        cfg.ignore_guards = list(dag["ignore_guards"])
    if "include_local_imports" in dag:
        cfg.include_local_imports = bool(dag["include_local_imports"])
    if "layers" in dag:
        cfg.layers = {str(k): list(v) for k, v in dag["layers"].items()}

    dedup = rules.get("dedup", {})
    for slug in ("exact-ast-clone", "near-ast-clone", "similar-signature", "duplicate-symbol"):
        if slug in dedup:
            cfg.rule_levels[f"dedup/{slug}"] = _validate_rule_level(dedup[slug], f"dedup/{slug}")
    if "min_statements" in dedup:
        cfg.min_statements = int(dedup["min_statements"])
    if "jaccard_threshold" in dedup:
        cfg.jaccard_threshold = float(dedup["jaccard_threshold"])
    if "name_similarity_threshold" in dedup:
        cfg.name_similarity_threshold = float(dedup["name_similarity_threshold"])
    if "param_jaccard_threshold" in dedup:
        cfg.param_jaccard_threshold = float(dedup["param_jaccard_threshold"])
    if "method_mode" in dedup:
        mode = str(dedup["method_mode"])
        if mode not in ("scan", "ignore-overrides", "off"):
            raise ConfigError(f"Invalid [rules.dedup].method_mode: {mode!r}")
        cfg.method_mode = mode
    if "burst_threshold" in dedup:
        cfg.burst_threshold = int(dedup["burst_threshold"])
    if "ignore_symbols" in dedup:
        cfg.ignore_symbols = [str(s) for s in dedup["ignore_symbols"]]

    hyg = rules.get("hygiene", {})
    for slug in (
        "assertionless-test",
        "tautological-check",
        "untargeted-test",
        "tracker-test-name",
        "ad-hoc-bypass",
    ):
        if slug in hyg:
            cfg.rule_levels[f"hygiene/{slug}"] = _validate_rule_level(hyg[slug], f"hygiene/{slug}")
    if "forbidden_name_patterns" in hyg:
        cfg.forbidden_name_patterns = list(hyg["forbidden_name_patterns"])
    if "extra_assert_calls" in hyg:
        cfg.extra_assert_calls = list(hyg["extra_assert_calls"])

    cov = rules.get("coverage", {})
    for slug in ("project-floor", "file-floor"):
        if slug in cov:
            cfg.rule_levels[f"coverage/{slug}"] = _validate_rule_level(
                cov[slug], f"coverage/{slug}"
            )
    if "project_min" in cov:
        cfg.project_min = float(cov["project_min"])
    if "file_min" in cov:
        cfg.file_min = float(cov["file_min"])
    if "groups" in cov:
        cfg.coverage_groups = dict(cov["groups"])
    if "env" in cov:
        cfg.coverage_env = dict(cov["env"])
    if "artifact" in cov:
        cfg.coverage_artifact = str(cov["artifact"])


def load_config(
    target_path: Path,
    *,
    explicit_config: Path | None = None,
) -> PareConfig:
    """Discover and load configuration for *target_path*."""
    root = find_vcs_root(target_path)
    cfg_path = (
        explicit_config.resolve()
        if explicit_config is not None
        else discover_config_file(target_path)
    )
    if cfg_path is None:
        return PareConfig(root=root, config_path=None)
    raw, _ = _read_raw_toml(cfg_path, set())
    return build_config_from_raw(raw, root=cfg_path.parent, config_path=cfg_path)


def apply_inline_metadata(config: PareConfig, inline_raw: dict[str, Any]) -> PareConfig:
    """Overlay a file's `# /// pare` metadata block onto *config*, preserving [governance] locks."""
    if config.governance.inline_config == "forbid":
        return config

    sanitized = {k: v for k, v in inline_raw.items() if k != "governance"}
    _validate_raw_config(sanitized, allow_ext_shortcut=True)

    merged_cfg = deepcopy(config)
    if "rules" in sanitized and isinstance(sanitized["rules"], dict):
        _apply_rules_to_config(merged_cfg, sanitized["rules"])
    if "ext" in sanitized and isinstance(sanitized["ext"], dict):
        for slug, level in sanitized["ext"].items():
            merged_cfg.rule_levels[f"python/{slug}"] = _validate_rule_level(level, f"python/{slug}")
    py_lang = sanitized.get("languages", {}).get("python", {})
    if "rules" in py_lang:
        _apply_rules_to_config(merged_cfg, py_lang["rules"])
    if "ext" in py_lang:
        for slug, level in py_lang["ext"].items():
            merged_cfg.rule_levels[f"python/{slug}"] = _validate_rule_level(level, f"python/{slug}")
    # Governance locks are strictly immutable from inline metadata.
    merged_cfg.governance = config.governance
    return merged_cfg


__all__ = [
    "DEFAULT_RULE_LEVELS",
    "ConfigError",
    "GovernanceConfig",
    "PareConfig",
    "apply_inline_metadata",
    "build_config_from_raw",
    "discover_config_file",
    "find_vcs_root",
    "load_config",
]
