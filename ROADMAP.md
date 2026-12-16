# Roadmap (`pare-py`)

- **`v0.0.1` (Completed):** Namespace reservation stub and `pare-spec` template sync.
- **`v0.1.0` (Completed):** Core `dag/*`, `dedup/*`, `hygiene/*`, `coverage/*`, `python/*`, inline directives, `[governance]` locks, `.pare-baseline.json`, and agent acceleration commands (`map`, `affected`, `skill install`) passing `pare-spec/conformance/`.
- **`v0.1.1` (Completed):** Virtualenv/cache pruning, k-gram & parameter-token candidate bucketing for `dedup/*`, false-positive refinements (`ignore_symbols`, `include_local_imports`, `similar-signature` body similarity gate, tailored `ad-hoc-bypass` hints), YAML frontmatter in `SKILL.md`, strict `ruff`/`mypy` + multi-OS CI gates, and 100% line/branch coverage.
- **`v0.2.0` (Next):** Expanded rule presets, incremental caching, and additional `pare-spec` conformance suites.
- **`v1.0.0`:** Full conformance certification and frozen rule semantics.
