# Changelog

All notable changes to `pare-py` will be documented in this file.

## [0.1.1]
- Pruned virtualenvs (`.venv`, `pyvenv.cfg`), caches, and `.gitignore` directories during single-pass indexing; dropped retained AST trees from non-test `IndexedFile`s.
- Replaced $O(N^2)$ `dedup/near-ast-clone` and `dedup/similar-signature` loops with rarest shared k-gram and parameter-token candidate bucketing.
- Eliminated field-test false positives: `[rules.dedup].ignore_symbols = ["main"]`, `[languages.python.rules.dag].include_local_imports = false`, `dedup/similar-signature` AST body similarity gate (`>= 0.35`), and tailored `hygiene/ad-hoc-bypass` hints.
- Added YAML frontmatter to `skills/pare-py/SKILL.md`, enforced `ruff`, strict `mypy`, multi-OS CI, and 100.0% line/branch coverage across Python 3.11–3.13.

## [0.1.0]
- Implemented `pare-py` v0.1.0 zero-dependency structural hygiene engine (`dag`, `dedup`, `hygiene`, `coverage`, `python/*`).
- Added `[rules.coverage.env]` three-valued static branch masking, immutable `[governance]` locks, never-silent `# pare:` suppressions, `.pare-baseline.json`, and SARIF 2.1.0 / JSON v0.1 reporting.

## [Unreleased]
- Initial scaffold synced from `pare-spec` (`52875fa`).
