"""Unit tests for inline `# pare:` directives, `# /// pare` metadata, and suppression visibility."""

from __future__ import annotations

from pare_py.config import GovernanceConfig
from pare_py.directives import apply_suppression, parse_file_directives
from pare_py.models import Diagnostic, make_fingerprint


def test_parse_all_directive_actions_and_metadata() -> None:
    fd = parse_file_directives(
        "# /// pare\n"
        "# [rules.dedup]\n"
        "# min_statements = 12\n"
        "# ///\n"
        "# pare: ignore-next-line dag/import-cycle -- next\n"
        "import a\n"
        "# pare: disable dedup/* -- block\n"
        "def f(): pass\n"
        "# pare: enable dedup/*\n"
        "def g(): pass\n"
        "x = 1  # pare: ignore dedup/exact-ast-clone -- intentional\n"
    )
    assert fd.inline_metadata == {"rules": {"dedup": {"min_statements": 12}}}
    assert fd.find_matching_directive("dag/import-cycle", 6) is not None
    assert fd.find_matching_directive("dedup/exact-ast-clone", 8) is not None
    assert fd.find_matching_directive("dedup/exact-ast-clone", 10) is None
    assert fd.find_matching_directive("dedup/exact-ast-clone", 11) is not None


def test_directives_fallback_on_token_error_and_noop_suppression() -> None:
    fd_err = parse_file_directives('x = """unclosed\n# pare: ignore dag/import-cycle -- ok\n')
    assert len(fd_err.directives) == 1

    diag = Diagnostic(
        rule_id="dag/import-cycle",
        severity="error",
        strength="hard",
        file="a.py",
        line=1,
        col=1,
        message="m",
        fingerprint=make_fingerprint("dag/import-cycle", "a.py"),
    )
    assert apply_suppression(diag, None, GovernanceConfig()) == diag


def test_directives_non_matching_rules_and_compact_metadata() -> None:
    fd = parse_file_directives(
        "# /// pare\n"
        "#[rules.dedup]\n"
        "#min_statements = 5\n"
        "# ///\n"
        "# pare: file-ignore dag/* -- ok\n"
        "# pare: disable dag/import-cycle -- ok\n"
        "x = 1\n"
        "# pare: enable dag/import-cycle\n"
        "y = 2\n"
    )
    assert fd.inline_metadata == {"rules": {"dedup": {"min_statements": 5}}}
    assert fd.find_matching_directive("dedup/exact-ast-clone", 7) is None
    assert fd.find_matching_directive("dag/import-cycle", 7) is not None

    # Same-line ignore on earlier line does not disable later lines
    fd_early = parse_file_directives("x = 1  # pare: ignore dag/import-cycle -- line 1\ny = 2\n")
    assert fd_early.find_matching_directive("dag/import-cycle", 2) is None
