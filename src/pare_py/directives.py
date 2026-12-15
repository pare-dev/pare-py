"""Tokenizer-based inline directive parser and never-silent suppression engine."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import io
import re
import tokenize
import tomllib
from typing import Any

from pare_py.config import GovernanceConfig
from pare_py.models import Diagnostic

DIRECTIVE_RE = re.compile(
    r"^#\s*pare:\s+"
    r"(?P<action>ignore-next-line|ignore|disable|enable|file-ignore)\s+"
    r"(?P<rules>[a-z][a-z0-9]*/(?:[a-z][a-z0-9-]*|\*)(?:\s*,\s*[a-z][a-z0-9]*/(?:[a-z][a-z0-9-]*|\*))*)"
    r"(?:\s+--(?P<reason>.*))?$"
)


@dataclass(frozen=True)
class Directive:
    """A parsed `# pare: ...` comment directive."""

    action: str
    patterns: tuple[str, ...]
    reason: str | None
    line: int

    def matches(self, rule_id: str) -> bool:
        return any(fnmatch.fnmatch(rule_id, pat) for pat in self.patterns)


@dataclass
class FileDirectives:
    """All inline directives and optional `# /// pare` metadata for a single file."""

    directives: list[Directive] = field(default_factory=list)
    inline_metadata: dict[str, Any] | None = None
    inline_metadata_line: int | None = None

    def find_matching_directive(self, rule_id: str, line: int) -> Directive | None:
        """Return the active directive suppressing *rule_id* at *line*, if any."""
        # 1. File-level ignores
        for d in self.directives:
            if d.action == "file-ignore" and d.matches(rule_id):
                return d
        # 2. Same-line ignore or previous-line ignore-next-line
        for d in self.directives:
            if d.action == "ignore" and d.line == line and d.matches(rule_id):
                return d
            if d.action == "ignore-next-line" and d.line == line - 1 and d.matches(rule_id):
                return d
        # 3. Block disable/enable state
        active_disable: Directive | None = None
        for d in self.directives:
            if d.line > line:
                break
            if not d.matches(rule_id):
                continue
            if d.action == "disable":
                active_disable = d
            elif d.action == "enable":
                active_disable = None
        return active_disable


def parse_directive_comment(comment_text: str, line: int) -> Directive | None:
    """Parse a single Python comment token into a Directive if it matches the locked grammar."""
    text = comment_text.strip()
    if not text.startswith("#"):
        text = "# " + text
    m = DIRECTIVE_RE.match(text)
    if not m:
        return None
    action = m.group("action")
    rules = tuple(p.strip() for p in m.group("rules").split(",") if p.strip())
    raw_reason = m.group("reason")
    reason = raw_reason.strip() if raw_reason is not None else None
    if reason == "":
        reason = None
    return Directive(action=action, patterns=rules, reason=reason, line=line)


def parse_file_directives(source: str) -> FileDirectives:
    """Extract all `# pare:` directives and `# /// pare` metadata blocks via `tokenize`."""
    result = FileDirectives()
    comments: list[tuple[int, str]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.string))
    except (tokenize.TokenError, IndentationError):
        for idx, raw_line in enumerate(source.splitlines(), start=1):
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                comments.append((idx, stripped))

    in_meta = False
    meta_lines: list[str] = []
    meta_start_line: int | None = None

    for line_no, text in comments:
        stripped = text.strip()
        if not in_meta and stripped == "# /// pare":
            in_meta = True
            meta_start_line = line_no
            meta_lines = []
            continue
        if in_meta:
            if stripped == "# ///":
                in_meta = False
                toml_text = "\n".join(meta_lines)
                try:
                    parsed = tomllib.loads(toml_text)
                    if isinstance(parsed, dict):
                        result.inline_metadata = parsed
                        result.inline_metadata_line = meta_start_line
                except tomllib.TOMLDecodeError:
                    pass
                continue
            body = stripped[1:]
            if body.startswith(" "):
                body = body[1:]
            meta_lines.append(body)
            continue

        directive = parse_directive_comment(text, line_no)
        if directive is not None:
            result.directives.append(directive)

    return result


def apply_suppression(
    diag: Diagnostic,
    directive: Directive | None,
    governance: GovernanceConfig,
) -> Diagnostic:
    """Apply never-silent suppression visibility rules to a single diagnostic."""
    if directive is None:
        return diag

    if governance.forbid_inline_suppressions:
        return Diagnostic(
            rule_id=diag.rule_id,
            severity="error",
            strength="hard",
            suppressed=False,
            suppression_reason=None,
            file=diag.file,
            line=diag.line,
            col=diag.col,
            end_line=diag.end_line,
            end_col=diag.end_col,
            message=f"{diag.message} (inline suppressions are forbidden by [governance])",
            fingerprint=diag.fingerprint,
            hint="Remove inline `# pare:` suppression or fix the underlying issue.",
        )

    if directive.reason:
        return Diagnostic(
            rule_id=diag.rule_id,
            severity="note",
            strength="weak",
            suppressed=True,
            suppression_reason=directive.reason,
            file=diag.file,
            line=diag.line,
            col=diag.col,
            end_line=diag.end_line,
            end_col=diag.end_col,
            message=diag.message,
            fingerprint=diag.fingerprint,
            hint=diag.hint,
        )

    # Unreasoned or blank reason
    if governance.require_suppression_reason:
        return Diagnostic(
            rule_id=diag.rule_id,
            severity="error",
            strength="hard",
            suppressed=True,
            suppression_reason=None,
            file=diag.file,
            line=diag.line,
            col=diag.col,
            end_line=diag.end_line,
            end_col=diag.end_col,
            message=f"{diag.message} (suppression missing required `-- <reason>`)",
            fingerprint=diag.fingerprint,
            hint="Attach a concrete rationale using `-- <reason>`.",
        )

    return Diagnostic(
        rule_id=diag.rule_id,
        severity="warning",
        strength="strong",
        suppressed=True,
        suppression_reason=None,
        file=diag.file,
        line=diag.line,
        col=diag.col,
        end_line=diag.end_line,
        end_col=diag.end_col,
        message=diag.message,
        fingerprint=diag.fingerprint,
        hint=diag.hint or "Attach a rationale with `-- <reason>` to downgrade to a weak note.",
    )


__all__ = [
    "DIRECTIVE_RE",
    "Directive",
    "FileDirectives",
    "apply_suppression",
    "parse_directive_comment",
    "parse_file_directives",
]
