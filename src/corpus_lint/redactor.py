from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from corpus_lint.engine import DEFAULT_EXTENSIONS, LintEngine, parse_directives
from corpus_lint.rules.pii import PII_PATTERNS


@dataclass(frozen=True, slots=True)
class RedactionResult:
    path: Path
    replacements: int
    rules_applied: tuple[str, ...]


def redact_content(
    content: str,
    ignored_rules: frozenset[str] = frozenset(),
) -> tuple[str, int, tuple[str, ...]]:
    """Redact PII and secret matches while respecting ignore/disable directives."""
    global_ignored = frozenset(r.upper() for r in ignored_rules)
    file_disabled, line_ignored = parse_directives(content)
    if file_disabled is None:
        return content, 0, ()

    out_lines: list[str] = []
    total_replacements = 0
    applied: set[str] = set()

    for lineno, line in enumerate(content.splitlines(keepends=True), start=1):
        suppressed_line = line_ignored.get(lineno)
        if lineno in line_ignored and suppressed_line is None:
            out_lines.append(line)
            continue

        updated = line
        for entry in PII_PATTERNS:
            rid = entry.rule_id.upper()
            if rid in global_ignored or rid in file_disabled:
                continue
            if suppressed_line is not None and rid in suppressed_line:
                continue
            updated, count = entry.pattern.subn(entry.placeholder, updated)
            if count:
                total_replacements += count
                applied.add(entry.rule_id)
        out_lines.append(updated)

    return "".join(out_lines), total_replacements, tuple(sorted(applied))


def redact_paths(
    targets: Iterable[Path],
    *,
    dry_run: bool = False,
    extensions: frozenset[str] = DEFAULT_EXTENSIONS,
    ignored_rules: frozenset[str] = frozenset(),
    exclude_patterns: Sequence[str] = (),
) -> list[RedactionResult]:
    """Scan target files/directories and redact PII/secrets safely (UTF-8 only)."""
    engine = LintEngine(
        rules=(),
        corpus_rules=(),
        extensions=extensions,
        exclude_patterns=exclude_patterns,
    )
    results: list[RedactionResult] = []

    for path in engine.collect_files(targets):
        try:
            original = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        sanitized, count, applied = redact_content(original, ignored_rules=ignored_rules)
        if count > 0:
            if not dry_run:
                path.write_text(sanitized, encoding="utf-8")
            results.append(
                RedactionResult(path=path, replacements=count, rules_applied=applied)
            )

    return results
