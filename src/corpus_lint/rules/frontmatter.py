from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from corpus_lint.models import Finding, Severity

_MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})


class FrontmatterRule:
    """Validates YAML frontmatter syntax (META-001) and required fields (META-002)."""

    rule_id = "META"

    def __init__(self, required_fields: Sequence[str] = ()) -> None:
        self.required_fields: tuple[str, ...] = tuple(
            f.strip() for f in required_fields if f.strip()
        )

    def check(self, path: Path, content: str) -> list[Finding]:
        if path.suffix.lower() not in _MARKDOWN_SUFFIXES:
            return []

        lines = content.splitlines()
        if not lines or lines[0].strip() != "---":
            if self.required_fields:
                fields_str = ", ".join(self.required_fields)
                return [
                    Finding(
                        rule_id="META-002",
                        severity=Severity.ERROR,
                        path=path,
                        line=1,
                        message=f"Missing YAML frontmatter block (required fields: {fields_str})",
                    )
                ]
            return []

        end_idx: int | None = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                end_idx = idx
                break

        if end_idx is None:
            return [
                Finding(
                    rule_id="META-001",
                    severity=Severity.ERROR,
                    path=path,
                    line=1,
                    message="Unterminated YAML frontmatter block (missing closing '---')",
                )
            ]

        findings: list[Finding] = []
        fields: dict[str, str] = {}
        current_key: str | None = None

        for idx in range(1, end_idx):
            raw = lines[idx]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if raw[0].isspace():
                # Indented continuation or YAML list item for current_key
                if current_key is not None and not fields[current_key]:
                    fields[current_key] = stripped
                continue

            if ":" not in raw:
                findings.append(
                    Finding(
                        rule_id="META-001",
                        severity=Severity.ERROR,
                        path=path,
                        line=idx + 1,
                        message="Malformed YAML frontmatter line (expected 'key: value')",
                    )
                )
                current_key = None
                continue

            key, _, value = raw.partition(":")
            key = key.strip()
            if not key:
                findings.append(
                    Finding(
                        rule_id="META-001",
                        severity=Severity.ERROR,
                        path=path,
                        line=idx + 1,
                        message="Empty key in YAML frontmatter",
                    )
                )
                current_key = None
                continue

            fields[key] = value.strip()
            current_key = key

        for req in self.required_fields:
            if not fields.get(req):
                findings.append(
                    Finding(
                        rule_id="META-002",
                        severity=Severity.ERROR,
                        path=path,
                        line=1,
                        message=f"Missing or empty required frontmatter field: '{req}'",
                    )
                )

        return findings
