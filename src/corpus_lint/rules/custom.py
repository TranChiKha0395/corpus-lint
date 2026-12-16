from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from corpus_lint.models import Finding, Severity


@dataclass(frozen=True, slots=True)
class CustomRuleSpec:
    rule_id: str
    pattern: str
    message: str
    severity: Severity = Severity.WARNING
    case_insensitive: bool = False
    extensions: frozenset[str] = frozenset()


class CustomRegexRule:
    """User-defined regex rule loaded from corpus-lint.toml."""

    def __init__(self, spec: CustomRuleSpec) -> None:
        rule_id = spec.rule_id.strip().upper()
        if not rule_id:
            raise ValueError("Custom rule 'id' must be a non-empty string")
        if not spec.pattern:
            raise ValueError(f"Custom rule '{rule_id}' must define a non-empty 'pattern'")

        flags = re.IGNORECASE if spec.case_insensitive else 0
        try:
            self._regex = re.compile(spec.pattern, flags)
        except re.error as exc:
            raise ValueError(f"Invalid regex for custom rule '{rule_id}': {exc}") from exc

        self.rule_id = rule_id
        self.spec = spec

    def check(self, path: Path, content: str) -> list[Finding]:
        if self.spec.extensions and path.suffix.lower() not in self.spec.extensions:
            return []

        findings: list[Finding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            if self._regex.search(line):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=self.spec.severity,
                        path=path,
                        line=lineno,
                        message=self.spec.message,
                    )
                )
        return findings
