from __future__ import annotations

import re
from pathlib import Path

from corpus_lint.models import Finding, Severity

_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "PII-001",
        "Potential email address detected",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "PII-002",
        "Potential phone number detected",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)"),
    ),
    (
        "SEC-001",
        "Potential API key or access token detected",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
)


class PiiLeakRule:
    """Detects common PII and leaked secrets without echoing sensitive values."""

    rule_id = "PII"

    def check(self, path: Path, content: str) -> list[Finding]:
        findings: list[Finding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule_id, message, pattern in _PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=Severity.ERROR,
                            path=path,
                            line=lineno,
                            message=message,
                        )
                    )
        return findings
