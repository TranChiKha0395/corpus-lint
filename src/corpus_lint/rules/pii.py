from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from corpus_lint.models import Finding, Severity


@dataclass(frozen=True, slots=True)
class PiiPattern:
    rule_id: str
    message: str
    placeholder: str
    pattern: re.Pattern[str]


# Ordered from most specific to least specific so tokens and emails take
# precedence over generic phone-number digit sequences.
PII_PATTERNS: tuple[PiiPattern, ...] = (
    PiiPattern(
        rule_id="SEC-001",
        message="Potential API key or access token detected",
        placeholder="[REDACTED:SECRET]",
        pattern=re.compile(
            r"(?:"
            r"\bsk-[A-Za-z0-9]{20,}\b"
            r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
            r"|\bAKIA[0-9A-Z]{16}\b"
            r"|\bAIza[0-9A-Za-z\-_]{35}\b"
            r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
            r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
            r")"
        ),
    ),
    PiiPattern(
        rule_id="PII-001",
        message="Potential email address detected",
        placeholder="[REDACTED:EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    PiiPattern(
        rule_id="PII-002",
        message="Potential phone number detected",
        placeholder="[REDACTED:PHONE]",
        pattern=re.compile(
            r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)"
        ),
    ),
)


class PiiLeakRule:
    """Detects common PII and leaked secrets without echoing sensitive values."""

    rule_id = "PII"

    def check(self, path: Path, content: str) -> list[Finding]:
        findings: list[Finding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            claimed_spans: list[tuple[int, int]] = []
            for entry in PII_PATTERNS:
                matched_new_span = False
                for match in entry.pattern.finditer(line):
                    start, end = match.span()
                    if any(start < c_end and end > c_start for c_start, c_end in claimed_spans):
                        continue
                    claimed_spans.append((start, end))
                    matched_new_span = True
                if matched_new_span:
                    findings.append(
                        Finding(
                            rule_id=entry.rule_id,
                            severity=Severity.ERROR,
                            path=path,
                            line=lineno,
                            message=entry.message,
                        )
                    )
        return findings
