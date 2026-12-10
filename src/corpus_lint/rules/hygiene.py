from __future__ import annotations

import re
from pathlib import Path

from corpus_lint.models import Finding, Severity

_BIDI_CONTROLS = frozenset(
    {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
_INVISIBLE_CHARS = frozenset({"\u200b", "\u2060", "\ufeff"})

_PROMPT_INJECTION_RE = re.compile(
    r"(?:"
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b"
    r"|\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b"
    r"|\boverride\s+(?:the\s+)?system\s+prompt\b"
    r"|\b(?:reveal|dump|print)\s+(?:your|the)\s+system\s+prompt\b"
    r"|\byou\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|unrestricted\s+mode)\b"
    r")",
    re.IGNORECASE,
)


def _suspicious_codepoints(line: str, *, allow_leading_bom: bool) -> list[str]:
    found: list[str] = []
    seen: set[int] = set()
    for idx, ch in enumerate(line):
        if allow_leading_bom and idx == 0 and ch == "\ufeff":
            continue
        cp = ord(ch)
        if ch in _BIDI_CONTROLS or ch in _INVISIBLE_CHARS or 0xE0000 <= cp <= 0xE007F:
            if cp not in seen:
                seen.add(cp)
                found.append(f"U+{cp:04X}")
    return found


class RagHygieneRule:
    """Detects hidden Unicode smuggling (SEC-002) and prompt-injection text (SEC-003)."""

    rule_id = "SEC-HYGIENE"

    def check(self, path: Path, content: str) -> list[Finding]:
        findings: list[Finding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            codepoints = _suspicious_codepoints(line, allow_leading_bom=(lineno == 1))
            if codepoints:
                sample = ", ".join(codepoints[:4])
                suffix = ", ..." if len(codepoints) > 4 else ""
                findings.append(
                    Finding(
                        rule_id="SEC-002",
                        severity=Severity.ERROR,
                        path=path,
                        line=lineno,
                        message=(
                            f"Hidden or BiDi control Unicode detected ({sample}{suffix})"
                        ),
                    )
                )

            if _PROMPT_INJECTION_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="SEC-003",
                        severity=Severity.WARNING,
                        path=path,
                        line=lineno,
                        message="Potential indirect prompt-injection phrase detected",
                    )
                )

        return findings
