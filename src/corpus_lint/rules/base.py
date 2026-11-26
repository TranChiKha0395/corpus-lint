from __future__ import annotations

from pathlib import Path
from typing import Protocol

from corpus_lint.models import Finding


class Rule(Protocol):
    """Protocol for pluggable corpus lint rules."""

    rule_id: str

    def check(self, path: Path, content: str) -> list[Finding]:
        """Inspect document content and return any lint findings."""
        ...
