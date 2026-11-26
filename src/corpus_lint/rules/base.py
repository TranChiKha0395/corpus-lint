from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from corpus_lint.models import Finding


class Rule(Protocol):
    """Protocol for pluggable single-file corpus lint rules."""

    rule_id: str

    def check(self, path: Path, content: str) -> list[Finding]:
        """Inspect document content and return any lint findings."""
        ...


class CorpusRule(Protocol):
    """Protocol for cross-document corpus lint rules."""

    rule_id: str

    def check_corpus(self, documents: Sequence[tuple[Path, str]]) -> list[Finding]:
        """Inspect multiple documents together and return any lint findings."""
        ...
