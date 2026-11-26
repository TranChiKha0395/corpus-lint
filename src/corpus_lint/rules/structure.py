from __future__ import annotations

import json
from pathlib import Path

from corpus_lint.models import Finding, Severity


class EmptyDocumentRule:
    """Flags empty or whitespace-only documents."""

    rule_id = "STRUCT-001"

    def check(self, path: Path, content: str) -> list[Finding]:
        if not content.strip():
            return [
                Finding(
                    rule_id=self.rule_id,
                    severity=Severity.ERROR,
                    path=path,
                    line=1,
                    message="Document is empty or contains only whitespace",
                )
            ]
        return []


class OversizedChunkRule:
    """Flags unbroken text blocks that exceed the target RAG chunk size."""

    rule_id = "STRUCT-002"

    def __init__(self, max_chars: int = 2000) -> None:
        if max_chars <= 0:
            raise ValueError("max_chars must be positive")
        self.max_chars = max_chars

    def check(self, path: Path, content: str) -> list[Finding]:
        findings: list[Finding] = []
        block_start = 1
        block_chars = 0

        def flush_block() -> None:
            if block_chars > self.max_chars:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.WARNING,
                        path=path,
                        line=block_start,
                        message=(
                            f"Unbroken block has {block_chars} chars "
                            f"(limit: {self.max_chars}); consider splitting for RAG chunking"
                        ),
                    )
                )

        for lineno, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                flush_block()
                block_chars = 0
                block_start = lineno + 1
            else:
                if block_chars == 0:
                    block_start = lineno
                block_chars += len(line) + 1

        flush_block()
        return findings


class JsonlIntegrityRule:
    """Validates that every non-empty line in a .jsonl file is a valid JSON object."""

    rule_id = "STRUCT-003"

    def check(self, path: Path, content: str) -> list[Finding]:
        if path.suffix.lower() != ".jsonl":
            return []

        findings: list[Finding] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.ERROR,
                        path=path,
                        line=lineno,
                        message=f"Invalid JSONL line: {exc.msg}",
                    )
                )
                continue

            if not isinstance(parsed, dict):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.ERROR,
                        path=path,
                        line=lineno,
                        message="JSONL row must be a JSON object",
                    )
                )

        return findings
