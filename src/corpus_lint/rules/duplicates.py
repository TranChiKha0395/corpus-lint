from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

from corpus_lint.models import Finding, Severity


def _normalize(text: str) -> str:
    return " ".join(text.split()).lower()


def _digest(normalized: str) -> str:
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _iter_paragraphs(content: str) -> list[tuple[int, str]]:
    paragraphs: list[tuple[int, str]] = []
    block_lines: list[str] = []
    block_start = 1

    for lineno, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            if block_lines:
                paragraphs.append((block_start, "\n".join(block_lines)))
                block_lines = []
        else:
            if not block_lines:
                block_start = lineno
            block_lines.append(line)

    if block_lines:
        paragraphs.append((block_start, "\n".join(block_lines)))

    return paragraphs


class DuplicateContentRule:
    """Detects duplicate documents (DUP-001) and duplicate paragraphs (DUP-002)."""

    rule_id = "DUP"

    def __init__(self, min_paragraph_chars: int = 80) -> None:
        if min_paragraph_chars <= 0:
            raise ValueError("min_paragraph_chars must be positive")
        self.min_paragraph_chars = min_paragraph_chars

    def check_corpus(self, documents: Sequence[tuple[Path, str]]) -> list[Finding]:
        findings: list[Finding] = []
        seen_docs: dict[str, Path] = {}
        seen_paragraphs: dict[str, tuple[Path, int]] = {}

        for path, content in documents:
            norm_doc = _normalize(content)
            if not norm_doc:
                continue

            doc_hash = _digest(norm_doc)
            if doc_hash in seen_docs:
                first_path = seen_docs[doc_hash]
                findings.append(
                    Finding(
                        rule_id="DUP-001",
                        severity=Severity.WARNING,
                        path=path,
                        line=1,
                        message=f"Duplicate document content (matches {first_path.as_posix()})",
                    )
                )
                continue
            seen_docs[doc_hash] = path

            for start_line, block in _iter_paragraphs(content):
                norm_block = _normalize(block)
                if len(norm_block) < self.min_paragraph_chars:
                    continue
                block_hash = _digest(norm_block)
                if block_hash in seen_paragraphs:
                    first_path, first_line = seen_paragraphs[block_hash]
                    findings.append(
                        Finding(
                            rule_id="DUP-002",
                            severity=Severity.WARNING,
                            path=path,
                            line=start_line,
                            message=(
                                "Duplicate paragraph detected "
                                f"(matches {first_path.as_posix()}:{first_line})"
                            ),
                        )
                    )
                else:
                    seen_paragraphs[block_hash] = (path, start_line)

        return findings
