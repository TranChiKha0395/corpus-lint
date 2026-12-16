from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    path: Path
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": str(self.severity),
            "path": self.path.as_posix(),
            "line": self.line,
            "message": self.message,
        }


@dataclass(slots=True)
class CorpusStats:
    total_bytes: int = 0
    total_chars: int = 0
    total_words: int = 0
    total_lines: int = 0
    files_by_extension: dict[str, int] = field(default_factory=dict)
    findings_by_rule: dict[str, int] = field(default_factory=dict)
    health_score: int = 100

    @property
    def estimated_tokens(self) -> int:
        return (self.total_chars + 3) // 4 if self.total_chars > 0 else 0

    @property
    def grade(self) -> str:
        if self.health_score >= 90:
            return "A"
        if self.health_score >= 80:
            return "B"
        if self.health_score >= 70:
            return "C"
        if self.health_score >= 60:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "total_chars": self.total_chars,
            "total_words": self.total_words,
            "total_lines": self.total_lines,
            "estimated_tokens": self.estimated_tokens,
            "files_by_extension": dict(self.files_by_extension),
            "findings_by_rule": dict(self.findings_by_rule),
            "health_score": self.health_score,
            "grade": self.grade,
        }


@dataclass(slots=True)
class LintReport:
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    stats: CorpusStats | None = None

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    def has_failure(self, strict: bool = False) -> bool:
        if strict:
            return len(self.findings) > 0
        return self.error_count > 0

    def to_dict(self, *, include_stats: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "files_scanned": self.files_scanned,
            "errors": self.error_count,
            "warnings": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
        }
        if include_stats and self.stats is not None:
            data["stats"] = self.stats.to_dict()
        return data
