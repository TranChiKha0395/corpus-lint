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
class LintReport:
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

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

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "errors": self.error_count,
            "warnings": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
        }
