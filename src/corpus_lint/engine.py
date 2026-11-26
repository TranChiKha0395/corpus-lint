from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path

from corpus_lint.models import Finding, LintReport, Severity
from corpus_lint.rules import EmptyDocumentRule, OversizedChunkRule, PiiLeakRule, Rule

DEFAULT_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".rst", ".jsonl"})
IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}
)


class LintEngine:
    """Scans files and directories against a configurable set of lint rules."""

    def __init__(
        self,
        rules: Sequence[Rule] | None = None,
        extensions: frozenset[str] = DEFAULT_EXTENSIONS,
    ) -> None:
        self.rules: tuple[Rule, ...] = (
            tuple(rules)
            if rules is not None
            else (EmptyDocumentRule(), PiiLeakRule(), OversizedChunkRule())
        )
        self.extensions = extensions

    def scan_paths(self, targets: Iterable[Path]) -> LintReport:
        report = LintReport()
        for file_path in self._collect_files(targets):
            report.files_scanned += 1
            report.findings.extend(self.scan_file(file_path))
        return report

    def scan_file(self, path: Path) -> list[Finding]:
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return [
                Finding(
                    rule_id="ENC-001",
                    severity=Severity.ERROR,
                    path=path,
                    line=1,
                    message="File is not valid UTF-8",
                )
            ]

        findings: list[Finding] = []
        for rule in self.rules:
            findings.extend(rule.check(path, content))
        return findings

    def _collect_files(self, targets: Iterable[Path]) -> list[Path]:
        files: list[Path] = []
        for target in targets:
            if target.is_file():
                files.append(target)
            elif target.is_dir():
                for candidate in sorted(target.rglob("*")):
                    if any(part in IGNORED_DIRS for part in candidate.parts):
                        continue
                    if candidate.is_file() and candidate.suffix.lower() in self.extensions:
                        files.append(candidate)
        return files
