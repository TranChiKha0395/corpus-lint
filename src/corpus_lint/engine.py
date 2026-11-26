from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path

from corpus_lint.models import Finding, LintReport, Severity
from corpus_lint.rules import (
    CorpusRule,
    DuplicateContentRule,
    EmptyDocumentRule,
    FrontmatterRule,
    JsonlIntegrityRule,
    OversizedChunkRule,
    PiiLeakRule,
    Rule,
)

DEFAULT_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".rst", ".jsonl"})
IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}
)


class LintEngine:
    """Scans files and directories against a configurable set of lint rules."""

    def __init__(
        self,
        rules: Sequence[Rule] | None = None,
        corpus_rules: Sequence[CorpusRule] | None = None,
        extensions: frozenset[str] = DEFAULT_EXTENSIONS,
    ) -> None:
        self.rules: tuple[Rule, ...] = (
            tuple(rules)
            if rules is not None
            else (
                EmptyDocumentRule(),
                PiiLeakRule(),
                OversizedChunkRule(),
                FrontmatterRule(),
                JsonlIntegrityRule(),
            )
        )
        self.corpus_rules: tuple[CorpusRule, ...] = (
            tuple(corpus_rules)
            if corpus_rules is not None
            else (DuplicateContentRule(),)
        )
        self.extensions = extensions

    def scan_paths(self, targets: Iterable[Path]) -> LintReport:
        report = LintReport()
        loaded_docs: list[tuple[Path, str]] = []

        for file_path in self._collect_files(targets):
            report.files_scanned += 1
            content, encoding_finding = self._read_utf8(file_path)
            if encoding_finding is not None:
                report.findings.append(encoding_finding)
                continue
            assert content is not None
            loaded_docs.append((file_path, content))
            report.findings.extend(self._run_file_rules(file_path, content))

        for corpus_rule in self.corpus_rules:
            report.findings.extend(corpus_rule.check_corpus(loaded_docs))

        return report

    def scan_file(self, path: Path) -> list[Finding]:
        content, encoding_finding = self._read_utf8(path)
        if encoding_finding is not None:
            return [encoding_finding]
        assert content is not None
        return self._run_file_rules(path, content)

    def _read_utf8(self, path: Path) -> tuple[str | None, Finding | None]:
        try:
            return path.read_text(encoding="utf-8"), None
        except UnicodeDecodeError:
            return None, Finding(
                rule_id="ENC-001",
                severity=Severity.ERROR,
                path=path,
                line=1,
                message="File is not valid UTF-8",
            )

    def _run_file_rules(self, path: Path, content: str) -> list[Finding]:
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
