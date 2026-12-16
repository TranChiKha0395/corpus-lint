from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from corpus_lint.models import CorpusStats, Finding, LintReport, Severity
from corpus_lint.rules import (
    CorpusRule,
    DuplicateContentRule,
    EmptyDocumentRule,
    FrontmatterRule,
    JsonlIntegrityRule,
    MarkdownStructureRule,
    OversizedChunkRule,
    PiiLeakRule,
    RagHygieneRule,
    Rule,
)

DEFAULT_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".rst", ".jsonl"})
IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}
)

_DIRECTIVE_RE = re.compile(
    r"corpus-lint:\s*(ignore|disable)(?:\s+([A-Za-z0-9_,\-\s]+))?",
    re.IGNORECASE,
)


def parse_directives(content: str) -> tuple[set[str] | None, dict[int, set[str] | None]]:
    """Return (file_disabled_rules, line_ignored_rules).

    A value of None means all rules are suppressed for that file/line.
    """
    file_disabled: set[str] | None = set()
    line_ignored: dict[int, set[str] | None] = {}

    for lineno, line in enumerate(content.splitlines(), start=1):
        match = _DIRECTIVE_RE.search(line)
        if not match:
            continue
        action = match.group(1).lower()
        raw_ids = (match.group(2) or "").strip()
        ids = {
            token.strip().upper()
            for token in re.split(r"[,\s]+", raw_ids)
            if token.strip()
        }

        if action == "disable":
            if not ids:
                file_disabled = None
            elif file_disabled is not None:
                file_disabled.update(ids)
        else:
            if not ids:
                line_ignored[lineno] = None
            else:
                existing = line_ignored.get(lineno)
                if existing is None and lineno in line_ignored:
                    continue
                line_ignored.setdefault(lineno, set()).update(ids)

    return file_disabled, line_ignored


class LintEngine:
    """Scans files and directories against a configurable set of lint rules."""

    def __init__(
        self,
        rules: Sequence[Rule] | None = None,
        corpus_rules: Sequence[CorpusRule] | None = None,
        extensions: frozenset[str] = DEFAULT_EXTENSIONS,
        ignored_rules: frozenset[str] = frozenset(),
        exclude_patterns: Sequence[str] = (),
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
                MarkdownStructureRule(),
                RagHygieneRule(),
            )
        )
        self.corpus_rules: tuple[CorpusRule, ...] = (
            tuple(corpus_rules)
            if corpus_rules is not None
            else (DuplicateContentRule(),)
        )
        self.extensions = extensions
        self.ignored_rules = frozenset(r.upper() for r in ignored_rules)
        self.exclude_patterns: tuple[str, ...] = tuple(
            p.strip().replace("\\", "/") for p in exclude_patterns if p.strip()
        )

    def scan_paths(self, targets: Iterable[Path]) -> LintReport:
        report = LintReport()
        loaded_docs: list[tuple[Path, str]] = []
        directives_by_path: dict[Path, tuple[set[str] | None, dict[int, set[str] | None]]] = {}
        files_by_ext: dict[str, int] = {}
        total_bytes = 0
        total_chars = 0
        total_words = 0
        total_lines = 0

        for file_path in self.collect_files(targets):
            report.files_scanned += 1
            ext = file_path.suffix.lower() or "(none)"
            files_by_ext[ext] = files_by_ext.get(ext, 0) + 1

            content, encoding_finding = self._read_utf8(file_path)
            if encoding_finding is not None:
                if encoding_finding.rule_id.upper() not in self.ignored_rules:
                    report.findings.append(encoding_finding)
                continue
            assert content is not None
            total_bytes += len(content.encode("utf-8"))
            total_chars += len(content)
            total_words += len(content.split())
            total_lines += len(content.splitlines())

            directives = parse_directives(content)
            directives_by_path[file_path] = directives
            loaded_docs.append((file_path, content))
            raw_findings = self._run_file_rules(file_path, content)
            report.findings.extend(self._filter_findings(raw_findings, directives))

        for corpus_rule in self.corpus_rules:
            for finding in corpus_rule.check_corpus(loaded_docs):
                directives = directives_by_path.get(finding.path, (set(), {}))
                report.findings.extend(self._filter_findings([finding], directives))

        rule_counts: dict[str, int] = {}
        for finding in report.findings:
            rule_counts[finding.rule_id] = rule_counts.get(finding.rule_id, 0) + 1
        sorted_rule_counts = dict(
            sorted(rule_counts.items(), key=lambda item: (-item[1], item[0]))
        )
        health_score = max(0, 100 - report.error_count * 15 - report.warning_count * 5)
        report.stats = CorpusStats(
            total_bytes=total_bytes,
            total_chars=total_chars,
            total_words=total_words,
            total_lines=total_lines,
            files_by_extension=dict(sorted(files_by_ext.items())),
            findings_by_rule=sorted_rule_counts,
            health_score=health_score,
        )

        return report

    def scan_file(self, path: Path) -> list[Finding]:
        content, encoding_finding = self._read_utf8(path)
        if encoding_finding is not None:
            return (
                []
                if encoding_finding.rule_id.upper() in self.ignored_rules
                else [encoding_finding]
            )
        assert content is not None
        directives = parse_directives(content)
        return self._filter_findings(self._run_file_rules(path, content), directives)

    def _filter_findings(
        self,
        findings: Sequence[Finding],
        directives: tuple[set[str] | None, dict[int, set[str] | None]],
    ) -> list[Finding]:
        file_disabled, line_ignored = directives
        if file_disabled is None:
            return []

        kept: list[Finding] = []
        for finding in findings:
            rid = finding.rule_id.upper()
            if rid in self.ignored_rules or rid in file_disabled:
                continue
            if finding.line in line_ignored:
                ignored_on_line = line_ignored[finding.line]
                if ignored_on_line is None or rid in ignored_on_line:
                    continue
            kept.append(finding)
        return kept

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

    def _is_excluded(self, candidate: Path, root: Path | None = None) -> bool:
        if not self.exclude_patterns:
            return False

        candidates = [candidate.name, candidate.as_posix()]
        if root is not None:
            try:
                candidates.append(candidate.relative_to(root).as_posix())
            except ValueError:
                pass
        else:
            try:
                candidates.append(candidate.resolve().relative_to(Path.cwd().resolve()).as_posix())
            except ValueError:
                pass

        for pattern in self.exclude_patterns:
            if any(fnmatch.fnmatch(text, pattern) for text in candidates):
                return True
        return False

    def collect_files(self, targets: Iterable[Path]) -> list[Path]:
        files: list[Path] = []
        for target in targets:
            if target.is_file():
                if not self._is_excluded(target):
                    files.append(target)
            elif target.is_dir():
                for candidate in sorted(target.rglob("*")):
                    if any(part in IGNORED_DIRS for part in candidate.parts):
                        continue
                    if (
                        candidate.is_file()
                        and candidate.suffix.lower() in self.extensions
                        and not self._is_excluded(candidate, root=target)
                    ):
                        files.append(candidate)
        return files
