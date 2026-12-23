from __future__ import annotations

import json
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from corpus_lint.models import LintReport, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_URL = "https://github.com/TranChiKha0395/corpus-lint"

RULE_CATALOG: tuple[tuple[str, Severity, str], ...] = (
    ("ENC-001", Severity.ERROR, "Document is not valid UTF-8."),
    ("PII-001", Severity.ERROR, "Potential email address detected."),
    ("PII-002", Severity.ERROR, "Potential phone number detected."),
    ("SEC-001", Severity.ERROR, "Potential API key, token, or private key detected."),
    ("SEC-002", Severity.ERROR, "Hidden zero-width, BiDi override, or Unicode Tag characters detected."),
    ("SEC-003", Severity.WARNING, "Potential indirect prompt-injection phrase detected."),
    ("STRUCT-001", Severity.ERROR, "Document is empty or contains only whitespace."),
    ("STRUCT-002", Severity.WARNING, "Unbroken text block exceeds RAG chunk size threshold."),
    ("STRUCT-003", Severity.ERROR, "Invalid JSONL row or non-object JSON record."),
    ("STRUCT-004", Severity.WARNING, "Markdown heading skips one or more heading levels."),
    ("STRUCT-005", Severity.WARNING, "Broken relative Markdown link target."),
    ("STRUCT-006", Severity.WARNING, "Markdown pipe table row column count does not match header."),
    ("STRUCT-007", Severity.ERROR, "Unclosed fenced code block before end of document."),
    ("DUP-001", Severity.WARNING, "Duplicate document content across corpus."),
    ("DUP-002", Severity.WARNING, "Duplicate paragraph detected across or within documents."),
    ("DUP-003", Severity.WARNING, "Near-duplicate paragraph detected via shingle similarity."),
    ("META-001", Severity.ERROR, "Malformed or unterminated YAML frontmatter."),
    ("META-002", Severity.ERROR, "Missing or empty required YAML frontmatter field."),
)

RULE_DESCRIPTIONS: dict[str, str] = {
    rule_id: desc for rule_id, _, desc in RULE_CATALOG
}


def format_rules_catalog(*, as_json: bool = False) -> str:
    if as_json:
        return json.dumps(
            [
                {
                    "rule_id": rule_id,
                    "severity": str(severity),
                    "description": desc,
                }
                for rule_id, severity, desc in RULE_CATALOG
            ],
            indent=2,
        )
    lines = [f"{'RULE ID':<12} {'SEVERITY':<9} DESCRIPTION", "-" * 72]
    for rule_id, severity, desc in RULE_CATALOG:
        lines.append(f"{rule_id:<12} {str(severity):<9} {desc}")
    return "\n".join(lines)


def _package_version() -> str:
    try:
        return version("corpus-lint")
    except PackageNotFoundError:
        return "0.0.0"


def _artifact_uri(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def format_text(report: LintReport, *, include_stats: bool = False) -> str:
    lines = [
        f"{finding.path.as_posix()}:{finding.line}: "
        f"[{finding.severity.upper()}] {finding.rule_id} - {finding.message}"
        for finding in report.findings
    ]
    lines.append(
        f"Scanned {report.files_scanned} file(s): "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )
    if include_stats and report.stats is not None:
        stats = report.stats
        ext_summary = (
            ", ".join(f"{ext}={count}" for ext, count in stats.files_by_extension.items())
            or "none"
        )
        lines.extend(
            [
                "",
                "--- Corpus Health Scorecard ---",
                f"Health Score : {stats.health_score}/100 (Grade {stats.grade})",
                f"Files by Ext : {ext_summary}",
                (
                    f"Volume       : {stats.total_lines:,} lines | "
                    f"{stats.total_words:,} words | "
                    f"~{stats.estimated_tokens:,} est. tokens ({stats.total_bytes:,} bytes)"
                ),
            ]
        )
        if stats.findings_by_rule:
            top_rules = ", ".join(
                f"{rid}={count}" for rid, count in stats.findings_by_rule.items()
            )
            lines.append(f"By Rule      : {top_rules}")
    return "\n".join(lines)


def format_json(report: LintReport, *, include_stats: bool = False) -> str:
    return json.dumps(report.to_dict(include_stats=include_stats), indent=2)


def format_sarif(
    report: LintReport,
    *,
    tool_version: str | None = None,
    include_stats: bool = False,
) -> str:
    seen_rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in seen_rules:
            seen_rules[finding.rule_id] = {
                "id": finding.rule_id,
                "shortDescription": {
                    "text": RULE_DESCRIPTIONS.get(finding.rule_id, finding.message)
                },
            }

        level = "error" if finding.severity == Severity.ERROR else "warning"
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _artifact_uri(finding.path)},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
            }
        )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "corpus-lint",
                "version": tool_version or _package_version(),
                "informationUri": REPO_URL,
                "rules": list(seen_rules.values()),
            }
        },
        "results": results,
    }
    if include_stats and report.stats is not None:
        run["properties"] = {"corpusStats": report.stats.to_dict()}

    payload: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(payload, indent=2)


def _escape_gh_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_property(value: str) -> str:
    return _escape_gh_data(value).replace(":", "%3A").replace(",", "%2C")


def format_github(report: LintReport, *, include_stats: bool = False) -> str:
    lines: list[str] = []
    for finding in report.findings:
        level = "error" if finding.severity == Severity.ERROR else "warning"
        uri = _escape_gh_property(_artifact_uri(finding.path))
        title = _escape_gh_property(finding.rule_id)
        msg = _escape_gh_data(finding.message)
        lines.append(f"::{level} file={uri},line={max(1, finding.line)},title={title}::{msg}")

    if include_stats and report.stats is not None:
        stats = report.stats
        lines.append(
            f"::notice title=corpus-lint::Scanned {report.files_scanned} file(s) - "
            f"Health Score {stats.health_score}/100 (Grade {stats.grade}), "
            f"~{stats.estimated_tokens:,} est. tokens"
        )
    return "\n".join(lines)


def format_report(
    report: LintReport, fmt: str, *, include_stats: bool = False
) -> str:
    if fmt == "json":
        return format_json(report, include_stats=include_stats)
    if fmt == "sarif":
        return format_sarif(report, include_stats=include_stats)
    if fmt == "github":
        return format_github(report, include_stats=include_stats)
    if fmt == "text":
        return format_text(report, include_stats=include_stats)
    raise ValueError(f"Unsupported output format: {fmt}")
