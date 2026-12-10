from __future__ import annotations

import json
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from corpus_lint.models import LintReport, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_URL = "https://github.com/TranChiKha0395/corpus-lint"

RULE_DESCRIPTIONS: dict[str, str] = {
    "ENC-001": "Document is not valid UTF-8.",
    "PII-001": "Potential email address detected.",
    "PII-002": "Potential phone number detected.",
    "SEC-001": "Potential API key, token, or private key detected.",
    "SEC-002": "Hidden zero-width, BiDi override, or Unicode Tag characters detected.",
    "SEC-003": "Potential indirect prompt-injection phrase detected.",
    "STRUCT-001": "Document is empty or contains only whitespace.",
    "STRUCT-002": "Unbroken text block exceeds RAG chunk size threshold.",
    "STRUCT-003": "Invalid JSONL row or non-object JSON record.",
    "STRUCT-004": "Markdown heading skips one or more heading levels.",
    "STRUCT-005": "Broken relative Markdown link target.",
    "DUP-001": "Duplicate document content across corpus.",
    "DUP-002": "Duplicate paragraph detected across or within documents.",
    "DUP-003": "Near-duplicate paragraph detected via shingle similarity.",
    "META-001": "Malformed or unterminated YAML frontmatter.",
    "META-002": "Missing or empty required YAML frontmatter field.",
}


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


def format_text(report: LintReport) -> str:
    lines = [
        f"{finding.path.as_posix()}:{finding.line}: "
        f"[{finding.severity.upper()}] {finding.rule_id} - {finding.message}"
        for finding in report.findings
    ]
    lines.append(
        f"Scanned {report.files_scanned} file(s): "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )
    return "\n".join(lines)


def format_json(report: LintReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_sarif(report: LintReport, *, tool_version: str | None = None) -> str:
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

    payload: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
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
        ],
    }
    return json.dumps(payload, indent=2)


def format_report(report: LintReport, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "text":
        return format_text(report)
    raise ValueError(f"Unsupported output format: {fmt}")
