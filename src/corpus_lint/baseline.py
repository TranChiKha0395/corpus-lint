from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from corpus_lint.models import CorpusStats, Finding, LintReport

BASELINE_VERSION = 1


def _normalize_path(path: Path, base_dir: Path | None = None) -> str:
    root = (base_dir or Path.cwd()).resolve()
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def finding_fingerprint(finding: Finding, *, base_dir: Path | None = None) -> str:
    """Return a line-number-independent fingerprint for a lint finding."""
    norm_path = _normalize_path(finding.path, base_dir=base_dir)
    raw = f"{norm_path}|{finding.rule_id.upper()}|{finding.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class Baseline:
    entries: dict[str, int]

    @classmethod
    def from_findings(
        cls,
        findings: Sequence[Finding],
        *,
        base_dir: Path | None = None,
    ) -> Baseline:
        counts = Counter(
            finding_fingerprint(finding, base_dir=base_dir) for finding in findings
        )
        return cls(entries=dict(sorted(counts.items())))


def save_baseline(
    path: Path,
    findings: Sequence[Finding],
    *,
    base_dir: Path | None = None,
) -> Baseline:
    baseline = Baseline.from_findings(findings, base_dir=base_dir)
    payload = {
        "version": BASELINE_VERSION,
        "entries": baseline.entries,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return baseline


def load_baseline(path: Path) -> Baseline:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON: {exc.msg}") from exc

    if not isinstance(raw, dict):
        raise ValueError("Baseline file must contain a JSON object")
    if raw.get("version") != BASELINE_VERSION:
        raise ValueError(
            f"Unsupported baseline version: {raw.get('version')!r} (expected {BASELINE_VERSION})"
        )

    entries_raw = raw.get("entries")
    if not isinstance(entries_raw, dict):
        raise ValueError("Baseline 'entries' must be a JSON object")

    entries: dict[str, int] = {}
    for key, value in entries_raw.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"Invalid baseline entry for key {key!r}")
        if value > 0:
            entries[key] = value
    return Baseline(entries=entries)


def apply_baseline(
    report: LintReport,
    baseline: Baseline,
    *,
    base_dir: Path | None = None,
) -> tuple[LintReport, int]:
    """Filter out baselined findings (by multiset fingerprint count) and return (new_report, suppressed)."""
    remaining = dict(baseline.entries)
    kept: list[Finding] = []
    suppressed = 0

    for finding in report.findings:
        fp = finding_fingerprint(finding, base_dir=base_dir)
        if remaining.get(fp, 0) > 0:
            remaining[fp] -= 1
            suppressed += 1
        else:
            kept.append(finding)

    filtered = LintReport(files_scanned=report.files_scanned, findings=kept)
    if report.stats is not None:
        rule_counts: dict[str, int] = {}
        for finding in kept:
            rule_counts[finding.rule_id] = rule_counts.get(finding.rule_id, 0) + 1
        sorted_rule_counts = dict(
            sorted(rule_counts.items(), key=lambda item: (-item[1], item[0]))
        )
        health_score = max(0, 100 - filtered.error_count * 15 - filtered.warning_count * 5)
        filtered.stats = CorpusStats(
            total_bytes=report.stats.total_bytes,
            total_chars=report.stats.total_chars,
            total_words=report.stats.total_words,
            total_lines=report.stats.total_lines,
            files_by_extension=dict(report.stats.files_by_extension),
            findings_by_rule=sorted_rule_counts,
            health_score=health_score,
        )

    return filtered, suppressed
