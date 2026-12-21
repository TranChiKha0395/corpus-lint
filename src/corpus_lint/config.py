from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from corpus_lint.engine import DEFAULT_EXTENSIONS
from corpus_lint.models import Severity
from corpus_lint.rules.custom import CustomRegexRule, CustomRuleSpec

STARTER_CONFIG_TOML = """\
[corpus-lint]
strict = false
max_chunk_chars = 2000
min_dup_chars = 80
near_dup_threshold = 0.8
dup_check = true
workers = 0
require_meta = []
ignore_rules = []
exclude = ["CHANGELOG.md", "drafts/*"]
extensions = [".md", ".txt", ".rst", ".jsonl"]

# Example organization-specific custom regex rule:
# [[corpus-lint.custom_rules]]
# id = "POLICY-001"
# pattern = "\\\\bINTERNAL\\\\s+ONLY\\\\b"
# severity = "error"
# message = "Strip internal-only markers before RAG ingestion"
# case_insensitive = true
# extensions = [".md"]
"""


def write_starter_config(path: Path) -> Path:
    if path.exists():
        raise FileExistsError(f"Config file already exists: {path.as_posix()}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(STARTER_CONFIG_TOML, encoding="utf-8")
    return path


@dataclass(frozen=True, slots=True)
class LintConfig:
    strict: bool = False
    max_chunk_chars: int = 2000
    min_dup_chars: int = 80
    near_dup_threshold: float = 0.8
    dup_check: bool = True
    require_meta: tuple[str, ...] = ()
    ignore_rules: frozenset[str] = frozenset()
    extensions: frozenset[str] = DEFAULT_EXTENSIONS
    exclude: tuple[str, ...] = ()
    custom_rules: tuple[CustomRuleSpec, ...] = ()
    baseline: Path | None = None
    workers: int = 1


def _parse_extensions(raw: Any) -> frozenset[str]:
    return frozenset(
        ext.lower() if ext.startswith(".") else f".{ext.lower()}"
        for ext in raw
        if isinstance(ext, str) and ext.strip()
    )


def _parse_custom_rules(raw: Any) -> tuple[CustomRuleSpec, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("'custom_rules' must be a list of tables")

    specs: list[CustomRuleSpec] = []
    for idx, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"custom_rules[{idx}] must be a TOML table")

        rule_id = str(item.get("id", "")).strip().upper()
        pattern = item.get("pattern", "")
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"custom_rules[{idx}] requires a non-empty string 'pattern'")

        severity_raw = str(item.get("severity", "warning")).strip().lower()
        try:
            severity = Severity(severity_raw)
        except ValueError as exc:
            raise ValueError(
                f"custom_rules[{idx}] has invalid severity '{severity_raw}' "
                "(expected 'error' or 'warning')"
            ) from exc

        message = str(item.get("message", f"Matched custom rule {rule_id}")).strip()
        case_insensitive = bool(item.get("case_insensitive", False))
        rule_exts_raw = item.get("extensions")
        if rule_exts_raw is not None and not isinstance(rule_exts_raw, list):
            raise ValueError(f"custom_rules[{idx}].extensions must be a list of strings")
        rule_exts = _parse_extensions(rule_exts_raw) if rule_exts_raw else frozenset()

        spec = CustomRuleSpec(
            rule_id=rule_id,
            pattern=pattern,
            message=message,
            severity=severity,
            case_insensitive=case_insensitive,
            extensions=rule_exts,
        )
        # Validate regex compilation eagerly (fail-closed on bad config).
        CustomRegexRule(spec)
        specs.append(spec)

    return tuple(specs)


def load_config(path: Path | None = None) -> LintConfig:
    if path is None:
        candidate = Path.cwd() / "corpus-lint.toml"
        if not candidate.is_file():
            return LintConfig()
        path = candidate

    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    section = raw.get("corpus-lint", raw)
    if not isinstance(section, dict):
        raise ValueError("Invalid corpus-lint.toml structure")

    extensions_raw = section.get("extensions")
    extensions = (
        _parse_extensions(extensions_raw)
        if isinstance(extensions_raw, list)
        else DEFAULT_EXTENSIONS
    )

    require_meta_raw = section.get("require_meta", [])
    require_meta = tuple(
        str(item).strip() for item in require_meta_raw if str(item).strip()
    )

    ignore_raw = section.get("ignore_rules", [])
    ignore_rules = frozenset(
        str(item).strip().upper() for item in ignore_raw if str(item).strip()
    )

    exclude_raw = section.get("exclude", [])
    exclude = tuple(str(item).strip() for item in exclude_raw if str(item).strip())

    custom_rules = _parse_custom_rules(section.get("custom_rules"))

    baseline_raw = section.get("baseline")
    baseline: Path | None = None
    if baseline_raw is not None:
        if not isinstance(baseline_raw, str) or not baseline_raw.strip():
            raise ValueError("'baseline' must be a non-empty path string")
        candidate_baseline = Path(baseline_raw.strip())
        baseline = (
            candidate_baseline
            if candidate_baseline.is_absolute()
            else path.parent / candidate_baseline
        )

    workers = int(section.get("workers", 1))
    if workers < 0:
        raise ValueError("'workers' must be >= 0 (0 for auto)")

    return LintConfig(
        strict=bool(section.get("strict", False)),
        max_chunk_chars=int(section.get("max_chunk_chars", 2000)),
        min_dup_chars=int(section.get("min_dup_chars", 80)),
        near_dup_threshold=float(section.get("near_dup_threshold", 0.8)),
        dup_check=bool(section.get("dup_check", True)),
        require_meta=require_meta,
        ignore_rules=ignore_rules,
        extensions=extensions,
        exclude=exclude,
        custom_rules=custom_rules,
        baseline=baseline,
        workers=workers,
    )
