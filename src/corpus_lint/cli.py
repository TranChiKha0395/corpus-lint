from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from corpus_lint.config import load_config
from corpus_lint.engine import LintEngine
from corpus_lint.rules import (
    DuplicateContentRule,
    EmptyDocumentRule,
    FrontmatterRule,
    JsonlIntegrityRule,
    OversizedChunkRule,
    PiiLeakRule,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corpus-lint",
        description="Audit AI/RAG knowledge-base documents before ingestion.",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="File(s) or directories to scan.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to a corpus-lint.toml configuration file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit findings as JSON.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        default=None,
        help="Exit non-zero on warnings as well as errors.",
    )
    parser.add_argument(
        "--max-chunk-chars",
        type=int,
        default=None,
        help="Maximum character length for a single unbroken block (default: 2000).",
    )
    parser.add_argument(
        "--min-dup-chars",
        type=int,
        default=None,
        help="Minimum normalized paragraph length for duplicate detection (default: 80).",
    )
    parser.add_argument(
        "--no-dup-check",
        action="store_true",
        default=None,
        help="Disable duplicate document and paragraph checks.",
    )
    parser.add_argument(
        "--require-meta",
        default=None,
        help="Comma-separated YAML frontmatter fields required in Markdown files.",
    )
    parser.add_argument(
        "--ignore",
        default=None,
        help="Comma-separated rule IDs to ignore (e.g. STRUCT-002,DUP-002).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    missing = [p for p in args.paths if not p.exists()]
    if missing:
        for p in missing:
            print(f"error: path not found: {p}", file=sys.stderr)
        return 2

    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"error: failed to load config: {exc}", file=sys.stderr)
        return 2

    strict = cfg.strict if args.strict is None else args.strict
    max_chunk_chars = (
        cfg.max_chunk_chars if args.max_chunk_chars is None else args.max_chunk_chars
    )
    min_dup_chars = (
        cfg.min_dup_chars if args.min_dup_chars is None else args.min_dup_chars
    )
    dup_check = cfg.dup_check if args.no_dup_check is None else not args.no_dup_check
    required_meta = (
        cfg.require_meta
        if args.require_meta is None
        else tuple(f.strip() for f in args.require_meta.split(",") if f.strip())
    )
    cli_ignored = (
        frozenset()
        if args.ignore is None
        else frozenset(r.strip().upper() for r in args.ignore.split(",") if r.strip())
    )
    ignored_rules = cfg.ignore_rules | cli_ignored

    corpus_rules = (
        (DuplicateContentRule(min_paragraph_chars=min_dup_chars),) if dup_check else ()
    )
    engine = LintEngine(
        rules=(
            EmptyDocumentRule(),
            PiiLeakRule(),
            OversizedChunkRule(max_chars=max_chunk_chars),
            FrontmatterRule(required_fields=required_meta),
            JsonlIntegrityRule(),
        ),
        corpus_rules=corpus_rules,
        extensions=cfg.extensions,
        ignored_rules=ignored_rules,
    )
    report = engine.scan_paths(args.paths)

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for finding in report.findings:
            print(
                f"{finding.path.as_posix()}:{finding.line}: "
                f"[{finding.severity.upper()}] {finding.rule_id} - {finding.message}"
            )
        print(
            f"Scanned {report.files_scanned} file(s): "
            f"{report.error_count} error(s), {report.warning_count} warning(s)."
        )

    return 1 if report.has_failure(strict=strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
