from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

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
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit findings as JSON.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on warnings as well as errors.",
    )
    parser.add_argument(
        "--max-chunk-chars",
        type=int,
        default=2000,
        help="Maximum character length for a single unbroken block (default: 2000).",
    )
    parser.add_argument(
        "--min-dup-chars",
        type=int,
        default=80,
        help="Minimum normalized paragraph length for duplicate detection (default: 80).",
    )
    parser.add_argument(
        "--no-dup-check",
        action="store_true",
        help="Disable duplicate document and paragraph checks.",
    )
    parser.add_argument(
        "--require-meta",
        default="",
        help="Comma-separated YAML frontmatter fields required in Markdown files.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    missing = [p for p in args.paths if not p.exists()]
    if missing:
        for p in missing:
            print(f"error: path not found: {p}", file=sys.stderr)
        return 2

    required_meta = tuple(f.strip() for f in args.require_meta.split(",") if f.strip())
    corpus_rules = (
        ()
        if args.no_dup_check
        else (DuplicateContentRule(min_paragraph_chars=args.min_dup_chars),)
    )
    engine = LintEngine(
        rules=(
            EmptyDocumentRule(),
            PiiLeakRule(),
            OversizedChunkRule(max_chars=args.max_chunk_chars),
            FrontmatterRule(required_fields=required_meta),
            JsonlIntegrityRule(),
        ),
        corpus_rules=corpus_rules,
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

    return 1 if report.has_failure(strict=args.strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
