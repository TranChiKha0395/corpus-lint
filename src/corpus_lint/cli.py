from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from corpus_lint import __version__
from corpus_lint.baseline import apply_baseline, load_baseline, save_baseline
from corpus_lint.config import load_config, write_starter_config
from corpus_lint.engine import LintEngine
from corpus_lint.formatters import format_report, format_rules_catalog
from corpus_lint.git_diff import collect_changed_files
from corpus_lint.redactor import redact_paths
from corpus_lint.rules import (
    CustomRegexRule,
    DuplicateContentRule,
    EmptyDocumentRule,
    FrontmatterRule,
    JsonlIntegrityRule,
    MarkdownStructureRule,
    OversizedChunkRule,
    PiiLeakRule,
    RagHygieneRule,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corpus-lint",
        description="Audit AI/RAG knowledge-base documents before ingestion.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="File(s) or directories to scan.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--init-config",
        nargs="?",
        const=Path("corpus-lint.toml"),
        default=None,
        type=Path,
        metavar="PATH",
        help="Generate a starter corpus-lint.toml config file (default: ./corpus-lint.toml).",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="Print all built-in lint rules (supports --json / --format json) and exit 0.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to a corpus-lint.toml configuration file.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github"),
        default="text",
        dest="output_format",
        help="Output format: text, json, sarif, or github (default: text).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Shorthand for --format json.",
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
        "--near-dup-threshold",
        type=float,
        default=None,
        help="Jaccard similarity threshold in (0, 1] for DUP-003; set 1.0 to disable (default: 0.8).",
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
    parser.add_argument(
        "--exclude",
        action="append",
        default=None,
        help="Glob pattern(s) to exclude (repeatable or comma-separated, e.g. 'drafts/*').",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Redact detected PII and secrets in-place before linting.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --fix redactions without modifying files on disk.",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Include corpus health scorecard, extension breakdown, and token estimates.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Suppress known findings listed in a baseline JSON file (fail only on new issues).",
    )
    parser.add_argument(
        "--save-baseline",
        type=Path,
        default=None,
        help="Snapshot current findings into a baseline JSON file and exit 0.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Parallel worker threads for scanning (default: 1; 0 for auto).",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Scan only git-modified, staged, or untracked files.",
    )
    parser.add_argument(
        "--since",
        metavar="REF",
        default=None,
        help="Scan only files changed since a git ref (e.g. origin/main, HEAD~1).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_rules:
        as_json = args.as_json or args.output_format == "json"
        print(format_rules_catalog(as_json=as_json))
        return 0

    if args.init_config is not None:
        try:
            created = write_starter_config(args.init_config)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Created starter config at {created.as_posix()}")
        return 0

    incremental_git = args.changed_only or args.since is not None
    if not args.paths and not incremental_git:
        print("error: at least one path is required (or pass --init-config)", file=sys.stderr)
        return 2

    raw_paths = args.paths if args.paths else [Path(".")]
    missing = [p for p in raw_paths if not p.exists()]
    if missing:
        for p in missing:
            print(f"error: path not found: {p}", file=sys.stderr)
        return 2

    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"error: failed to load config: {exc}", file=sys.stderr)
        return 2

    if incremental_git:
        try:
            scan_targets: list[Path] = collect_changed_files(
                raw_paths,
                since=args.since,
                extensions=cfg.extensions,
            )
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        scan_targets = raw_paths

    strict = cfg.strict if args.strict is None else args.strict
    max_chunk_chars = (
        cfg.max_chunk_chars if args.max_chunk_chars is None else args.max_chunk_chars
    )
    min_dup_chars = (
        cfg.min_dup_chars if args.min_dup_chars is None else args.min_dup_chars
    )
    near_dup_threshold = (
        cfg.near_dup_threshold
        if args.near_dup_threshold is None
        else args.near_dup_threshold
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
    cli_excludes = (
        tuple(
            pat.strip()
            for raw in args.exclude
            for pat in raw.split(",")
            if pat.strip()
        )
        if args.exclude
        else ()
    )
    exclude_patterns = cfg.exclude + cli_excludes

    output_format = "json" if args.as_json else args.output_format

    if args.fix or args.dry_run:
        redactions = redact_paths(
            scan_targets,
            dry_run=args.dry_run,
            extensions=cfg.extensions,
            ignored_rules=ignored_rules,
            exclude_patterns=exclude_patterns,
        )
        stream = sys.stderr if output_format != "text" else sys.stdout
        verb = "Would redact" if args.dry_run else "Redacted"
        for item in redactions:
            rules_csv = ", ".join(item.rules_applied)
            print(
                f"{verb} {item.replacements} item(s) in {item.path.as_posix()} ({rules_csv})",
                file=stream,
            )

    corpus_rules = (
        (
            DuplicateContentRule(
                min_paragraph_chars=min_dup_chars,
                near_dup_threshold=near_dup_threshold,
            ),
        )
        if dup_check
        else ()
    )
    workers = cfg.workers if args.workers is None else args.workers
    if workers < 0:
        print("error: --workers must be >= 0 (0 for auto)", file=sys.stderr)
        return 2

    custom_rules = tuple(CustomRegexRule(spec) for spec in cfg.custom_rules)
    engine = LintEngine(
        rules=(
            EmptyDocumentRule(),
            PiiLeakRule(),
            OversizedChunkRule(max_chars=max_chunk_chars),
            FrontmatterRule(required_fields=required_meta),
            JsonlIntegrityRule(),
            MarkdownStructureRule(),
            RagHygieneRule(),
            *custom_rules,
        ),
        corpus_rules=corpus_rules,
        extensions=cfg.extensions,
        ignored_rules=ignored_rules,
        exclude_patterns=exclude_patterns,
        workers=workers,
    )
    report = engine.scan_paths(scan_targets)

    if args.save_baseline is not None:
        save_baseline(args.save_baseline, report.findings)
        stream = sys.stderr if output_format != "text" else sys.stdout
        print(
            f"Saved baseline ({len(report.findings)} finding(s)) to {args.save_baseline.as_posix()}",
            file=stream,
        )
        return 0

    baseline_path = cfg.baseline if args.baseline is None else args.baseline
    if baseline_path is not None:
        try:
            baseline = load_baseline(baseline_path)
        except (OSError, ValueError) as exc:
            print(f"error: failed to load baseline: {exc}", file=sys.stderr)
            return 2
        report, suppressed = apply_baseline(report, baseline)
        if suppressed > 0:
            stream = sys.stderr if output_format != "text" else sys.stdout
            print(
                f"Suppressed {suppressed} baselined finding(s) via {baseline_path.as_posix()}",
                file=stream,
            )

    print(format_report(report, output_format, include_stats=args.stats))

    return 1 if report.has_failure(strict=strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
