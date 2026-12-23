# corpus-lint

A fast, zero-dependency Python CLI & library to lint, audit, and sanitize AI/RAG knowledge-base documents before ingestion.

## Why?

Garbage in, garbage out. Before indexing Markdown, text, or JSONL files into a vector database, `corpus-lint` catches and fixes:

- **PII & Secret Leaks** (`PII-001`, `PII-002`, `SEC-001`) — emails, phone numbers, API tokens (OpenAI, GitHub, AWS, Google, Slack), and PEM private key headers (reported safely without echoing raw values, plus auto-redaction via `--fix`).
- **RAG Security Hygiene** (`SEC-002`, `SEC-003`) — hidden zero-width / BiDi override / Unicode Tag smuggling characters and suspicious indirect prompt-injection phrases.
- **Empty / Broken Documents** (`STRUCT-001`, `STRUCT-003`, `ENC-001`) — whitespace-only files, malformed JSONL rows, and invalid UTF-8 encoding (fail-closed).
- **RAG Chunk & Markdown Hazards** (`STRUCT-002`, `STRUCT-004`, `STRUCT-005`, `STRUCT-006`, `STRUCT-007`) — oversized unbroken text blocks, skipped Markdown heading levels, broken local links, mismatched GFM pipe table columns, and unclosed code fences.
- **Duplicate & Near-Duplicate Content** (`DUP-001`, `DUP-002`, `DUP-003`) — exact duplicate documents, repeated paragraphs, and MinHash + LSH fuzzy near-duplicate paragraphs.
- **Metadata Integrity & Custom Rules** (`META-001`, `META-002`, custom `[[corpus-lint.custom_rules]]`) — YAML frontmatter validation and organization-specific regex rules.

## Quick Start

Requires Python 3.11+ (zero third-party runtime dependencies).

```bash
# List all 18 built-in rules (supports --json)
uv run corpus-lint --list-rules

# Generate a starter corpus-lint.toml in the current directory
uv run corpus-lint --init-config

# Scan a directory in parallel with a Corpus Health Scorecard & token estimate
uv run corpus-lint docs/ --workers 0 --stats

# Incremental git-diff scanning (only modified/new docs or changes since a git ref)
uv run corpus-lint --changed-only --strict
uv run corpus-lint docs/ --since origin/main --format github

# JSON, SARIF 2.1.0, or GitHub Actions inline PR annotations
uv run corpus-lint docs/ --format json --stats
uv run corpus-lint docs/ --format sarif > corpus-lint.sarif

# Incremental adoption on legacy repos (fail only on newly introduced issues)
uv run corpus-lint docs/ --save-baseline .corpus-lint-baseline.json
uv run corpus-lint docs/ --baseline .corpus-lint-baseline.json --strict

# Preview or auto-redact PII & secrets in-place
uv run corpus-lint docs/ --dry-run
uv run corpus-lint docs/ --fix
```

## Configuration (`corpus-lint.toml`)

`corpus-lint` auto-discovers `corpus-lint.toml` in the current working directory (or via `--config`):

```toml
[corpus-lint]
strict = true
max_chunk_chars = 1800
min_dup_chars = 80
near_dup_threshold = 0.8
dup_check = true
workers = 0
baseline = ".corpus-lint-baseline.json"
require_meta = ["title", "category"]
ignore_rules = ["DUP-002"]
exclude = ["drafts/*", "CHANGELOG.md"]
extensions = [".md", ".txt", ".jsonl"]

[[corpus-lint.custom_rules]]
id = "POLICY-001"
pattern = "\\bINTERNAL\\s+ONLY\\b"
severity = "error"
message = "Strip internal-only markers before RAG ingestion"
case_insensitive = true
extensions = [".md"]
```

## Pre-commit Hook

Add to `.pre-commit-config.yaml` to audit knowledge-base docs automatically on every commit:

```yaml
repos:
  - repo: https://github.com/TranChiKha0395/corpus-lint
    rev: v0.7.0
    hooks:
      - id: corpus-lint
        args: ["--strict"]
```

## Inline Ignore Directives

Suppress false positives at the line or file level (also respected by `--fix` redaction):

```markdown
<!-- corpus-lint: disable STRUCT-002 -->

Contact support@example.com for demos. <!-- corpus-lint: ignore PII-001 -->
```

## Development

```bash
uv run python -m unittest discover -s tests -v
```

## Architecture

```text
src/corpus_lint/
├── __init__.py        # Public library API & dynamic package version
├── models.py          # Severity, Finding, CorpusStats, LintReport
├── config.py          # Zero-dependency TOML config, custom rules & --init-config
├── baseline.py        # Line-shift-resilient multiset baseline diffing
├── git_diff.py        # Incremental git-diff file discovery (--changed-only/--since)
├── engine.py          # File discovery, parallel workers, directives & scorecard
├── redactor.py        # Safe directive-aware PII & secret redaction (--fix)
├── formatters.py      # Rule catalog, Text, JSON, SARIF 2.1.0 & GitHub serializers
├── cli.py             # CLI entry point & exit codes
└── rules/
    ├── base.py        # Rule & CorpusRule Protocols
    ├── custom.py      # User-defined TOML regex rules
    ├── pii.py         # PII & secret detection patterns
    ├── hygiene.py     # Hidden Unicode & indirect prompt-injection checks
    ├── structure.py   # Empty doc, chunk size & JSONL checks
    ├── markdown.py    # Headings, links, GFM tables & code fence checks
    ├── duplicates.py  # Exact + MinHash/LSH near-duplicate detection
    └── frontmatter.py # YAML frontmatter syntax & required-field checks
```

## Roadmap

- [x] **v0.1** — Core `LintEngine`, CLI (`--json`, `--strict`), UTF-8/empty/PII/chunk-size rules, unit tests, GitHub Actions CI.
- [x] **v0.2** — Duplicate detection (`DUP-001/002`), YAML frontmatter (`META-001/002`), JSONL integrity (`STRUCT-003`), `corpus-lint.toml`, and inline ignore directives.
- [x] **v0.3** — `--fix` / `--dry-run` PII redaction, SARIF 2.1.0 output (`--format sarif`), and Markdown heading & link checks (`STRUCT-004/005`).
- [x] **v0.4** — MinHash/LSH near-duplicate detection (`DUP-003`), `.pre-commit-hooks.yaml`, `--exclude` globs, and RAG security hygiene (`SEC-002/003`).
- [x] **v0.5** — Custom TOML regex rules, Corpus Health Scorecard (`--stats`), and GitHub Actions annotations (`--format github`).
- [x] **v0.6** — Baseline diffing (`--save-baseline` / `--baseline`), deterministic parallel scanning (`--workers`), `--init-config`, and `--version`.
- [x] **v0.7** — Git-diff incremental mode (`--changed-only` / `--since`), GFM table & code fence checks (`STRUCT-006/007`), and `--list-rules`.
- [ ] **v0.8** — Stale document freshness checks (`META-003`) & chunk-split token distribution preview (`--preview-chunks`).
