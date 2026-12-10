# corpus-lint

A fast, zero-dependency Python CLI & library to lint, audit, and sanitize AI/RAG knowledge-base documents before ingestion.

## Why?

Garbage in, garbage out. Before indexing Markdown, text, or JSONL files into a vector database, `corpus-lint` catches and fixes:

- **PII & Secret Leaks** (`PII-001`, `PII-002`, `SEC-001`) — emails, phone numbers, API tokens (OpenAI, GitHub, AWS, Google, Slack), and PEM private key headers (reported safely without echoing raw values, plus auto-redaction via `--fix`).
- **RAG Security Hygiene** (`SEC-002`, `SEC-003`) — hidden zero-width / BiDi override / Unicode Tag smuggling characters and suspicious indirect prompt-injection phrases.
- **Empty / Broken Documents** (`STRUCT-001`, `STRUCT-003`, `ENC-001`) — whitespace-only files, malformed JSONL rows, and invalid UTF-8 encoding (fail-closed).
- **RAG Chunk & Markdown Hazards** (`STRUCT-002`, `STRUCT-004`, `STRUCT-005`) — oversized unbroken text blocks, skipped Markdown heading levels, and broken local relative links.
- **Duplicate & Near-Duplicate Content** (`DUP-001`, `DUP-002`, `DUP-003`) — exact duplicate documents, repeated paragraphs, and MinHash + LSH fuzzy near-duplicate paragraphs.
- **Metadata Integrity** (`META-001`, `META-002`) — malformed YAML frontmatter and missing required metadata fields for metadata-filtered RAG.

## Quick Start

Requires Python 3.11+ (zero third-party runtime dependencies).

```bash
# Scan a directory or file
uv run corpus-lint docs/

# JSON or SARIF 2.1.0 output (GitHub Code Scanning compatible)
uv run corpus-lint docs/ --format json
uv run corpus-lint docs/ --format sarif > corpus-lint.sarif

# Preview or auto-redact PII & secrets in-place
uv run corpus-lint docs/ --dry-run
uv run corpus-lint docs/ --fix

# Tune near-duplicate detection & exclude generated folders
uv run corpus-lint docs/ --near-dup-threshold 0.85 --exclude "drafts/*,CHANGELOG.md"

# Enforce required frontmatter metadata & strict mode
uv run corpus-lint docs/ --strict --require-meta title,owner --max-chunk-chars 1500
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
require_meta = ["title", "category"]
ignore_rules = ["DUP-002"]
exclude = ["drafts/*", "CHANGELOG.md"]
extensions = [".md", ".txt", ".jsonl"]
```

## Pre-commit Hook

Add to `.pre-commit-config.yaml` to audit knowledge-base docs automatically on every commit:

```yaml
repos:
  - repo: https://github.com/TranChiKha0395/corpus-lint
    rev: v0.4.0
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
├── models.py          # Severity, Finding, LintReport
├── config.py          # Zero-dependency TOML config loader (tomllib)
├── engine.py          # File discovery, glob excludes, directives & rule runner
├── redactor.py        # Safe directive-aware PII & secret redaction (--fix)
├── formatters.py      # Text, JSON, and SARIF 2.1.0 report serializers
├── cli.py             # CLI entry point & exit codes
└── rules/
    ├── base.py        # Rule & CorpusRule Protocols
    ├── pii.py         # PII & secret detection patterns
    ├── hygiene.py     # Hidden Unicode & indirect prompt-injection checks
    ├── structure.py   # Empty doc, chunk size & JSONL checks
    ├── markdown.py    # Markdown heading hierarchy & local link checks
    ├── duplicates.py  # Exact + MinHash/LSH near-duplicate detection
    └── frontmatter.py # YAML frontmatter syntax & required-field checks
```

## Roadmap

- [x] **v0.1** — Core `LintEngine`, CLI (`--json`, `--strict`), UTF-8/empty/PII/chunk-size rules, unit tests, GitHub Actions CI.
- [x] **v0.2** — Duplicate detection (`DUP-001/002`), YAML frontmatter (`META-001/002`), JSONL integrity (`STRUCT-003`), `corpus-lint.toml`, and inline ignore directives.
- [x] **v0.3** — `--fix` / `--dry-run` PII redaction, SARIF 2.1.0 output (`--format sarif`), and Markdown heading & link checks (`STRUCT-004/005`).
- [x] **v0.4** — MinHash/LSH near-duplicate detection (`DUP-003`), `.pre-commit-hooks.yaml`, `--exclude` globs, and RAG security hygiene (`SEC-002/003`).
- [ ] **v0.5** — Corpus health scorecard (`--stats`) & custom regex rule definitions in `corpus-lint.toml`.
