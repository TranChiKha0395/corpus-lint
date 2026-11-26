# corpus-lint

A fast, zero-dependency Python CLI & library to lint and audit AI/RAG knowledge-base documents before ingestion.

## Why?

Garbage in, garbage out. Before indexing Markdown, text, or JSONL files into a vector database, `corpus-lint` catches:

- **PII & Secret Leaks** (`PII-001`, `PII-002`, `SEC-001`) — emails, phone numbers, and common API tokens (reported safely without echoing raw values).
- **Empty / Broken Documents** (`STRUCT-001`, `STRUCT-003`, `ENC-001`) — whitespace-only files, malformed JSONL rows, and invalid UTF-8 encoding (fail-closed).
- **RAG Chunk Hazards** (`STRUCT-002`) — oversized unbroken text blocks that degrade chunking and retrieval quality.
- **Duplicate Content** (`DUP-001`, `DUP-002`) — exact duplicate documents and repeated paragraphs across or within files.
- **Metadata Integrity** (`META-001`, `META-002`) — malformed YAML frontmatter and missing required metadata fields for metadata-filtered RAG.

## Quick Start

Requires Python 3.11+ (zero third-party runtime dependencies).

```bash
# Scan a directory or file
uv run corpus-lint docs/

# JSON output for CI pipelines
uv run corpus-lint docs/ --json

# Enforce required frontmatter metadata & strict mode
uv run corpus-lint docs/ --strict --require-meta title,owner --max-chunk-chars 1500

# Ignore specific rules or use a custom config file
uv run corpus-lint docs/ --config corpus-lint.toml --ignore STRUCT-002,DUP-002
```

## Configuration (`corpus-lint.toml`)

`corpus-lint` auto-discovers `corpus-lint.toml` in the current working directory (or via `--config`):

```toml
[corpus-lint]
strict = true
max_chunk_chars = 1800
min_dup_chars = 80
dup_check = true
require_meta = ["title", "category"]
ignore_rules = ["DUP-002"]
extensions = [".md", ".txt", ".jsonl"]
```

## Inline Ignore Directives

Suppress false positives at the line or file level:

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
├── engine.py          # File discovery, directive filtering & rule execution
├── cli.py             # CLI entry point & exit codes
└── rules/
    ├── base.py        # Rule & CorpusRule Protocols
    ├── pii.py         # PII & secret detection
    ├── structure.py   # Empty doc, chunk size & JSONL checks
    ├── duplicates.py  # Cross-file & in-file duplicate detection
    └── frontmatter.py # YAML frontmatter syntax & required-field checks
```

## Roadmap

- [x] **v0.1** — Core `LintEngine`, CLI (`--json`, `--strict`), UTF-8/empty/PII/chunk-size rules, unit tests, GitHub Actions CI.
- [x] **v0.2** — Duplicate document & paragraph detection (`DUP-001`, `DUP-002`).
- [x] **v0.3** — YAML frontmatter validation (`META-001`, `META-002`) & JSONL integrity check (`STRUCT-003`).
- [x] **v0.4** — Config file support (`corpus-lint.toml`) & inline ignore/disable directives.
- [ ] **v0.5** — `--fix` / redaction mode to sanitize PII automatically.
