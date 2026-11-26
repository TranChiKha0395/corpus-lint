# corpus-lint

A fast, zero-dependency Python CLI & library to lint and audit AI/RAG knowledge-base documents before ingestion.

## Why?

Garbage in, garbage out. Before indexing Markdown, text, or JSONL files into a vector database, `corpus-lint` catches:

- **PII & Secret Leaks** (`PII-001`, `PII-002`, `SEC-001`) — emails, phone numbers, and common API tokens (reported safely without echoing raw values).
- **Empty / Broken Documents** (`STRUCT-001`, `ENC-001`) — whitespace-only files and invalid UTF-8 encoding (fail-closed).
- **RAG Chunk Hazards** (`STRUCT-002`) — oversized unbroken text blocks that degrade chunking and retrieval quality.

## Quick Start

Requires Python 3.11+ (zero third-party runtime dependencies).

```bash
# Scan a directory or file
uv run corpus-lint docs/

# JSON output for CI pipelines
uv run corpus-lint docs/ --json

# Fail on warnings as well as errors
uv run corpus-lint docs/ --strict --max-chunk-chars 1500
```

## Development

```bash
uv run python -m unittest discover -s tests -v
```

## Architecture

```text
src/corpus_lint/
├── models.py          # Severity, Finding, LintReport
├── engine.py          # File discovery & rule execution
├── cli.py             # CLI entry point & exit codes
└── rules/
    ├── base.py        # Rule Protocol (plug in new rules easily)
    ├── pii.py         # PII & secret detection
    └── structure.py   # Document & chunk structure checks
```

## Roadmap

- [x] **v0.1** — Core `LintEngine`, CLI (`--json`, `--strict`), UTF-8/empty/PII/chunk-size rules, unit tests, GitHub Actions CI.
- [ ] **v0.2** — Duplicate document / near-duplicate paragraph detection (`DUP-001`).
- [ ] **v0.3** — YAML frontmatter schema validation for metadata-filtered RAG (`META-001`).
- [ ] **v0.4** — Config file support (`corpus-lint.toml`) & per-rule ignore comments.
- [ ] **v0.5** — `--fix` / redaction mode to sanitize PII automatically.
