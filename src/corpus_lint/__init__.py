"""corpus-lint: Pre-ingestion linter for AI/RAG knowledge-base documents."""

from corpus_lint.engine import LintEngine
from corpus_lint.models import Finding, LintReport, Severity

__all__ = ["Finding", "LintEngine", "LintReport", "Severity"]
__version__ = "0.1.0"
