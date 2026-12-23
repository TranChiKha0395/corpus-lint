"""corpus-lint: Pre-ingestion linter for AI/RAG knowledge-base documents."""

from importlib.metadata import PackageNotFoundError, version

from corpus_lint.baseline import Baseline, apply_baseline, load_baseline, save_baseline
from corpus_lint.config import LintConfig, load_config
from corpus_lint.engine import LintEngine
from corpus_lint.git_diff import collect_changed_files, find_repo_root
from corpus_lint.models import CorpusStats, Finding, LintReport, Severity
from corpus_lint.redactor import RedactionResult, redact_content, redact_paths

try:
    __version__ = version("corpus-lint")
except PackageNotFoundError:  # pragma: no cover - editable fallback
    __version__ = "0.7.0"

__all__ = [
    "Baseline",
    "CorpusStats",
    "Finding",
    "LintConfig",
    "LintEngine",
    "LintReport",
    "RedactionResult",
    "Severity",
    "__version__",
    "apply_baseline",
    "collect_changed_files",
    "find_repo_root",
    "load_baseline",
    "load_config",
    "redact_content",
    "redact_paths",
    "save_baseline",
]
