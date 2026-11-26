from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from corpus_lint.engine import LintEngine
from corpus_lint.models import Severity
from corpus_lint.rules import DuplicateContentRule


class DuplicateContentTests(unittest.TestCase):
    def test_duplicate_document_triggers_dup_001_without_cascading_dup_002(self) -> None:
        long_text = (
            "This policy paragraph is intentionally long enough to exceed the "
            "duplicate paragraph threshold for RAG knowledge base auditing."
        )
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.md"
            second = Path(tmp) / "b.md"
            first.write_text(f"# Policy\n\n{long_text}\n", encoding="utf-8")
            second.write_text(f"# Policy\n\n  {long_text}  \n", encoding="utf-8")

            report = LintEngine(rules=(), corpus_rules=(DuplicateContentRule(),)).scan_paths(
                [Path(tmp)]
            )

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "DUP-001")
            self.assertEqual(report.findings[0].severity, Severity.WARNING)
            self.assertEqual(report.findings[0].path, second)

    def test_duplicate_paragraph_across_files_triggers_dup_002(self) -> None:
        shared = (
            "All vendor invoices must be approved by procurement before payment "
            "processing can begin in the ERP ledger."
        )
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.md"
            second = Path(tmp) / "b.md"
            first.write_text(f"# A\n\n{shared}\n", encoding="utf-8")
            second.write_text(f"# B\n\nUnique intro.\n\n{shared}\n", encoding="utf-8")

            report = LintEngine(rules=(), corpus_rules=(DuplicateContentRule(),)).scan_paths(
                [Path(tmp)]
            )

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "DUP-002")
            self.assertEqual(report.findings[0].line, 5)
            self.assertIn("a.md:3", report.findings[0].message)

    def test_duplicate_paragraph_within_same_file_triggers_dup_002(self) -> None:
        shared = (
            "Repeated disclaimer block that degrades vector search diversity "
            "when copied into multiple sections of the same document."
        )
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "doc.md"
            doc.write_text(f"{shared}\n\nMiddle section.\n\n{shared}\n", encoding="utf-8")

            report = LintEngine(rules=(), corpus_rules=(DuplicateContentRule(),)).scan_paths([doc])

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "DUP-002")
            self.assertEqual(report.findings[0].line, 5)

    def test_short_repeated_paragraphs_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.md"
            second = Path(tmp) / "b.md"
            first.write_text("# Section A\n\nShort note.\n", encoding="utf-8")
            second.write_text("# Section B\n\nShort note.\n", encoding="utf-8")

            report = LintEngine(
                rules=(), corpus_rules=(DuplicateContentRule(min_paragraph_chars=80),)
            ).scan_paths([Path(tmp)])

            self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
