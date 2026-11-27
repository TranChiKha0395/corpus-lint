from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from corpus_lint.engine import LintEngine
from corpus_lint.models import Severity
from corpus_lint.rules import MarkdownStructureRule


class MarkdownStructureTests(unittest.TestCase):
    def test_skipped_heading_triggers_struct_004_but_ignores_code_fences(self) -> None:
        doc_text = (
            "# Title\n\n"
            "```markdown\n"
            "#### Heading inside code block should be ignored\n"
            "```\n\n"
            "### Skipped H2\n\n"
            "## Back up to H2 is fine\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "guide.md"
            doc.write_text(doc_text, encoding="utf-8")

            report = LintEngine(
                rules=(MarkdownStructureRule(),), corpus_rules=()
            ).scan_paths([doc])

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "STRUCT-004")
            self.assertEqual(report.findings[0].severity, Severity.WARNING)
            self.assertEqual(report.findings[0].line, 7)

    def test_broken_local_link_triggers_struct_005_and_ignores_valid_or_external(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "exists.md").write_text("# Exists\n", encoding="utf-8")
            doc = root / "index.md"
            doc.write_text(
                "# Index\n\n"
                "- [Valid](./exists.md#top)\n"
                "- [External](https://example.com/missing)\n"
                "- [Anchor](#section)\n"
                "- Inline code `[ignored](./missing-inline.md)`\n"
                "- [Broken](./missing.md)\n",
                encoding="utf-8",
            )

            report = LintEngine(
                rules=(MarkdownStructureRule(),), corpus_rules=()
            ).scan_paths([doc])

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "STRUCT-005")
            self.assertEqual(report.findings[0].line, 7)
            self.assertIn("./missing.md", report.findings[0].message)


if __name__ == "__main__":
    unittest.main()
