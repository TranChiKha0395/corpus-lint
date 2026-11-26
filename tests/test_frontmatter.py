from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from corpus_lint.engine import LintEngine
from corpus_lint.rules import FrontmatterRule, JsonlIntegrityRule


class FrontmatterAndJsonlTests(unittest.TestCase):
    def test_valid_frontmatter_with_list_passes(self) -> None:
        doc_text = (
            "---\n"
            "title: Refund Policy\n"
            "tags:\n"
            "  - billing\n"
            "  - policy\n"
            "---\n\n"
            "# Refund Policy\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "policy.md"
            doc.write_text(doc_text, encoding="utf-8")

            report = LintEngine(
                rules=(FrontmatterRule(required_fields=("title", "tags")),),
                corpus_rules=(),
            ).scan_paths([doc])

            self.assertEqual(report.findings, [])

    def test_unterminated_frontmatter_triggers_meta_001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "broken.md"
            doc.write_text("---\ntitle: Unclosed\n# Heading\n", encoding="utf-8")

            report = LintEngine(rules=(FrontmatterRule(),), corpus_rules=()).scan_paths([doc])

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "META-001")

    def test_malformed_and_missing_required_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "meta.md"
            doc.write_text("---\ntitle: OK\nnot-a-kv-line\n---\n\nBody\n", encoding="utf-8")

            report = LintEngine(
                rules=(FrontmatterRule(required_fields=("title", "owner")),),
                corpus_rules=(),
            ).scan_paths([doc])

            rule_ids = [f.rule_id for f in report.findings]
            self.assertEqual(rule_ids, ["META-001", "META-002"])

    def test_missing_frontmatter_when_required_triggers_meta_002(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "plain.md"
            doc.write_text("# No Frontmatter\n\nContent.\n", encoding="utf-8")

            report = LintEngine(
                rules=(FrontmatterRule(required_fields=("title",)),),
                corpus_rules=(),
            ).scan_paths([doc])

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "META-002")

    def test_jsonl_integrity_catches_invalid_json_and_non_object_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "records.jsonl"
            doc.write_text(
                '{"id": 1, "text": "valid"}\n'
                '["not", "an", "object"]\n'
                '{bad json}\n',
                encoding="utf-8",
            )

            report = LintEngine(rules=(JsonlIntegrityRule(),), corpus_rules=()).scan_paths([doc])

            self.assertEqual(len(report.findings), 2)
            self.assertEqual([f.line for f in report.findings], [2, 3])
            self.assertTrue(all(f.rule_id == "STRUCT-003" for f in report.findings))


if __name__ == "__main__":
    unittest.main()
