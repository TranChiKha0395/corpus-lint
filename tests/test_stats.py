from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.engine import LintEngine


class CorpusStatsTests(unittest.TestCase):
    def test_clean_corpus_computes_volume_and_grade_a(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.md").write_text("# Guide\n\nClean document text.\n", encoding="utf-8")
            (root / "b.txt").write_text("Second note line.\n", encoding="utf-8")

            report = LintEngine().scan_paths([root])

            self.assertIsNotNone(report.stats)
            assert report.stats is not None
            self.assertEqual(report.stats.health_score, 100)
            self.assertEqual(report.stats.grade, "A")
            self.assertEqual(report.stats.files_by_extension, {".md": 1, ".txt": 1})
            self.assertEqual(report.stats.total_words, 8)
            self.assertGreater(report.stats.estimated_tokens, 0)
            self.assertEqual(report.stats.findings_by_rule, {})

    def test_health_score_penalizes_errors_and_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "leak.md"
            doc.write_text(
                "# Title\n\n### Skipped heading\n\nEmail: alice@example.com\n",
                encoding="utf-8",
            )

            report = LintEngine().scan_paths([doc])
            assert report.stats is not None
            # 1 error (-15) + 1 warning (-5) = 80 -> Grade B
            self.assertEqual(report.stats.health_score, 80)
            self.assertEqual(report.stats.grade, "B")
            self.assertEqual(report.stats.findings_by_rule, {"PII-001": 1, "STRUCT-004": 1})

    def test_cli_stats_in_text_json_and_sarif_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "clean.md"
            doc.write_text("# Clean\n\nReady for RAG ingestion.\n", encoding="utf-8")

            text_buf = io.StringIO()
            with redirect_stdout(text_buf):
                code = main([str(doc), "--stats"])
            self.assertEqual(code, 0)
            self.assertIn("Corpus Health Scorecard", text_buf.getvalue())
            self.assertIn("100/100 (Grade A)", text_buf.getvalue())

            json_no_stats = io.StringIO()
            with redirect_stdout(json_no_stats):
                main([str(doc), "--json"])
            self.assertNotIn("stats", json.loads(json_no_stats.getvalue()))

            json_stats = io.StringIO()
            with redirect_stdout(json_stats):
                main([str(doc), "--json", "--stats"])
            payload = json.loads(json_stats.getvalue())
            self.assertEqual(payload["stats"]["grade"], "A")
            self.assertEqual(payload["stats"]["files_by_extension"], {".md": 1})

            sarif_stats = io.StringIO()
            with redirect_stdout(sarif_stats):
                main([str(doc), "--format", "sarif", "--stats"])
            sarif = json.loads(sarif_stats.getvalue())
            self.assertEqual(
                sarif["runs"][0]["properties"]["corpusStats"]["health_score"], 100
            )


if __name__ == "__main__":
    unittest.main()
