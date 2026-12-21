from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.engine import LintEngine
from corpus_lint.models import Severity
from corpus_lint.rules import OversizedChunkRule


class LintEngineTests(unittest.TestCase):
    def test_clean_document_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "guide.md"
            doc.write_text("# Policy Guide\n\nClean knowledge base entry.\n", encoding="utf-8")

            report = LintEngine().scan_paths([doc])

            self.assertEqual(report.files_scanned, 1)
            self.assertEqual(report.findings, [])
            self.assertFalse(report.has_failure())

    def test_empty_document_triggers_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "empty.md"
            doc.write_text("   \n\t\n", encoding="utf-8")

            report = LintEngine().scan_paths([doc])

            self.assertEqual(report.error_count, 1)
            self.assertEqual(report.findings[0].rule_id, "STRUCT-001")

    def test_pii_and_secrets_detected_without_echoing_value(self) -> None:
        secret_token = "sk-1234567890abcdefghij123456"
        email = "alice@example.com"
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "leak.md"
            doc.write_text(f"Contact: {email}\nKey: {secret_token}\n", encoding="utf-8")

            report = LintEngine().scan_paths([doc])
            rule_ids = {f.rule_id for f in report.findings}

            self.assertEqual(rule_ids, {"PII-001", "SEC-001"})
            for finding in report.findings:
                self.assertNotIn(secret_token, finding.message)
                self.assertNotIn(email, finding.message)

    def test_oversized_chunk_triggers_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "long.txt"
            doc.write_text("a" * 120, encoding="utf-8")

            engine = LintEngine(rules=[OversizedChunkRule(max_chars=100)])
            report = engine.scan_paths([doc])

            self.assertEqual(report.warning_count, 1)
            self.assertEqual(report.findings[0].severity, Severity.WARNING)
            self.assertFalse(report.has_failure(strict=False))
            self.assertTrue(report.has_failure(strict=True))

    def test_invalid_utf8_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "bad.md"
            doc.write_bytes(b"\xff\xfe\xfd")

            report = LintEngine().scan_paths([doc])

            self.assertEqual(report.error_count, 1)
            self.assertEqual(report.findings[0].rule_id, "ENC-001")

    def test_cli_json_output_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "clean.md"
            doc.write_text("# Clean\n\nAll good.\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(doc), "--json"])

            payload = json.loads(buf.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(payload["files_scanned"], 1)
            self.assertEqual(payload["errors"], 0)

    def test_parallel_scanning_matches_serial_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared = (
                "Every knowledge-base article must include verified release metadata "
                "and undergo PII screening prior to vector database ingestion."
            )
            (root / "01_clean.md").write_text(f"# Guide\n\n{shared}\n", encoding="utf-8")
            (root / "02_dup.md").write_text(f"# Copy\n\n{shared}\n", encoding="utf-8")
            (root / "03_leak.md").write_text("Owner: alice@example.com\n", encoding="utf-8")
            (root / "04_bad.md").write_bytes(b"\xff\xfe\xfd")

            serial = LintEngine(workers=1).scan_paths([root])
            parallel = LintEngine(workers=4).scan_paths([root])
            auto = LintEngine(workers=0).scan_paths([root])

            self.assertEqual(parallel.to_dict(include_stats=True), serial.to_dict(include_stats=True))
            self.assertEqual(auto.to_dict(include_stats=True), serial.to_dict(include_stats=True))

            with self.assertRaises(ValueError):
                LintEngine(workers=-1)


if __name__ == "__main__":
    unittest.main()
