from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.redactor import redact_content, redact_paths


class RedactorTests(unittest.TestCase):
    def test_redacts_email_phone_and_multiple_secret_types(self) -> None:
        raw = (
            "Email: alice@example.com\n"
            "Phone: +1-555-867-5309\n"
            "OpenAI: sk-1234567890abcdefghij123456\n"
            "Google: AIzaSyD-1234567890abcdefghijklmnopqrstu\n"
            "Slack: xoxb-123456789012-abcdefghij\n"
        )
        sanitized, count, rules = redact_content(raw)

        self.assertEqual(count, 5)
        self.assertEqual(rules, ("PII-001", "PII-002", "SEC-001"))
        self.assertIn("[REDACTED:EMAIL]", sanitized)
        self.assertIn("[REDACTED:PHONE]", sanitized)
        self.assertEqual(sanitized.count("[REDACTED:SECRET]"), 3)
        self.assertNotIn("alice@example.com", sanitized)
        self.assertNotIn("555-867-5309", sanitized)
        self.assertNotIn("sk-1234567890", sanitized)

    def test_slack_token_does_not_false_positive_as_phone(self) -> None:
        from corpus_lint.rules import PiiLeakRule

        findings = PiiLeakRule().check(Path("doc.md"), "Token: xoxb-123456789012-abcdefghij\n")
        self.assertEqual([f.rule_id for f in findings], ["SEC-001"])

    def test_respects_inline_ignore_and_file_disable_directives(self) -> None:
        raw = (
            "Demo: demo@example.com <!-- corpus-lint: ignore PII-001 -->\n"
            "Real: real@example.com\n"
        )
        sanitized, count, rules = redact_content(raw)

        self.assertEqual(count, 1)
        self.assertEqual(rules, ("PII-001",))
        self.assertIn("demo@example.com", sanitized)
        self.assertNotIn("real@example.com", sanitized)

        disabled = "<!-- corpus-lint: disable PII-001 -->\nContact: kept@example.com\n"
        sanitized_disabled, count_disabled, _ = redact_content(disabled)
        self.assertEqual(count_disabled, 0)
        self.assertEqual(sanitized_disabled, disabled)

    def test_dry_run_does_not_modify_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "note.md"
            original = "Owner: bob@example.com\n"
            doc.write_text(original, encoding="utf-8")

            results = redact_paths([doc], dry_run=True)

            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].replacements, 1)
            self.assertEqual(doc.read_text(encoding="utf-8"), original)

    def test_cli_fix_sanitizes_in_place_and_passes_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "leak.md"
            doc.write_text("Reach me at bob@example.com\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(doc), "--fix"])

            self.assertEqual(code, 0)
            self.assertEqual(doc.read_text(encoding="utf-8"), "Reach me at [REDACTED:EMAIL]\n")
            self.assertIn("Redacted 1 item(s)", buf.getvalue())

    def test_skips_invalid_utf8_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.md"
            raw_bytes = b"\xff\xfe\xfd"
            bad.write_bytes(raw_bytes)

            results = redact_paths([bad])

            self.assertEqual(results, [])
            self.assertEqual(bad.read_bytes(), raw_bytes)


if __name__ == "__main__":
    unittest.main()
