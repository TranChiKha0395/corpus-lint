from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.config import load_config
from corpus_lint.models import Severity


class CustomRegexRuleTests(unittest.TestCase):
    def test_custom_rules_from_toml_detect_and_respect_extensions_and_ignores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "corpus-lint.toml"
            cfg_path.write_text(
                "[corpus-lint]\n\n"
                "[[corpus-lint.custom_rules]]\n"
                'id = "POLICY-001"\n'
                'pattern = "\\\\bINTERNAL\\\\s+ONLY\\\\b"\n'
                'severity = "error"\n'
                'message = "Internal-only marker must be removed"\n'
                "case_insensitive = true\n"
                'extensions = [".md"]\n',
                encoding="utf-8",
            )
            md_doc = root / "guide.md"
            md_doc.write_text(
                "# Policy\n\n"
                "Marked internal only here.\n"
                "Allowed example: INTERNAL ONLY <!-- corpus-lint: ignore POLICY-001 -->\n",
                encoding="utf-8",
            )
            txt_doc = root / "notes.txt"
            txt_doc.write_text("INTERNAL ONLY in ignored extension.\n", encoding="utf-8")

            cfg = load_config(cfg_path)
            self.assertEqual(len(cfg.custom_rules), 1)
            self.assertEqual(cfg.custom_rules[0].severity, Severity.ERROR)

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--config", str(cfg_path), "--json"])

            payload = json.loads(buf.getvalue())
            self.assertEqual(code, 1)
            self.assertEqual(len(payload["findings"]), 1)
            finding = payload["findings"][0]
            self.assertEqual(finding["rule_id"], "POLICY-001")
            self.assertEqual(finding["severity"], "error")
            self.assertEqual(finding["line"], 3)
            self.assertTrue(finding["path"].endswith("guide.md"))

    def test_invalid_custom_regex_fails_closed_with_exit_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = root / "bad.toml"
            cfg_path.write_text(
                "[corpus-lint]\n\n"
                "[[corpus-lint.custom_rules]]\n"
                'id = "BAD-001"\n'
                'pattern = "[unclosed"\n',
                encoding="utf-8",
            )
            doc = root / "clean.md"
            doc.write_text("# Clean\n", encoding="utf-8")

            err = io.StringIO()
            with redirect_stderr(err):
                code = main([str(doc), "--config", str(cfg_path)])

            self.assertEqual(code, 2)
            self.assertIn("Invalid regex", err.getvalue())

    def test_invalid_custom_severity_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "bad_sev.toml"
            cfg_path.write_text(
                "[corpus-lint]\n\n"
                "[[corpus-lint.custom_rules]]\n"
                'id = "BAD-002"\n'
                'pattern = "TODO"\n'
                'severity = "critical"\n',
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                load_config(cfg_path)


if __name__ == "__main__":
    unittest.main()
