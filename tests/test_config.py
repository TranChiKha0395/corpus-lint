from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.config import load_config
from corpus_lint.engine import LintEngine


class ConfigAndIgnoreTests(unittest.TestCase):
    def test_load_toml_config_and_cli_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "corpus-lint.toml"
            cfg_path.write_text(
                "[corpus-lint]\n"
                "strict = true\n"
                "max_chunk_chars = 50\n"
                'require_meta = ["title"]\n'
                'ignore_rules = ["STRUCT-002"]\n',
                encoding="utf-8",
            )
            doc = Path(tmp) / "doc.md"
            doc.write_text("---\ntitle: Guide\n---\n\n" + ("a" * 80) + "\n", encoding="utf-8")

            cfg = load_config(cfg_path)
            self.assertTrue(cfg.strict)
            self.assertEqual(cfg.max_chunk_chars, 50)
            self.assertEqual(cfg.require_meta, ("title",))
            self.assertIn("STRUCT-002", cfg.ignore_rules)

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(doc), "--config", str(cfg_path), "--json"])

            payload = json.loads(buf.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(payload["findings"], [])

    def test_line_level_ignore_directive_suppresses_specific_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "sample.md"
            doc.write_text(
                "Demo email: demo@example.com <!-- corpus-lint: ignore PII-001 -->\n"
                "Real leak: real@example.com\n",
                encoding="utf-8",
            )

            report = LintEngine().scan_paths([doc])

            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "PII-001")
            self.assertEqual(report.findings[0].line, 2)

    def test_file_level_disable_directive_suppresses_rule_across_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "long.md"
            doc.write_text(
                "<!-- corpus-lint: disable STRUCT-002 -->\n\n" + ("x" * 2500) + "\n",
                encoding="utf-8",
            )

            report = LintEngine().scan_paths([doc])

            self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
