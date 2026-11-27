from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.formatters import SARIF_SCHEMA, format_sarif
from corpus_lint.models import Finding, LintReport, Severity


class FormatterTests(unittest.TestCase):
    def test_sarif_output_structure_and_rule_deduplication(self) -> None:
        report = LintReport(
            files_scanned=1,
            findings=[
                Finding("PII-001", Severity.ERROR, Path("docs/a.md"), 3, "Email found"),
                Finding("PII-001", Severity.ERROR, Path("docs/a.md"), 8, "Email found"),
                Finding("STRUCT-002", Severity.WARNING, Path("docs/a.md"), 12, "Chunk too long"),
            ],
        )

        payload = json.loads(format_sarif(report, tool_version="0.3.0"))

        self.assertEqual(payload["$schema"], SARIF_SCHEMA)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "corpus-lint")
        self.assertEqual(run["tool"]["driver"]["version"], "0.3.0")
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(rule_ids, ["PII-001", "STRUCT-002"])
        self.assertEqual(len(run["results"]), 3)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][2]["level"], "warning")
        self.assertEqual(
            run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3
        )

    def test_cli_sarif_with_dry_run_keeps_stdout_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "leak.md"
            doc.write_text("Contact: admin@example.com\n", encoding="utf-8")

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                code = main([str(doc), "--dry-run", "--format", "sarif"])

            self.assertEqual(code, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(payload["version"], "2.1.0")
            self.assertEqual(payload["runs"][0]["results"][0]["ruleId"], "PII-001")
            self.assertIn("Would redact 1 item(s)", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
