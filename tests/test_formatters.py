from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from corpus_lint.cli import main
from corpus_lint.formatters import SARIF_SCHEMA, format_github, format_sarif
from corpus_lint.models import CorpusStats, Finding, LintReport, Severity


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

    def test_github_workflow_annotations_escaping_and_notice(self) -> None:
        report = LintReport(
            files_scanned=2,
            findings=[
                Finding(
                    "PII-001",
                    Severity.ERROR,
                    Path("docs/a,b.md"),
                    4,
                    "Line 1\n100% leaked",
                ),
                Finding(
                    "STRUCT-002",
                    Severity.WARNING,
                    Path("docs/c.md"),
                    9,
                    "Too long",
                ),
            ],
            stats=CorpusStats(total_chars=400, health_score=80),
        )

        output = format_github(report, include_stats=True).splitlines()

        self.assertEqual(len(output), 3)
        self.assertIn("::error file=", output[0])
        self.assertIn("a%2Cb.md", output[0])
        self.assertIn("line=4,title=PII-001::Line 1%0A100%25 leaked", output[0])
        self.assertIn("::warning file=", output[1])
        self.assertIn("title=STRUCT-002::Too long", output[1])
        self.assertIn("::notice title=corpus-lint::Scanned 2 file(s)", output[2])
        self.assertIn("Health Score 80/100 (Grade B)", output[2])

    def test_cli_list_rules_text_and_json(self) -> None:
        text_buf = io.StringIO()
        with redirect_stdout(text_buf):
            code_text = main(["--list-rules"])
        self.assertEqual(code_text, 0)
        self.assertIn("STRUCT-006", text_buf.getvalue())
        self.assertIn("STRUCT-007", text_buf.getvalue())
        self.assertIn("DUP-003", text_buf.getvalue())

        json_buf = io.StringIO()
        with redirect_stdout(json_buf):
            code_json = main(["--list-rules", "--json"])
        self.assertEqual(code_json, 0)
        rules = json.loads(json_buf.getvalue())
        ids = {entry["rule_id"] for entry in rules}
        self.assertEqual(len(rules), 18)
        self.assertTrue({"ENC-001", "PII-001", "SEC-002", "STRUCT-007", "META-002"} <= ids)


if __name__ == "__main__":
    unittest.main()
