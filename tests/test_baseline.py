from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from corpus_lint.baseline import apply_baseline, load_baseline, save_baseline
from corpus_lint.cli import main
from corpus_lint.engine import LintEngine


class BaselineTests(unittest.TestCase):
    def test_baseline_survives_line_shifts_and_catches_new_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "legacy.md"
            doc.write_text("# Legacy\n\nContact: old@example.com\n", encoding="utf-8")
            baseline_file = root / ".corpus-lint-baseline.json"

            # Save baseline with 1 legacy PII finding
            initial_report = LintEngine().scan_paths([doc])
            self.assertEqual(len(initial_report.findings), 1)
            save_baseline(baseline_file, initial_report.findings, base_dir=root)

            # Shift line numbers by adding lines at top -> still suppressed
            doc.write_text(
                "# Legacy\n\nNew intro paragraph.\n\nContact: old@example.com\n",
                encoding="utf-8",
            )
            shifted_report = LintEngine().scan_paths([doc])
            loaded = load_baseline(baseline_file)
            filtered, suppressed = apply_baseline(shifted_report, loaded, base_dir=root)
            self.assertEqual(suppressed, 1)
            self.assertEqual(filtered.findings, [])
            assert filtered.stats is not None
            self.assertEqual(filtered.stats.health_score, 100)

            # Add a SECOND email in the same file -> multiset count catches the new one!
            doc.write_text(
                "# Legacy\n\nContact: old@example.com\nNew leak: new@example.com\n",
                encoding="utf-8",
            )
            new_report = LintEngine().scan_paths([doc])
            filtered_new, suppressed_new = apply_baseline(new_report, loaded, base_dir=root)
            self.assertEqual(suppressed_new, 1)
            self.assertEqual(len(filtered_new.findings), 1)
            self.assertEqual(filtered_new.findings[0].line, 4)

    def test_cli_save_and_apply_baseline_and_fail_closed_on_corrupt_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "doc.md"
            doc.write_text("Owner: legacy@example.com\n", encoding="utf-8")
            baseline_file = root / "baseline.json"

            out = io.StringIO()
            with redirect_stdout(out):
                code_save = main([str(doc), "--save-baseline", str(baseline_file)])
            self.assertEqual(code_save, 0)
            self.assertTrue(baseline_file.is_file())
            self.assertIn("Saved baseline (1 finding(s))", out.getvalue())

            json_out = io.StringIO()
            err_out = io.StringIO()
            with redirect_stdout(json_out), redirect_stderr(err_out):
                code_check = main([str(doc), "--baseline", str(baseline_file), "--json"])
            self.assertEqual(code_check, 0)
            payload = json.loads(json_out.getvalue())
            self.assertEqual(payload["findings"], [])
            self.assertIn("Suppressed 1 baselined finding(s)", err_out.getvalue())

            # Corrupt baseline fails closed with exit code 2
            bad_baseline = root / "corrupt.json"
            bad_baseline.write_text('{"version": 999, "entries": {}}', encoding="utf-8")
            bad_err = io.StringIO()
            with redirect_stderr(bad_err):
                code_bad = main([str(doc), "--baseline", str(bad_baseline)])
            self.assertEqual(code_bad, 2)
            self.assertIn("Unsupported baseline version", bad_err.getvalue())


if __name__ == "__main__":
    unittest.main()
