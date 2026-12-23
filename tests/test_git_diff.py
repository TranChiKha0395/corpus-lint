from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from corpus_lint.cli import main


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


class GitDiffIncrementalTests(unittest.TestCase):
    def test_changed_only_and_since_scan_only_modified_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Test User")

            # Commit 1: untouched legacy file with PII leak
            legacy = repo / "legacy.md"
            legacy.write_text("Legacy leak: old@example.com\n", encoding="utf-8")
            _git(repo, "add", "legacy.md")
            _git(repo, "commit", "-m", "initial legacy doc")

            # Commit 2: add a clean doc
            guide = repo / "guide.md"
            guide.write_text("# Guide\n\nClean new doc.\n", encoding="utf-8")
            _git(repo, "add", "guide.md")
            _git(repo, "commit", "-m", "add guide")

            # --since HEAD~1 should only scan guide.md (clean) and skip legacy.md!
            since_buf = io.StringIO()
            with redirect_stdout(since_buf):
                code_since = main([str(repo), "--since", "HEAD~1", "--json"])
            since_payload = json.loads(since_buf.getvalue())
            self.assertEqual(code_since, 0)
            self.assertEqual(since_payload["files_scanned"], 1)
            self.assertEqual(since_payload["findings"], [])

            # Add an untracked dirty file -> --changed-only catches ONLY the new file
            new_doc = repo / "new_leak.md"
            new_doc.write_text("Contact: fresh@example.com\n", encoding="utf-8")
            changed_buf = io.StringIO()
            with redirect_stdout(changed_buf):
                code_changed = main([str(repo), "--changed-only", "--json"])
            changed_payload = json.loads(changed_buf.getvalue())
            self.assertEqual(code_changed, 1)
            self.assertEqual(changed_payload["files_scanned"], 1)
            self.assertEqual(len(changed_payload["findings"]), 1)
            self.assertTrue(changed_payload["findings"][0]["path"].endswith("new_leak.md"))

            # Invalid --since ref fails closed with exit code 2
            bad_err = io.StringIO()
            with redirect_stderr(bad_err):
                code_bad = main([str(repo), "--since", "nonexistent-ref-xyz"])
            self.assertEqual(code_bad, 2)
            self.assertIn("Unknown or invalid git ref", bad_err.getvalue())

    def test_changed_only_outside_git_repo_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "doc.md"
            doc.write_text("# Standalone\n", encoding="utf-8")

            err = io.StringIO()
            with redirect_stderr(err):
                code = main([str(doc), "--changed-only"])
            self.assertEqual(code, 2)
            self.assertIn("Not inside a Git repository", err.getvalue())


if __name__ == "__main__":
    unittest.main()
