from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

from corpus_lint.engine import DEFAULT_EXTENSIONS, IGNORED_DIRS


def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-c", "core.quotepath=false", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("git executable not found in PATH") from exc


def find_repo_root(start: Path) -> Path:
    probe = start if start.is_dir() else start.parent
    result = _run_git(["rev-parse", "--show-toplevel"], cwd=probe)
    if result.returncode != 0 or not result.stdout.strip():
        raise RuntimeError(f"Not inside a Git repository: {probe.as_posix()}")
    return Path(result.stdout.strip()).resolve()


def _within_targets(candidate: Path, resolved_targets: Sequence[tuple[Path, bool]]) -> bool:
    for target, is_dir in resolved_targets:
        if is_dir:
            try:
                candidate.relative_to(target)
                return True
            except ValueError:
                continue
        elif candidate == target:
            return True
    return False


def collect_changed_files(
    targets: Sequence[Path],
    *,
    since: str | None = None,
    extensions: frozenset[str] = DEFAULT_EXTENSIONS,
) -> list[Path]:
    """Return existing files matching targets that changed in git (or since a git ref)."""
    effective_targets = list(targets) if targets else [Path.cwd()]
    repo_root = find_repo_root(effective_targets[0])

    rel_paths: set[str] = set()
    if since is not None:
        verify = _run_git(["rev-parse", "--verify", "--quiet", f"{since}^{{commit}}"], cwd=repo_root)
        if verify.returncode != 0:
            raise RuntimeError(f"Unknown or invalid git ref: '{since}'")
        diff_res = _run_git(
            ["diff", "--name-only", "--diff-filter=ACMRTUXB", since],
            cwd=repo_root,
        )
        if diff_res.returncode != 0:
            raise RuntimeError(diff_res.stderr.strip() or f"git diff failed for ref '{since}'")
        rel_paths.update(line.strip() for line in diff_res.stdout.splitlines() if line.strip())
    else:
        has_head = _run_git(["rev-parse", "--verify", "--quiet", "HEAD"], cwd=repo_root).returncode == 0
        diff_cmd = (
            ["diff", "--name-only", "--diff-filter=ACMRTUXB", "HEAD"]
            if has_head
            else ["diff", "--cached", "--name-only", "--diff-filter=ACMRTUXB"]
        )
        diff_res = _run_git(diff_cmd, cwd=repo_root)
        if diff_res.returncode != 0:
            raise RuntimeError(diff_res.stderr.strip() or "git diff failed")
        rel_paths.update(line.strip() for line in diff_res.stdout.splitlines() if line.strip())

    untracked_res = _run_git(["ls-files", "--others", "--exclude-standard"], cwd=repo_root)
    if untracked_res.returncode == 0:
        rel_paths.update(
            line.strip() for line in untracked_res.stdout.splitlines() if line.strip()
        )

    resolved_targets = [(t.resolve(), t.is_dir()) for t in effective_targets]
    explicit_files = {t for t, is_dir in resolved_targets if not is_dir}
    cwd_resolved = Path.cwd().resolve()

    matched: list[Path] = []
    for rel in sorted(rel_paths):
        candidate = (repo_root / rel).resolve()
        if not candidate.is_file():
            continue
        if any(part in IGNORED_DIRS for part in candidate.parts):
            continue
        if not _within_targets(candidate, resolved_targets):
            continue
        if candidate not in explicit_files and candidate.suffix.lower() not in extensions:
            continue
        try:
            matched.append(candidate.relative_to(cwd_resolved))
        except ValueError:
            matched.append(candidate)

    return matched
