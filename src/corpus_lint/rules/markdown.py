from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from corpus_lint.models import Finding, Severity

_MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^(#{1,6})(?:\s+|$)")
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_EXTERNAL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _extract_target(raw_dest: str) -> str:
    dest = raw_dest.strip()
    if dest.startswith("<") and ">" in dest:
        dest = dest[1 : dest.index(">")].strip()
    else:
        # Strip optional link title: path.md "Title"
        dest = dest.split()[0] if dest else ""
    dest = dest.split("#", 1)[0].split("?", 1)[0].strip()
    return unquote(dest)


class MarkdownStructureRule:
    """Checks Markdown heading hierarchy (STRUCT-004) and local links (STRUCT-005)."""

    rule_id = "STRUCT-MD"

    def check(self, path: Path, content: str) -> list[Finding]:
        if path.suffix.lower() not in _MARKDOWN_SUFFIXES:
            return []

        findings: list[Finding] = []
        lines = content.splitlines()
        in_fence_char = ""
        in_fence_len = 0
        prev_heading_level: int | None = None

        start_idx = 0
        if lines and lines[0].strip() == "---":
            for idx in range(1, len(lines)):
                if lines[idx].strip() in ("---", "..."):
                    start_idx = idx + 1
                    break

        for idx in range(start_idx, len(lines)):
            lineno = idx + 1
            line = lines[idx]

            fence_match = _FENCE_RE.match(line)
            if fence_match:
                marker = fence_match.group(1)
                if not in_fence_char:
                    in_fence_char = marker[0]
                    in_fence_len = len(marker)
                    continue
                if marker[0] == in_fence_char and len(marker) >= in_fence_len:
                    in_fence_char = ""
                    in_fence_len = 0
                    continue

            if in_fence_char:
                continue

            heading_match = _HEADING_RE.match(line)
            if heading_match:
                level = len(heading_match.group(1))
                if prev_heading_level is not None and level > prev_heading_level + 1:
                    findings.append(
                        Finding(
                            rule_id="STRUCT-004",
                            severity=Severity.WARNING,
                            path=path,
                            line=lineno,
                            message=(
                                f"Heading level skipped (H{prev_heading_level} -> H{level}); "
                                "keep heading hierarchy contiguous for RAG splitting"
                            ),
                        )
                    )
                prev_heading_level = level

            cleaned_line = _INLINE_CODE_RE.sub("", line)
            for link_match in _LINK_RE.finditer(cleaned_line):
                target = _extract_target(link_match.group(1))
                if not target or target.startswith("/") or _EXTERNAL_SCHEME_RE.match(target):
                    continue
                resolved = path.parent / target
                if not resolved.exists():
                    findings.append(
                        Finding(
                            rule_id="STRUCT-005",
                            severity=Severity.WARNING,
                            path=path,
                            line=lineno,
                            message=f"Broken relative link target: '{target}'",
                        )
                    )

        return findings
