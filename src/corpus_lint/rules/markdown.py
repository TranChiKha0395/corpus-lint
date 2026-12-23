from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from corpus_lint.models import Finding, Severity

_MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^(#{1,6})(?:\s+|$)")
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_EXTERNAL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_TABLE_SEP_CELL_RE = re.compile(r"^:?-{1,}:?$")


def _extract_target(raw_dest: str) -> str:
    dest = raw_dest.strip()
    if dest.startswith("<") and ">" in dest:
        dest = dest[1 : dest.index(">")].strip()
    else:
        # Strip optional link title: path.md "Title"
        dest = dest.split()[0] if dest else ""
    dest = dest.split("#", 1)[0].split("?", 1)[0].strip()
    return unquote(dest)


def _split_table_cells(line: str) -> list[str] | None:
    stripped = line.strip()
    if not stripped:
        return None
    # Mask inline code spans so pipes inside `a|b` do not split table cells.
    masked = _INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), stripped)
    # Find unescaped pipe positions.
    pipes: list[int] = []
    idx = 0
    while idx < len(masked):
        ch = masked[idx]
        if ch == "\\" and idx + 1 < len(masked):
            idx += 2
            continue
        if ch == "|":
            pipes.append(idx)
        idx += 1

    if not pipes:
        return None

    start = 1 if pipes[0] == 0 else 0
    end = len(masked) - 1 if pipes[-1] == len(masked) - 1 and len(masked) > 1 else len(masked)
    inner_pipes = [p for p in pipes if start <= p < end]

    cells: list[str] = []
    cursor = start
    for pos in inner_pipes:
        cells.append(masked[cursor:pos].strip())
        cursor = pos + 1
    cells.append(masked[cursor:end].strip())
    return cells


def _is_table_separator(cells: list[str]) -> bool:
    return bool(cells) and all(_TABLE_SEP_CELL_RE.match(cell) for cell in cells)


class MarkdownStructureRule:
    """Checks Markdown headings (STRUCT-004), links (STRUCT-005), tables (STRUCT-006), and fences (STRUCT-007)."""

    rule_id = "STRUCT-MD"

    def check(self, path: Path, content: str) -> list[Finding]:
        if path.suffix.lower() not in _MARKDOWN_SUFFIXES:
            return []

        findings: list[Finding] = []
        lines = content.splitlines()
        in_fence_char = ""
        in_fence_len = 0
        fence_start_line: int | None = None
        prev_heading_level: int | None = None
        table_expected_cols: int | None = None
        pending_header: tuple[int, int] | None = None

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
                trailing = fence_match.group(2).strip()
                if not in_fence_char:
                    in_fence_char = marker[0]
                    in_fence_len = len(marker)
                    fence_start_line = lineno
                    table_expected_cols = None
                    pending_header = None
                    continue
                if (
                    marker[0] == in_fence_char
                    and len(marker) >= in_fence_len
                    and not trailing
                ):
                    in_fence_char = ""
                    in_fence_len = 0
                    fence_start_line = None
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

            cells = _split_table_cells(line)
            if table_expected_cols is not None:
                if cells is None:
                    table_expected_cols = None
                    pending_header = None
                elif len(cells) != table_expected_cols:
                    findings.append(
                        Finding(
                            rule_id="STRUCT-006",
                            severity=Severity.WARNING,
                            path=path,
                            line=lineno,
                            message=(
                                f"Markdown table row has {len(cells)} column(s); "
                                f"expected {table_expected_cols}"
                            ),
                        )
                    )
            else:
                if (
                    pending_header is not None
                    and cells is not None
                    and _is_table_separator(cells)
                ):
                    _, header_cols = pending_header
                    if len(cells) != header_cols:
                        findings.append(
                            Finding(
                                rule_id="STRUCT-006",
                                severity=Severity.WARNING,
                                path=path,
                                line=lineno,
                                message=(
                                    f"Markdown table separator has {len(cells)} column(s); "
                                    f"header has {header_cols}"
                                ),
                            )
                        )
                    table_expected_cols = header_cols
                    pending_header = None
                elif cells is not None:
                    pending_header = (lineno, len(cells))
                else:
                    pending_header = None

        if in_fence_char and fence_start_line is not None:
            findings.append(
                Finding(
                    rule_id="STRUCT-007",
                    severity=Severity.ERROR,
                    path=path,
                    line=fence_start_line,
                    message="Unclosed fenced code block (missing closing fence before EOF)",
                )
            )

        return findings
