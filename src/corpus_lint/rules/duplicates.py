from __future__ import annotations

import hashlib
import random
import re
from collections.abc import Sequence
from pathlib import Path

from corpus_lint.models import Finding, Severity

_WORD_RE = re.compile(r"\w+", re.UNICODE)
_SHINGLE_SIZE = 2
_MIN_SHINGLES = 4
_MINHASH_BANDS = 32
_MINHASH_ROWS = 2
_MINHASH_SIZE = _MINHASH_BANDS * _MINHASH_ROWS
_PRIME = (1 << 61) - 1

_rng = random.Random(0xC0995117)
_HASH_COEFFS: tuple[tuple[int, int], ...] = tuple(
    (_rng.randrange(1, _PRIME), _rng.randrange(0, _PRIME))
    for _ in range(_MINHASH_SIZE)
)


def _normalize(text: str) -> str:
    return " ".join(text.split()).lower()


def _digest(normalized: str) -> str:
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _word_shingles(normalized: str, k: int = _SHINGLE_SIZE) -> frozenset[int]:
    words = _WORD_RE.findall(normalized)
    if len(words) < k:
        return frozenset()
    shingles: set[int] = set()
    for idx in range(len(words) - k + 1):
        gram = " ".join(words[idx : idx + k]).encode("utf-8")
        shingles.add(int.from_bytes(hashlib.blake2b(gram, digest_size=8).digest(), "big") % _PRIME)
    return frozenset(shingles)


def _minhash_signature(shingles: frozenset[int]) -> tuple[int, ...]:
    return tuple(
        min((a * token + b) % _PRIME for token in shingles)
        for a, b in _HASH_COEFFS
    )


def _jaccard(left: frozenset[int], right: frozenset[int]) -> float:
    union = len(left | right)
    return len(left & right) / union if union else 0.0


def _iter_paragraphs(content: str) -> list[tuple[int, str]]:
    paragraphs: list[tuple[int, str]] = []
    block_lines: list[str] = []
    block_start = 1

    for lineno, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            if block_lines:
                paragraphs.append((block_start, "\n".join(block_lines)))
                block_lines = []
        else:
            if not block_lines:
                block_start = lineno
            block_lines.append(line)

    if block_lines:
        paragraphs.append((block_start, "\n".join(block_lines)))

    return paragraphs


class DuplicateContentRule:
    """Detects duplicate docs (DUP-001), exact paragraphs (DUP-002), and near-dups (DUP-003)."""

    rule_id = "DUP"

    def __init__(
        self,
        min_paragraph_chars: int = 80,
        near_dup_threshold: float = 0.8,
    ) -> None:
        if min_paragraph_chars <= 0:
            raise ValueError("min_paragraph_chars must be positive")
        if not (0.0 < near_dup_threshold <= 1.0):
            raise ValueError("near_dup_threshold must be in (0.0, 1.0]")
        self.min_paragraph_chars = min_paragraph_chars
        self.near_dup_threshold = near_dup_threshold

    def check_corpus(self, documents: Sequence[tuple[Path, str]]) -> list[Finding]:
        findings: list[Finding] = []
        seen_docs: dict[str, Path] = {}
        seen_paragraphs: dict[str, tuple[Path, int]] = {}
        indexed_paragraphs: list[tuple[Path, int, frozenset[int]]] = []
        lsh_buckets: dict[tuple[int, tuple[int, ...]], list[int]] = {}
        check_near_dup = self.near_dup_threshold < 1.0

        for path, content in documents:
            norm_doc = _normalize(content)
            if not norm_doc:
                continue

            doc_hash = _digest(norm_doc)
            if doc_hash in seen_docs:
                first_path = seen_docs[doc_hash]
                findings.append(
                    Finding(
                        rule_id="DUP-001",
                        severity=Severity.WARNING,
                        path=path,
                        line=1,
                        message=f"Duplicate document content (matches {first_path.as_posix()})",
                    )
                )
                continue
            seen_docs[doc_hash] = path

            for start_line, block in _iter_paragraphs(content):
                norm_block = _normalize(block)
                if len(norm_block) < self.min_paragraph_chars:
                    continue

                block_hash = _digest(norm_block)
                if block_hash in seen_paragraphs:
                    first_path, first_line = seen_paragraphs[block_hash]
                    findings.append(
                        Finding(
                            rule_id="DUP-002",
                            severity=Severity.WARNING,
                            path=path,
                            line=start_line,
                            message=(
                                "Duplicate paragraph detected "
                                f"(matches {first_path.as_posix()}:{first_line})"
                            ),
                        )
                    )
                    continue

                seen_paragraphs[block_hash] = (path, start_line)

                if not check_near_dup:
                    continue

                shingles = _word_shingles(norm_block)
                if len(shingles) < _MIN_SHINGLES:
                    continue

                sig = _minhash_signature(shingles)
                candidates: set[int] = set()
                band_keys: list[tuple[int, tuple[int, ...]]] = []
                for band in range(_MINHASH_BANDS):
                    offset = band * _MINHASH_ROWS
                    key = (band, sig[offset : offset + _MINHASH_ROWS])
                    band_keys.append(key)
                    if key in lsh_buckets:
                        candidates.update(lsh_buckets[key])

                best_match: tuple[float, Path, int] | None = None
                for cand_idx in sorted(candidates):
                    cand_path, cand_line, cand_shingles = indexed_paragraphs[cand_idx]
                    sim = _jaccard(shingles, cand_shingles)
                    if sim >= self.near_dup_threshold and (
                        best_match is None or sim > best_match[0]
                    ):
                        best_match = (sim, cand_path, cand_line)

                if best_match is not None:
                    sim, match_path, match_line = best_match
                    pct = round(sim * 100)
                    findings.append(
                        Finding(
                            rule_id="DUP-003",
                            severity=Severity.WARNING,
                            path=path,
                            line=start_line,
                            message=(
                                f"Near-duplicate paragraph detected ({pct}% similar "
                                f"to {match_path.as_posix()}:{match_line})"
                            ),
                        )
                    )
                else:
                    record_idx = len(indexed_paragraphs)
                    indexed_paragraphs.append((path, start_line, shingles))
                    for key in band_keys:
                        lsh_buckets.setdefault(key, []).append(record_idx)

        return findings
