from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from corpus_lint.engine import DEFAULT_EXTENSIONS


@dataclass(frozen=True, slots=True)
class LintConfig:
    strict: bool = False
    max_chunk_chars: int = 2000
    min_dup_chars: int = 80
    near_dup_threshold: float = 0.8
    dup_check: bool = True
    require_meta: tuple[str, ...] = ()
    ignore_rules: frozenset[str] = frozenset()
    extensions: frozenset[str] = DEFAULT_EXTENSIONS
    exclude: tuple[str, ...] = ()


def load_config(path: Path | None = None) -> LintConfig:
    if path is None:
        candidate = Path.cwd() / "corpus-lint.toml"
        if not candidate.is_file():
            return LintConfig()
        path = candidate

    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    section = raw.get("corpus-lint", raw)
    if not isinstance(section, dict):
        raise ValueError("Invalid corpus-lint.toml structure")

    extensions_raw = section.get("extensions")
    extensions = (
        frozenset(
            ext if ext.startswith(".") else f".{ext}"
            for ext in extensions_raw
            if isinstance(ext, str) and ext.strip()
        )
        if isinstance(extensions_raw, list)
        else DEFAULT_EXTENSIONS
    )

    require_meta_raw = section.get("require_meta", [])
    require_meta = tuple(
        str(item).strip() for item in require_meta_raw if str(item).strip()
    )

    ignore_raw = section.get("ignore_rules", [])
    ignore_rules = frozenset(
        str(item).strip().upper() for item in ignore_raw if str(item).strip()
    )

    exclude_raw = section.get("exclude", [])
    exclude = tuple(str(item).strip() for item in exclude_raw if str(item).strip())

    return LintConfig(
        strict=bool(section.get("strict", False)),
        max_chunk_chars=int(section.get("max_chunk_chars", 2000)),
        min_dup_chars=int(section.get("min_dup_chars", 80)),
        near_dup_threshold=float(section.get("near_dup_threshold", 0.8)),
        dup_check=bool(section.get("dup_check", True)),
        require_meta=require_meta,
        ignore_rules=ignore_rules,
        extensions=extensions,
        exclude=exclude,
    )
