#!/usr/bin/env python3
"""Read the HAProxy SPOP runtime as the one translation unit it compiles to.

The Parent may keep the runtime in one file or split it into private parts
(``haproxy_spop_runtime_<area>.h``) that the main file includes in a fixed
order. Source contracts read the expanded text, so they hold for both layouts;
mutation tests and build observers edit the one file that holds a fragment.
"""
from __future__ import annotations

import re
from pathlib import Path

from modsecurity_test_framework.connector_context import source_path

RUNTIME = "connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c"
_PART_INCLUDE = re.compile(
    r'^#include "(haproxy_spop_runtime_[a-z0-9_]+\.h)"\n', re.MULTILINE
)


def _regular_file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"SPOP runtime source must be a regular file: {path}")
    return path


def _source_text(path: Path) -> str:
    """Read one runtime file; an empty file means a broken or truncated split."""
    try:
        text = _regular_file(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"SPOP runtime source is unreadable: {path}: {error}") from error
    if not text.strip():
        raise ValueError(f"SPOP runtime source is empty: {path}")
    return text


def runtime_part_paths(runtime: Path) -> tuple[Path, ...]:
    """Return the runtime file followed by its private parts in include order."""
    text = _source_text(runtime)
    names = _PART_INCLUDE.findall(text)
    if len(names) != len(set(names)):
        raise ValueError("SPOP runtime includes a private part twice")
    return (runtime, *(_regular_file(runtime.with_name(name)) for name in names))


def expand_runtime_text(runtime: Path) -> str:
    """Return the runtime with each private part inlined at its include line."""
    def inline(match: re.Match[str]) -> str:
        part = runtime.with_name(match.group(1))
        text = _source_text(part)
        if _PART_INCLUDE.search(text):
            raise ValueError(f"SPOP runtime part includes another part: {part}")
        return text if text.endswith("\n") else text + "\n"

    runtime_part_paths(runtime)
    return _PART_INCLUDE.sub(inline, _source_text(runtime))


def read_runtime_source(root: Path | None = None) -> str:
    """Read the selected Parent's SPOP runtime with its private parts inlined."""
    return expand_runtime_text(source_path(RUNTIME, root=root))


def runtime_file_containing(runtime: Path, fragment: str) -> Path:
    """Return the one runtime file that holds ``fragment`` exactly once."""
    matches = [
        (path, _source_text(path).count(fragment))
        for path in runtime_part_paths(runtime)
    ]
    holders = [path for path, count in matches if count]
    if len(holders) != 1 or dict(matches)[holders[0]] != 1:
        raise ValueError(f"expected one SPOP runtime fragment: {fragment!r}")
    return holders[0]
