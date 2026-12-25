"""Small C-source parsing and compile helpers for connector test contracts."""

from __future__ import annotations

import os
from pathlib import Path
import re


def modsecurity_include_flags() -> list[str]:
    """Return the selected libModSecurity headers ahead of system headers.

    APXS names only the httpd headers. Without this flag a fixture compiles
    against whatever the system include path holds, or not at all.
    """
    include = os.environ.get("MODSECURITY_INCLUDE_DIR", "")
    return ["-I", include] if include else []


def modsecurity_link_flags() -> list[str]:
    """Return the library directory that belongs to the selected headers."""
    library = os.environ.get("MODSECURITY_LIB_DIR", "")
    return ["-L", library, f"-Wl,-rpath,{library}"] if library else []


def optional_functions(source: str, *names: str) -> str:
    """Return the definitions of those helpers that the bound Parent has."""
    return "".join(
        function_definition(source, name) + "\n"
        for name in names
        if re.search(rf"^\w[^;\n]*\b{re.escape(name)}\s*\(", source, re.MULTILINE)
    )


def holds_responses(root: Path) -> bool:
    """Whether the bound Parent holds up to 64 KiB of a response for Phase 4."""
    return (root / "common/include/msconnector/response_hold.h").is_file()


def has_response_companion(root: Path) -> bool:
    """Whether the bound Parent still contains the retired response companion."""
    return (root / "common/runtime/response_companion_client.h").is_file()


def matching_delimiter(source: str, opening: int, left: str, right: str) -> int:
    """Return the matching delimiter index or raise a precise test failure."""
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == left:
            depth += 1
        elif source[index] == right:
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError(f"unterminated {left}{right} pair")


def function_definition(source: str, name: str) -> str:
    """Return a C function definition while ignoring calls and prototypes."""
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", source):
        opening = source.index("(", match.start())
        closing = matching_delimiter(source, opening, "(", ")")
        cursor = closing + 1
        while cursor < len(source) and source[cursor].isspace():
            cursor += 1
        if cursor >= len(source) or source[cursor] != "{":
            continue
        end = matching_delimiter(source, cursor, "{", "}")
        start = source.rfind("\n", 0, match.start()) + 1
        return source[start : end + 1]
    raise AssertionError(f"{name} definition was not found")
