#!/usr/bin/env python3
"""Read the Common runtime in either of its two source layouts.

Single-file layout: ``common/runtime/msconnector_runtime.c`` holds the whole
runtime.

Module layout: the main file and each ``msconnector_runtime_<area>.c`` module
compile separately and share the private header
``msconnector_runtime_internal.h``. The main file's leading comment lists the
modules in source order, one per line (`` *   msconnector_runtime_<area>.c``
followed by a description), and the list must name exactly the modules on
disk.

Source contracts read one expanded text: the main file with the private
header inlined at its include, followed by the modules in source order. The
modules hold the functions in their former order, so both layouts yield the
same function order. Builds compile the translation units; mutation tests and
build observers edit the one file that holds a fragment.

Run as a script without arguments, it prints the translation units of the
runtime in the Parent at ``CONNECTOR_ROOT``, one absolute path per line.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

RUNTIME = "common/runtime/msconnector_runtime.c"
INTERNAL_HEADER = "msconnector_runtime_internal.h"
_PRIVATE_INCLUDE = re.compile(r'^#include "(msconnector_runtime_[a-z0-9_]+\.h)"\n', re.MULTILINE)
_MODULE_NAME = re.compile(r"msconnector_runtime_[a-z0-9_]+\.c")
_LISTED_MODULE = re.compile(r"^ \* {3}(msconnector_runtime_[a-z0-9_]+\.c)(?:\s|$)", re.MULTILINE)


def _regular_file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Common runtime source must be a regular file: {path}")
    return path


def _source_text(path: Path) -> str:
    """Read one runtime file; an empty file means a broken or truncated split."""
    try:
        text = _regular_file(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Common runtime source is unreadable: {path}: {error}") from error
    if not text.strip():
        raise ValueError(f"Common runtime source is empty: {path}")
    return text


def _with_newline(text: str) -> str:
    return text if text.endswith("\n") else text + "\n"


def _leading_comment(text: str) -> str:
    """Return the comments before the main file's first preprocessor line."""
    directive = re.search(r"^#", text, re.MULTILINE)
    return text[:directive.start()] if directive else text


def runtime_module_paths(runtime: Path) -> tuple[Path, ...]:
    """Return the separately compiled modules in source order.

    An empty tuple means the single-file layout: no module on disk and no
    listed module. Every other mismatch between the list and the directory
    fails.
    """
    text = _source_text(runtime)
    directory = runtime.parent
    on_disk = sorted(entry.name for entry in directory.iterdir()
                     if _MODULE_NAME.fullmatch(entry.name))
    listed = _LISTED_MODULE.findall(_leading_comment(text))
    if not on_disk and not listed:
        return ()
    if not on_disk:
        # A derived single-file copy may keep the documentation list. A real
        # split main file includes the private header; listing modules that
        # are absent from disk means a broken or truncated split.
        if f'#include "{INTERNAL_HEADER}"' in text:
            raise ValueError("the Common runtime main file lists modules that are absent")
        return ()
    if len(listed) != len(set(listed)) or sorted(listed) != on_disk:
        raise ValueError("the Common runtime main file must list every module once, in source order")
    return tuple(_regular_file(directory / name) for name in listed)


def runtime_translation_units(runtime: Path) -> tuple[Path, ...]:
    """Return the files that compile separately: the main file and its modules."""
    return (runtime, *runtime_module_paths(runtime))


def runtime_source_names(root: Path) -> list[str]:
    """Return the translation units as paths relative to the Parent ``root``."""
    return [path.relative_to(root).as_posix()
            for path in runtime_translation_units(root / RUNTIME)]


def _private_header(path: Path, text: str) -> Path | None:
    names = _PRIVATE_INCLUDE.findall(text)
    if not names:
        return None
    if names != [INTERNAL_HEADER]:
        raise ValueError(f"Common runtime file must include only {INTERNAL_HEADER} privately: {path}")
    return _regular_file(path.with_name(INTERNAL_HEADER))


def _layout(runtime: Path) -> tuple[str, tuple[Path, ...]]:
    modules = runtime_module_paths(runtime)
    if not modules:
        text = _source_text(runtime)
        if _PRIVATE_INCLUDE.search(text):
            raise ValueError("a single-file Common runtime must not include a private header")
        return text, (runtime,)
    pieces = []
    header = None
    for index, path in enumerate((runtime, *modules)):
        text = _source_text(path)
        found = _private_header(path, text)
        if found is None:
            raise ValueError(f"Common runtime file includes no {INTERNAL_HEADER}: {path}")
        header = found
        header_text = _with_newline(_source_text(found)) if index == 0 else ""
        pieces.append(_with_newline(_PRIVATE_INCLUDE.sub(lambda _match, replacement=header_text: replacement, text, count=1)))
    return "".join(pieces), (runtime, header, *modules)


def runtime_part_paths(runtime: Path) -> tuple[Path, ...]:
    """Return every runtime file: main file, private header, then modules."""
    return _layout(runtime)[1]


def runtime_receipt_bytes(runtime: Path) -> bytes:
    """Return every runtime part concatenated in part order.

    Receipt digests cover this byte string. In the single-file layout it is
    exactly the one file, so receipts keep their meaning across layouts.
    """
    return b"".join(path.read_bytes() for path in runtime_part_paths(runtime))


def expand_runtime_text(runtime: Path) -> str:
    """Return the runtime as one text: main file, private header, modules."""
    return _layout(runtime)[0]


def read_common_runtime(root: Path | None = None) -> str:
    """Read the selected Parent's Common runtime as one expanded text."""
    # Imported here so that recipes can load this module with runpy.
    from modsecurity_test_framework.connector_context import source_path

    return expand_runtime_text(source_path(RUNTIME, root=root))


def runtime_unity_includes(runtime: Path) -> str:
    """Return include lines that put the whole runtime into one translation unit."""
    return "".join(f'#include "{path}"\n' for path in runtime_translation_units(runtime))


UNITY_HEADER = "msconnector_runtime_unity.h"


def runtime_unity_header(runtime: Path) -> str:
    """Return the text of ``msconnector_runtime_unity.h`` for ``runtime``.

    Harnesses that need the runtime's public and shared functions include
    this header instead of the main file alone.
    """
    return ("/* Generated: the Common runtime as one translation unit. */\n"
            + runtime_unity_includes(runtime))


def write_runtime_unity_header(runtime: Path, directory: Path) -> Path:
    """Write ``msconnector_runtime_unity.h`` for ``runtime`` into ``directory``."""
    path = directory / UNITY_HEADER
    path.write_text(runtime_unity_header(runtime), encoding="utf-8")
    return path


def definition_index(source: str, signature: str, start: int = 0) -> int:
    """Return the offset of the first function definition with ``signature``.

    ``signature`` is the definition head without linkage, for example
    ``"int runtime_error("``. It matches at a line start with or without
    ``static`` and skips prototypes, so a contract holds whether the runtime
    keeps the function private or shares it between modules. Like
    ``str.index`` it raises ``ValueError`` when nothing matches.
    """
    pattern = re.compile(r"^(?:static\s+)?" + re.escape(signature), re.MULTILINE)
    for match in pattern.finditer(source, start):
        body = source.find("{", match.end())
        end = source.find(";", match.end())
        if body != -1 and (end == -1 or body < end):
            return match.start()
    raise ValueError(f"Common runtime defines no function {signature!r}")


def runtime_file_defining(runtime: Path, signature: str) -> Path:
    """Return the one runtime file that defines the function ``signature``."""
    holders = []
    for path in runtime_part_paths(runtime):
        try:
            definition_index(_source_text(path), signature)
        except ValueError:
            continue
        holders.append(path)
    if len(holders) != 1:
        raise ValueError(f"expected one Common runtime definition: {signature!r}")
    return holders[0]


def runtime_file_containing(runtime: Path, fragment: str) -> Path:
    """Return the one runtime file that holds ``fragment`` exactly once."""
    matches = [(path, _source_text(path).count(fragment)) for path in runtime_part_paths(runtime)]
    holders = [path for path, count in matches if count]
    if len(holders) != 1 or dict(matches)[holders[0]] != 1:
        raise ValueError(f"expected one Common runtime fragment: {fragment!r}")
    return holders[0]


def main(argv: list[str]) -> int:
    """Print the unity header of the runtime in the Parent at ``CONNECTOR_ROOT``.

    The script takes no paths: the caller writes stdout to the header file.
    """
    if argv:
        print(f"usage: CONNECTOR_ROOT=<parent> common_runtime_source.py > <directory>/{UNITY_HEADER}",
              file=sys.stderr)
        return 2
    root = os.environ.get("CONNECTOR_ROOT", "")
    if not root:
        print("Common runtime unity header: FAIL: CONNECTOR_ROOT is required", file=sys.stderr)
        return 1
    try:
        header = runtime_unity_header(Path(root) / RUNTIME)
    except (OSError, ValueError) as error:
        print(f"Common runtime unity header: FAIL: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(header)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
