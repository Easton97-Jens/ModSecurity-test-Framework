#!/usr/bin/env python3
"""Read the HAProxy SPOP runtime in either of its two source layouts.

Part layout: the runtime is one translation unit. The main file includes
private parts (``haproxy_spop_runtime_<area>.h``) in a fixed order, and a
part never includes another part.

Module layout: the main file and each ``haproxy_spop_runtime_<area>.c``
module compile separately. They share private headers
(``haproxy_spop_runtime_<name>.h``) that may include each other; each header
counts once. The connector Makefile declares the build order on one line,
``SPOP_RUNTIME_SOURCES := src/<main file> src/<module>.c ...``, and it must
name exactly the modules on disk.

Source contracts read one expanded text. In the module layout the modules
follow the main file's last private include in build order, where the parts
of the part layout stood, so both layouts yield the same text order. That
text is also one valid translation unit. Mutation tests and build observers
edit the one file that holds a fragment.

Run as a script without arguments, it prints the unity header (see
``runtime_unity_header``) of the runtime in the Parent at ``CONNECTOR_ROOT``.
Shell recipes that compile the runtime as one translation unit write that
output to the header file.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

RUNTIME = "connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c"
_PART_INCLUDE = re.compile(
    r'^#include "(haproxy_spop_runtime_[a-z0-9_]+\.h)"\n', re.MULTILINE
)
_MODULE_NAME = re.compile(r"haproxy_spop_runtime_[a-z0-9_]+\.c")
_SOURCES_VARIABLE = re.compile(r"^SPOP_RUNTIME_SOURCES := (.+)$", re.MULTILINE)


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


def _with_newline(text: str) -> str:
    return text if text.endswith("\n") else text + "\n"


def _private_includes(path: Path, text: str) -> list[str]:
    names = _PART_INCLUDE.findall(text)
    if len(names) != len(set(names)):
        raise ValueError(f"SPOP runtime file includes a private part twice: {path}")
    return names


def runtime_module_paths(runtime: Path) -> tuple[Path, ...]:
    """Return the separately compiled modules in the Makefile's build order.

    An empty tuple means the part layout: no module on disk and no declared
    list. Every other mismatch between the Makefile and the directory fails.
    """
    directory = runtime.parent
    on_disk = sorted(entry.name for entry in directory.iterdir()
                     if _MODULE_NAME.fullmatch(entry.name)) if directory.is_dir() else []
    makefile = directory.parent / "Makefile"
    declared = []
    if makefile.is_file() and not makefile.is_symlink():
        try:
            declared = _SOURCES_VARIABLE.findall(makefile.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as error:
            raise ValueError(f"SPOP runtime Makefile is unreadable: {error}") from error
    if not on_disk and not declared:
        return ()
    if len(declared) != 1:
        raise ValueError("SPOP runtime modules need exactly one SPOP_RUNTIME_SOURCES list")
    names = declared[0].split()
    main = f"src/{runtime.name}"
    modules = [name.removeprefix("src/") for name in names[1:]]
    if (not names or names[0] != main or any(not name.startswith("src/") for name in names[1:])
            or any(not _MODULE_NAME.fullmatch(name) for name in modules)
            or len(modules) != len(set(modules)) or sorted(modules) != on_disk):
        raise ValueError("SPOP_RUNTIME_SOURCES must list the main file and every module once")
    return tuple(_regular_file(directory / name) for name in modules)


def _expand_module_file(path: Path, seen: list[Path], modules: tuple[Path, ...] = ()) -> str:
    """Inline each private header at its first include and drop later includes.

    For the main file, the modules follow its last private include.
    """
    text = _source_text(path)
    includes = list(_PART_INCLUDE.finditer(text))
    last = includes[-1] if includes else None
    if modules and last is None:
        raise ValueError(f"SPOP runtime main file includes no private header: {path}")

    def inline(match: re.Match[str]) -> str:
        header = _regular_file(path.with_name(match.group(1)))
        expanded = ""
        if header not in seen:
            seen.append(header)
            expanded = _with_newline(_expand_module_file(header, seen))
        if modules and match.start() == last.start():
            expanded += "".join(_with_newline(_expand_module_file(module, seen))
                                for module in modules)
        return expanded

    _private_includes(path, text)
    return _PART_INCLUDE.sub(inline, text)


def _module_layout(runtime: Path, modules: tuple[Path, ...]) -> tuple[str, tuple[Path, ...]]:
    seen: list[Path] = []
    text = _expand_module_file(runtime, seen, modules)
    return text, (runtime, *seen, *modules)


def _part_layout(runtime: Path) -> tuple[str, tuple[Path, ...]]:
    text = _source_text(runtime)
    names = _private_includes(runtime, text)
    parts = tuple(_regular_file(runtime.with_name(name)) for name in names)

    def inline(match: re.Match[str]) -> str:
        part = runtime.with_name(match.group(1))
        part_text = _source_text(part)
        if _PART_INCLUDE.search(part_text):
            raise ValueError(f"SPOP runtime part includes another part: {part}")
        return _with_newline(part_text)

    return _PART_INCLUDE.sub(inline, text), (runtime, *parts)


def _layout(runtime: Path) -> tuple[str, tuple[Path, ...]]:
    _source_text(runtime)
    modules = runtime_module_paths(runtime)
    if modules:
        return _module_layout(runtime, modules)
    return _part_layout(runtime)


def runtime_part_paths(runtime: Path) -> tuple[Path, ...]:
    """Return every runtime file: main file, private headers, then modules."""
    return _layout(runtime)[1]


def runtime_translation_units(runtime: Path) -> tuple[Path, ...]:
    """Return the files that compile separately: the main file and its modules."""
    _source_text(runtime)
    return (runtime, *runtime_module_paths(runtime))


def runtime_unity_includes(runtime: Path) -> str:
    """Return include lines that put the whole runtime into one translation unit."""
    return "".join(f'#include "{path}"\n' for path in runtime_translation_units(runtime))


UNITY_HEADER = "haproxy_spop_runtime_unity.h"


def runtime_unity_header(runtime: Path) -> str:
    """Return the text of ``haproxy_spop_runtime_unity.h`` for ``runtime``.

    Harnesses that need the runtime's private functions include this header
    from a private build directory instead of the main file alone.
    """
    return ("/* Generated: the SPOP runtime as one translation unit. */\n"
            + runtime_unity_includes(runtime))


def write_runtime_unity_header(runtime: Path, directory: Path) -> Path:
    """Write ``haproxy_spop_runtime_unity.h`` for ``runtime`` into ``directory``."""
    path = directory / UNITY_HEADER
    path.write_text(runtime_unity_header(runtime), encoding="utf-8")
    return path


def expand_runtime_text(runtime: Path) -> str:
    """Return the runtime as one text with its private headers inlined."""
    return _layout(runtime)[0]


def definition_index(source: str, signature: str, start: int = 0) -> int:
    """Return the offset of the first function definition with ``signature``.

    ``signature`` is the definition head without linkage, for example
    ``"int config_set("``. It matches at a line start with or without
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
    raise ValueError(f"SPOP runtime defines no function {signature!r}")


def definition_span(source: str, signature: str, end_signature: str) -> str:
    """Return the text from one function definition up to the next named one."""
    start = definition_index(source, signature)
    return source[start:definition_index(source, end_signature, start + 1)]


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
        raise ValueError(f"expected one SPOP runtime definition: {signature!r}")
    return holders[0]


def read_runtime_source(root: Path | None = None) -> str:
    """Read the selected Parent's SPOP runtime with its private parts inlined."""
    # Imported here so that native recipes can load this module with runpy.
    from modsecurity_test_framework.connector_context import source_path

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


def main(argv: list[str]) -> int:
    """Print the unity header of the runtime in the Parent at ``CONNECTOR_ROOT``.

    The script takes no paths: the caller writes stdout to the header file.
    """
    if argv:
        print(f"usage: CONNECTOR_ROOT=<parent> haproxy_spop_runtime_source.py > <directory>/{UNITY_HEADER}",
              file=sys.stderr)
        return 2
    root = os.environ.get("CONNECTOR_ROOT", "")
    if not root:
        print("SPOP runtime unity header: FAIL: CONNECTOR_ROOT is required", file=sys.stderr)
        return 1
    try:
        header = runtime_unity_header(Path(root) / RUNTIME)
    except (OSError, ValueError) as error:
        print(f"SPOP runtime unity header: FAIL: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(header)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
