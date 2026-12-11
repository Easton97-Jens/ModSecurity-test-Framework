#!/usr/bin/env python3
"""Reject new unused imports (Ruff F401) anywhere in the repository.

Removing the existing unused imports at once is not safe: many modules are
loaded by path and read through their module object (``MODULE.name``,
``patch.object(MODULE, "name")``), so an import that Ruff reports as unused can
still be part of a module's de-facto interface. The existing findings are
therefore recorded per file and imported name in ``unused-imports.baseline.json``
and may only shrink:

- a finding that is not in the baseline fails the check;
- a baseline entry that no longer occurs fails the check until
  ``--update`` removes it, so a cleaned-up import cannot silently come back.

``--update`` only drops entries; it never adds one. The pinned Ruff executable
is named by the ``RUFF`` environment variable as an absolute path; the
repository root and the baseline are fixed relative to this script.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[3]
BASELINE = Path(__file__).resolve().with_name("unused-imports.baseline.json")
SCHEMA_VERSION = 1
RULE = "F401"
IMPORTED_NAME = re.compile(r"`([^`]+)`")
RUFF_TIMEOUT_SECONDS = 600
RUFF_VARIABLE = "RUFF"


class CheckError(Exception):
    """The Ruff output or the baseline cannot be trusted."""


def ruff_findings(ruff: str, root: Path) -> Counter[tuple[str, str]]:
    """Return how often each (relative path, imported name) is unused."""
    try:
        completed = subprocess.run(
            [ruff, "check", "--select", RULE, "--output-format", "json", "--exit-zero", "."],
            cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
            check=False, timeout=RUFF_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise CheckError(f"ruff did not finish within {RUFF_TIMEOUT_SECONDS} seconds") from error
    if completed.returncode != 0:
        raise CheckError(f"ruff exited with {completed.returncode}: {completed.stderr.strip()[:500]}")
    try:
        items = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise CheckError(f"ruff did not return JSON: {error}") from error
    if not isinstance(items, list):
        raise CheckError("ruff JSON output must be a list")
    findings: Counter[tuple[str, str]] = Counter()
    for item in items:
        if not isinstance(item, dict) or item.get("code") != RULE:
            raise CheckError(f"unexpected ruff finding: {item!r}"[:300])
        filename, message = item.get("filename"), item.get("message")
        if not isinstance(filename, str) or not isinstance(message, str):
            raise CheckError("ruff finding lacks filename or message")
        try:
            relative = Path(filename).resolve().relative_to(root).as_posix()
        except ValueError as error:
            raise CheckError(f"ruff reported a file outside the repository: {filename}") from error
        match = IMPORTED_NAME.search(message)
        if match is None:
            raise CheckError(f"cannot read the imported name from: {message}")
        findings[(relative, match.group(1))] += 1
    return findings


def ruff_executable() -> str:
    """Return the pinned Ruff executable named by the environment."""
    value = os.environ.get(RUFF_VARIABLE, "")
    if not value or not Path(value).is_absolute():
        raise CheckError(f"{RUFF_VARIABLE} must name the pinned ruff executable by absolute path")
    return value


def load_baseline(path: Path) -> Counter[tuple[str, str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CheckError(f"cannot read baseline {path}: {error}") from error
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION \
            or data.get("rule") != RULE or not isinstance(data.get("files"), dict):
        raise CheckError(f"baseline {path} does not match schema version {SCHEMA_VERSION}")
    baseline: Counter[tuple[str, str]] = Counter()
    for relative, names in data["files"].items():
        if not isinstance(relative, str) or not isinstance(names, dict):
            raise CheckError(f"baseline entry for {relative!r} must map names to counts")
        for name, count in names.items():
            if not isinstance(name, str) or not isinstance(count, int) or isinstance(count, bool) \
                    or count < 1:
                raise CheckError(f"baseline count for {relative}: {name!r} must be a positive integer")
            baseline[(relative, name)] = count
    return baseline


def render_baseline(entries: Counter[tuple[str, str]]) -> str:
    """Render one line per file so that a shrinking baseline gives small diffs."""
    files: dict[str, dict[str, int]] = {}
    for (relative, name), count in sorted(entries.items()):
        files.setdefault(relative, {})[name] = count
    rows = [f"  {json.dumps(relative)}: {json.dumps(names, sort_keys=True)}"
            for relative, names in sorted(files.items())]
    body = "{\n" + ",\n".join(rows) + "\n }" if rows else "{}"
    return (f'{{\n "schema_version": {SCHEMA_VERSION},\n "rule": "{RULE}",\n'
            f' "files": {body}\n}}\n')


def compare(current: Counter[tuple[str, str]],
            baseline: Counter[tuple[str, str]]) -> tuple[list[str], list[str]]:
    new = [f"{path}: unused import `{name}` is new" for path, name in sorted(current - baseline)]
    stale = [f"{path}: `{name}` is no longer unused; run --update to shrink the baseline"
             for path, name in sorted(baseline - current)]
    return new, stale


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--update", action="store_true",
                        help="drop baseline entries that no longer occur; never adds entries")
    arguments = parser.parse_args(argv)
    try:
        current = ruff_findings(ruff_executable(), ROOT)
        baseline = load_baseline(BASELINE)
        if arguments.update:
            shrunk = current & baseline
            if shrunk != baseline:
                BASELINE.write_text(render_baseline(shrunk), encoding="utf-8")
            baseline = shrunk
        new, stale = compare(current, baseline)
    except (CheckError, OSError) as error:
        print(f"unused imports: FAIL: {error}", file=sys.stderr)
        return 2
    for line in new + stale:
        print(f"unused imports: FAIL: {line}", file=sys.stderr)
    if new or stale:
        return 1
    print(f"unused imports: ok ({sum(baseline.values())} recorded, none new)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
