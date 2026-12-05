#!/usr/bin/env python3
"""Bind the root coverage summary to the case sources it was generated from.

``TEST-COVERAGE-SUMMARY.md`` and its German companion each carry one
machine-readable stamp and one visible freshness line:

    <!-- coverage-summary revision=<sha> cases-tree=<sha> generated=<YYYY-MM-DD> status=<current|stale> -->

``status=current`` is accepted only while ``cases-tree`` equals the tree ID of
``tests/cases`` at the checked-out ``HEAD``. Any case change therefore forces a
regeneration (``make generate-test-matrix``) or ``--mark-stale``, which rewrites
only the stamp and the freshness line and keeps every generated number. Tree IDs
of ``HEAD`` exist in shallow CI checkouts, so no history is read by ``--check``.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CASES_DIRECTORY = "tests/cases"
SUMMARIES = ("TEST-COVERAGE-SUMMARY.md", "TEST-COVERAGE-SUMMARY.de.md")
GERMAN_SUFFIX = ".de.md"
STAMP = re.compile(
    r"<!-- coverage-summary revision=(?P<revision>[0-9a-f]{40})"
    r" cases-tree=(?P<tree>[0-9a-f]{40})"
    r" generated=(?P<generated>\d{4}-\d{2}-\d{2})"
    r" status=(?P<status>current|stale) -->"
)
FRESHNESS_LINE = re.compile(r"^> (?:Freshness|Aktualität): .*$", re.MULTILINE)
VISIBLE_STATUS = {
    ("current", False): "**current**",
    ("stale", False): "**stale**",
    ("current", True): "**aktuell**",
    ("stale", True): "**veraltet**",
}


def git(root: Path, *arguments: str) -> str:
    result = subprocess.run(["git", "-C", str(root), *arguments],
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def head_cases_tree(root: Path) -> str:
    value = git(root, "rev-parse", "--verify", f"HEAD:{CASES_DIRECTORY}")
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError(f"unexpected tree ID for {CASES_DIRECTORY}: {value!r}")
    return value


def render_stamp(revision: str, tree: str, generated: str, status: str) -> str:
    return (f"<!-- coverage-summary revision={revision} cases-tree={tree}"
            f" generated={generated} status={status} -->")


def freshness_line(revision: str, generated: str, status: str, german: bool) -> str:
    word = VISIBLE_STATUS[(status, german)]
    short = revision[:12]
    if german:
        tail = ("; die Fälle haben sich seitdem geändert. Neu erzeugen mit `make generate-test-matrix`."
                if status == "stale" else ".")
        return f"> Aktualität: {word} – erzeugt am {generated} aus Framework-Commit `{short}`{tail}"
    tail = ("; cases changed since. Regenerate with `make generate-test-matrix`."
            if status == "stale" else ".")
    return f"> Freshness: {word} – generated {generated} from Framework commit `{short}`{tail}"


def apply_stamp(text: str, stamp: str, line: str) -> str:
    """Replace the stamp and freshness line, or insert them after the banner."""
    text = STAMP.sub("", text)
    text = FRESHNESS_LINE.sub("", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    lines = text.split("\n")
    index = next((position + 1 for position, value in enumerate(lines)
                  if value.startswith(("Generated file", "Generierte Datei"))), 0)
    lines[index:index] = ["", stamp, "", line]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines))


def stamp_summary(root: Path, relative: str, revision: str, tree: str, generated: str,
                  status: str) -> None:
    path = root / relative
    german = relative.endswith(GERMAN_SUFFIX)
    text = path.read_text(encoding="utf-8")
    updated = apply_stamp(text, render_stamp(revision, tree, generated, status),
                          freshness_line(revision, generated, status, german))
    path.write_text(updated, encoding="utf-8")


def stamp_generated(root: Path) -> None:
    """Stamp the regenerated English summary current and its companion stale.

    The date is the commit date of ``HEAD`` so that regenerating one revision
    twice yields identical files.
    """
    revision, generated = git(root, "log", "-1", "--format=%H %cs", "HEAD").split()
    stamp_summary(root, SUMMARIES[0], revision, head_cases_tree(root), generated, "current")
    mark_stale(root, SUMMARIES[1:])


def mark_stale(root: Path, summaries: tuple[str, ...] = SUMMARIES) -> None:
    """Keep each summary's numbers and record when and from where they came."""
    for relative in summaries:
        text = (root / relative).read_text(encoding="utf-8")
        match = STAMP.search(text)
        if match:
            revision, tree, generated = match["revision"], match["tree"], match["generated"]
        else:
            history = git(root, "log", "-1", "--format=%H %cs", "--", relative).split()
            if len(history) != 2:
                raise ValueError(f"{relative} has no commit to take its generation revision from")
            revision, generated = history
            tree = git(root, "rev-parse", "--verify", f"{revision}:{CASES_DIRECTORY}")
        stamp_summary(root, relative, revision, tree, generated, "stale")


def check(root: Path) -> list[str]:
    errors = []
    for relative in SUMMARIES:
        text = (root / relative).read_text(encoding="utf-8")
        matches = list(STAMP.finditer(text))
        if len(matches) != 1:
            errors.append(f"{relative}: expected exactly one coverage-summary stamp, "
                          f"found {len(matches)}")
            continue
        match = matches[0]
        word = VISIBLE_STATUS[(match["status"], relative.endswith(GERMAN_SUFFIX))]
        if word not in text:
            errors.append(f"{relative}: stamp status={match['status']} without the visible {word}")
        if match["status"] == "current" and match["tree"] != head_cases_tree(root):
            errors.append(
                f"{relative}: status=current but {CASES_DIRECTORY}/ changed after revision "
                f"{match['revision']}; run make generate-test-matrix or --mark-stale")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--mark-stale", action="store_true",
                        help="rewrite only the stamps and freshness lines as stale")
    arguments = parser.parse_args(argv)
    root = arguments.repo_root.resolve()
    try:
        if arguments.mark_stale:
            mark_stale(root)
        errors = check(root)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"coverage summary freshness: FAIL: {error}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"coverage summary freshness: FAIL: {error}", file=sys.stderr)
    if errors:
        return 1
    print("coverage summary freshness: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
