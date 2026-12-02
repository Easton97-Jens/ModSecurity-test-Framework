#!/usr/bin/env python3
"""Check generated matrices in a private checkout without publishing reports."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


MATRIX_REPORTS = (
    *(f"reports/testing/generated/coverage/{name}.generated.md" for name in (
        "case-matrix", "connector-gap-summary", "coverage-summary", "phase-coverage", "xfail-summary",
    )),
    *(f"reports/testing/generated/runtime/{name}.generated.md" for name in (
        "apache-runtime-results", "haproxy-runtime-results", "nginx-runtime-results", "runtime-matrix",
    )),
    "reports/testing/test-coverage-overview.md",
)
MATRIX_PATHS = (
    "reports/testing/generated/coverage",
    "reports/testing/generated/runtime",
    "reports/testing/test-coverage-overview.md",
)
INPUT_REPORT_PATHS = ("reports/testing", "docs/testing", "TEST-COVERAGE-SUMMARY.md")
MAKE_ENVIRONMENT = ("MAKEFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MFLAGS", "MAKELEVEL")
GIT_LOCATION_ENVIRONMENT = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
GIT_IGNORE_SUBMODULES = "--ignore-submodules=all"


def command_environment() -> dict[str, str]:
    environment = dict(os.environ)
    for name in (*MAKE_ENVIRONMENT, *GIT_LOCATION_ENVIRONMENT):
        environment.pop(name, None)
    return environment


def git(root: Path, *arguments: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), *arguments], env=command_environment(),
        check=True, capture_output=True,
    ).stdout


def checkout_revision(root: Path) -> str:
    location, revision = git(root, "rev-parse", "--show-toplevel", "HEAD").decode().splitlines()
    if Path(location).resolve() != root:
        raise ValueError(f"expected an independent Git checkout: {root}")
    return revision


def report_snapshot(root: Path, paths: tuple[str, ...]) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for relative in paths:
        selected = root / relative
        entries = (selected, *selected.rglob("*")) if selected.is_dir() and not selected.is_symlink() else (selected,)
        for path in entries:
            name = path.relative_to(root).as_posix()
            if path.is_symlink():
                snapshot[name] = "symlink:" + os.readlink(path)
            elif path.is_file():
                snapshot[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            elif path.is_dir():
                snapshot[name] = "directory"
    return snapshot


def input_snapshot(root: Path) -> tuple[bytes, bytes, bytes, dict[str, str]]:
    return (
        git(root, "rev-parse", "HEAD"),
        git(root, "diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD", GIT_IGNORE_SUBMODULES),
        git(root, "status", "--porcelain=v1", "--untracked-files=all", GIT_IGNORE_SUBMODULES),
        report_snapshot(root, INPUT_REPORT_PATHS),
    )


def matrix_snapshot(root: Path) -> dict[str, str]:
    snapshot = report_snapshot(root, MATRIX_PATHS)
    for name in MATRIX_REPORTS:
        if name not in snapshot or not re.fullmatch(r"[a-f0-9]{64}", snapshot[name]):
            raise ValueError(f"missing generated matrix output: {name}")
    if any(value.startswith("symlink:") for value in snapshot.values()):
        raise ValueError("generated matrix output contains a symlink")
    return snapshot


def check_matrix(connector: Path, revision: str, framework: Path, temporary_root: Path) -> None:
    if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", revision) or checkout_revision(connector) != revision:
        raise ValueError("connector revision does not match the selected checkout")
    framework_revision = checkout_revision(framework)
    if git(connector, "status", "--porcelain=v1", "--untracked-files=all", GIT_IGNORE_SUBMODULES):
        raise ValueError("connector checkout has local changes; commit the intended matrix inputs first")
    if not temporary_root.is_dir() or any(temporary_root.is_relative_to(root) for root in (connector, framework)):
        raise ValueError("temp root must be outside both source checkouts and already exist")

    before = {root: input_snapshot(root) for root in (connector, framework)}
    try:
        with tempfile.TemporaryDirectory(prefix="connector-matrix-", dir=temporary_root) as temporary:
            work = Path(temporary)
            private = work / "connector"
            subprocess.run(
                ["git", "clone", "--quiet", "--shared", "--no-checkout", "--no-hardlinks", "--", str(connector), str(private)],
                env=command_environment(), check=True,
            )
            git(private, "checkout", "--quiet", "--detach", revision)
            if checkout_revision(private) != revision:
                raise ValueError("private matrix checkout has the wrong revision")
            build = work / "build"
            temporary_build = build / "tmp"
            temporary_build.mkdir(parents=True)
            environment = command_environment()
            environment.update({
                "CONNECTOR_ROOT": str(private), "CONNECTOR_REVISION": revision,
                "FRAMEWORK_ROOT": str(framework), "TEST_ROOT": str(framework),
                "FRAMEWORK_REVISION": framework_revision, "OUTPUT_ROOT": str(private),
                "PYTHONPATH": f"{framework}:{framework / 'connector_suite'}",
                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": str(work / "pycache"),
                "RUNNER_TEMP": str(work), "VERIFIED_RUN_ROOT": str(work / "run"),
                # Both renders belong to one static check, even across clock ticks.
                "VERIFIED_RUN_ID": f"matrix-check-{revision[:12]}-{work.name}",
                "BUILD_ROOT": str(build), "TMP_ROOT": str(temporary_build),
                "TMPDIR": str(temporary_build), "MRTS_BUILD_ROOT": str(build / "mrts"),
                "LOG_ROOT": str(build / "logs"),
            })
            make = [
                "/usr/bin/make", "--no-print-directory", "-C", str(private),
                f"PYTHON={sys.executable}", "PYTHON_ENV_AUTO=0", "SECURITY_TOOLS_AUTO=0",
                f"FRAMEWORK_ROOT={framework}", f"TEST_ROOT={framework}",
                f"CONNECTOR_ROOT={private}", f"CONNECTOR_REVISION={revision}",
                "SKIP_ROOT_SUMMARY=1",
            ]
            subprocess.run([*make, "generate-test-matrix"], env=environment, check=True)
            first = matrix_snapshot(private)
            subprocess.run([*make, "check-test-matrix"], env=environment, check=True)
            if first != matrix_snapshot(private):
                raise ValueError("generated matrix output changed during check-test-matrix")
    finally:
        for root, snapshot in before.items():
            if snapshot != input_snapshot(root):
                raise ValueError(f"input checkout changed during matrix verification: {root}")
    print("isolated-test-matrix: PASS (generation, freshness, stable outputs, unchanged source checkouts)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connector-root", required=True, type=Path)
    parser.add_argument("--connector-revision", required=True)
    parser.add_argument("--framework-root", required=True, type=Path)
    parser.add_argument("--temp-root", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        check_matrix(args.connector_root.resolve(), args.connector_revision,
                     args.framework_root.resolve(), args.temp_root.resolve())
    except subprocess.CalledProcessError as error:
        print(f"isolated-test-matrix: FAIL: command exited {error.returncode}", file=sys.stderr)
        return error.returncode if error.returncode > 0 else 1
    except (OSError, ValueError) as error:
        print(f"isolated-test-matrix: FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
