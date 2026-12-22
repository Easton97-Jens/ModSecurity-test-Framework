"""Run the Connector Rust workspace with inventory-bound, real test receipts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

from connector_native_tests import rust_receipts
from modsecurity_test_framework import connector_context, rust_workspace
from modsecurity_test_framework.connector_context import (
    ConnectorContext, ContextError, framework_revision, validate_checkout,
)
from modsecurity_test_framework.rust_workspace import Workspace, WorkspaceError, discover
from modsecurity_connector_ci.lib import active_test_inventory as active


EXECUTION_ID = "rust.workspace"
CASE_ID = "rust.workspace.cargo-tests"
TIMEOUT_SECONDS = 600
NEXTEST_VERSION = "0.9.154"
MAX_STDOUT_BYTES = 64 * 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
RustReceiptError = rust_receipts.RustReceiptError


class RustInvocationError(ValueError):
    """The selected workspace, tool or external output paths are invalid."""


class StageFailure(ValueError):
    """A prerequisite process failed before its output could be admitted."""

    def __init__(self, stage: str, returncode: int):
        super().__init__(f"Rust prerequisite stage {stage} exited with {returncode}")
        self.returncode = returncode


def _cargo_target_dir(context: ConnectorContext) -> Path:
    raw = os.environ.get("CARGO_TARGET_DIR", "")
    path = Path(raw)
    if not raw or not path.is_absolute() or ".." in path.parts or path.name in {"", ".", ".."}:
        raise RustInvocationError("CARGO_TARGET_DIR must be an explicit absolute external directory")
    parent = path.parent.resolve(strict=True)
    active.validate_output_root(context.connector, parent)
    target = parent / path.name
    try:
        observed = target.lstat()
    except FileNotFoundError:
        target.mkdir(mode=0o700)
        observed = target.lstat()
    if (not stat.S_ISDIR(observed.st_mode) or stat.S_ISLNK(observed.st_mode)
            or observed.st_uid != os.geteuid() or observed.st_mode & 0o022):
        raise RustInvocationError("CARGO_TARGET_DIR must be an owned private directory")
    return target


def _open_log(path: Path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    return os.fdopen(descriptor, "w", encoding="utf-8")


def _write_json(path: Path, value: dict[str, Any]) -> None:
    with _open_log(path) as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def _git(root: Path, *arguments: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(root), *arguments])


def _dirty(root: Path) -> bool:
    return bool(_git(root, "status", "--porcelain", "--untracked-files=normal").strip())


def _source_digest(path: Path) -> str:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise RustInvocationError("Rust receipt input must be a regular source file")
    with path.open("rb") as source:
        data = source.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise RustInvocationError("Rust receipt input exceeds the source size bound")
    return hashlib.sha256(data).hexdigest()


def _rust_sources(root: Path) -> str:
    names = _git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
                 "*.rs", "Cargo.toml", "Cargo.lock", "rust-toolchain*", ".cargo/*")
    digest = hashlib.sha256()
    for raw in sorted(set(names.split(b"\0")) - {b""}):
        relative = Path(os.fsdecode(raw))
        if relative.is_absolute() or ".." in relative.parts:
            raise RustInvocationError("Rust source path escapes the selected checkout")
        try:
            value = _source_digest(root / relative)
        except FileNotFoundError:
            value = "missing"
        digest.update(raw + b"\0" + value.encode("ascii") + b"\0")
    return digest.hexdigest()


def _framework_sources(root: Path) -> dict[str, str]:
    modules = (sys.modules[__name__], rust_receipts, connector_context, rust_workspace, active)
    paths = [Path(module.__file__).resolve(strict=True) for module in modules]
    return {path.relative_to(root).as_posix(): _source_digest(path) for path in paths}


def _receipt(context: ConnectorContext, directory: Path, target: Path,
             workspace: Workspace) -> dict[str, Any]:
    return {
        "schema_version": 2, "execution_id": EXECUTION_ID, "case_ids": [CASE_ID],
        "connector_root": str(context.connector), "connector_revision": context.revision,
        "connector_worktree_dirty": _dirty(context.connector),
        "connector_rust_source_sha256": _rust_sources(context.connector),
        "framework_revision": framework_revision(), "framework_worktree_dirty": _dirty(context.tests),
        "framework_source_sha256": _framework_sources(context.tests),
        "profile": context.profile, "output_directory": str(directory),
        "manifest": workspace.manifest.relative_to(context.connector).as_posix(),
        "manifest_sha256": _source_digest(workspace.manifest),
        "lockfile_sha256": _source_digest(workspace.lockfile), "cargo_target_dir": str(target),
        "status": "failed", "observed": {}, "stages": [], "exit_code": None,
    }


class Runner:
    """Reuse Framework supervision and enforce one budget across all stages."""

    def __init__(self, context: ConnectorContext, workspace: Workspace, target: Path,
                 directory: Path, receipt: dict[str, Any]):
        self.context, self.workspace, self.directory, self.receipt = context, workspace, directory, receipt
        self.deadline = time.monotonic() + TIMEOUT_SECONDS
        self.environment = dict(os.environ, CARGO_TARGET_DIR=str(target),
                                NEXTEST_EXPERIMENTAL_LIBTEST_JSON="1", CARGO_TERM_COLOR="never",
                                PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")

    def _validate_binding(self):
        if (validate_checkout() != self.context.connector
                or discover(self.context.connector) != self.workspace
                or framework_revision() != self.receipt["framework_revision"]
                or _rust_sources(self.context.connector) != self.receipt["connector_rust_source_sha256"]
                or _framework_sources(self.context.tests) != self.receipt["framework_source_sha256"]):
            raise RustInvocationError("Rust or Framework sources changed during the invocation")

    def run(self, name: str, command: list[str], *, required: bool = True) -> tuple[int, str]:
        self._validate_binding()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, TIMEOUT_SECONDS)
        stdout, stderr = self.directory / f"{name}.stdout", self.directory / f"{name}.stderr"
        stage = {"name": name, "argv": command, "stdout": stdout.name, "stderr": stderr.name,
                 "exit_code": None, "status": "started"}
        self.receipt["stages"].append(stage)
        with _open_log(stdout) as out, _open_log(stderr) as err:
            try:
                code = active._run_child(command, self.context.connector, self.environment, out,
                                         timeout=remaining, stderr=err)
            except BaseException:
                stage["status"] = "interrupted"
                raise
        stage.update(exit_code=code, status="passed" if code == 0 else "failed")
        self._validate_binding()
        if required and code:
            raise StageFailure(name, code)
        if stdout.stat().st_size > MAX_STDOUT_BYTES:
            raise RustReceiptError("Rust stage stdout exceeds the receipt input bound")
        return code, stdout.read_text(encoding="utf-8")


def _execute(runner: Runner, workspace: Workspace) -> tuple[str, int, str | None]:
    tool = os.environ.get("CARGO_NEXTEST", "cargo-nextest")
    _, version = runner.run("nextest-version", [tool, "--version"])
    first = version.splitlines()[0].split() if version.splitlines() else []
    if len(first) < 2 or first[:2] != ["cargo-nextest", NEXTEST_VERSION]:
        raise RustInvocationError(f"Rust receipts require cargo-nextest {NEXTEST_VERSION}")
    runner.receipt["nextest_version"] = first[1]
    selection = ["--workspace", "--locked", "--manifest-path", str(workspace.manifest)]
    _, metadata = runner.run("cargo-metadata", ["cargo", "metadata", "--format-version", "1",
                                                "--no-deps", "--locked", "--manifest-path",
                                                str(workspace.manifest)])
    packages = rust_receipts.doc_packages(metadata, workspace.manifest.parent)
    _, listed = runner.run("nextest-list", [tool, "nextest", "list", *selection,
                                            "--message-format", "json", "--user-config-file", "none"])
    inventory = rust_receipts.nextest_inventory(listed)
    code, events = runner.run("nextest-run", [tool, "nextest", "run", *selection,
        "--cargo-message-format", "json", "--message-format", "libtest-json-plus",
        "--message-format-version", "0.1", "--user-config-file", "none", "--no-fail-fast",
        "--retries", "0", "--flaky-result", "fail", "--no-tests", "fail",
        "--test-threads", str(os.cpu_count() or 1)], required=False)
    observed = runner.receipt["observed"]
    observed["nextest"] = result = rust_receipts.nextest_result(events, inventory)
    if not result["build_success"]:
        return "setup_failed", code or 2, "Cargo build failed before tests started"
    final_code = code
    observed["doctest_packages"], observed["doctests"] = packages, []
    for index, package in enumerate(packages):
        command = ["cargo", "test", "--doc", "--package", package, "--locked",
                   "--manifest-path", str(workspace.manifest), "--message-format=json", "--"]
        _, listed = runner.run(f"doctest-{index}-list", [*command, "--list", "--format=pretty"])
        inventory = rust_receipts.doctest_inventory(listed)
        code, events = runner.run(f"doctest-{index}-run", [*command, "--format=pretty", "--test-threads=1"],
                                  required=False)
        result = rust_receipts.doctest_result(events, inventory)
        observed["doctests"].append({"package": package, **result})
        final_code = final_code or code
    parts = [observed["nextest"], *observed["doctests"]]
    observed["counts"] = counts = {key: sum(part["counts"][key] for part in parts)
                                   for key in ("listed", "passed", "failed", "ignored", "filtered_out")}
    if final_code or counts["failed"]:
        return "failed", final_code or 2, "Rust tests did not complete successfully"
    if counts["ignored"] or counts["filtered_out"]:
        return "blocked", 2, "Rust workspace contains ignored or filtered-out tests"
    return "passed", 0, None


def main() -> int:
    receipt, directory = None, None
    try:
        context = ConnectorContext.from_environment()
        workspace = discover(context.connector)
        output = active.validate_output_root(context.connector, context.output)
        target = _cargo_target_dir(context)
        directory = Path(tempfile.mkdtemp(prefix="rust-test-", dir=output))
        receipt = _receipt(context, directory, target, workspace)
        status, code, reason = _execute(Runner(context, workspace, target, directory, receipt), workspace)
    except subprocess.TimeoutExpired as error:
        status, code, reason = "timed_out", 124, f"Rust invocation exceeded {TIMEOUT_SECONDS} seconds"
        if receipt is not None and getattr(error, "__notes__", ()):
            receipt["cleanup_errors"] = list(error.__notes__)
    except StageFailure as error:
        status, code, reason = "setup_failed", error.returncode or 2, str(error)
    except (ContextError, active.InventoryError, RustInvocationError, WorkspaceError, RustReceiptError,
            OSError, UnicodeError, subprocess.SubprocessError) as error:
        status, code, reason = "setup_failed", 2, str(error)
    if receipt is None:
        print(f"RUST_TEST_REJECTED: {reason}", file=sys.stderr)
        return code
    receipt.update(status=status, exit_code=code)
    if reason:
        receipt["reason"] = reason
    _write_json(directory / "summary.json", receipt)
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
