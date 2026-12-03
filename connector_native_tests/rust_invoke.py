"""Run the Connector Rust workspace and retain structured Cargo test receipts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any

from modsecurity_test_framework.connector_context import (
    ConnectorContext,
    ContextError,
    framework_revision,
)
from modsecurity_connector_ci.lib import active_test_inventory as active


MANIFEST = Path("rust/Cargo.toml")
LOCKFILE = Path("rust/Cargo.lock")
EXECUTION_ID = "rust.workspace"
CASE_ID = "rust.workspace.cargo-tests"
TIMEOUT_SECONDS = 600


class RustReceiptError(ValueError):
    """Cargo output cannot support a trustworthy test receipt."""


class RustInvocationError(ValueError):
    """The selected Rust workspace or its external output paths are invalid."""


def _cargo_result(text: str) -> dict[str, Any]:
    events = []
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            raise RustReceiptError("Cargo emitted an invalid JSON record") from error
        if not isinstance(event, dict):
            raise RustReceiptError("Cargo JSON records must be objects")
        events.append(event)

    builds = [event for event in events if event.get("reason") == "build-finished"]
    if len(builds) != 1 or type(builds[0].get("success")) is not bool:
        raise RustReceiptError("Cargo must emit exactly one build-finished status")

    pending: dict[str, int] = {}
    results = []
    for event in events:
        if event.get("reason") != "test":
            continue
        name, outcome = event.get("name"), event.get("event")
        if (not isinstance(name, str) or not name or not isinstance(outcome, str)
                or outcome not in {"started", "ok", "failed", "ignored"}):
            raise RustReceiptError("Cargo test event has an invalid identity or outcome")
        if outcome == "started":
            pending[name] = pending.get(name, 0) + 1
        elif outcome in {"ok", "failed"}:
            if pending.get(name, 0) == 0:
                raise RustReceiptError("Cargo test terminal event has no matching start")
            pending[name] -= 1
        elif pending.get(name, 0) > 0:
            pending[name] -= 1
        if outcome != "started":
            results.append({"name": name, "status": outcome})

    if any(pending.values()):
        raise RustReceiptError("Cargo test start has no terminal event")
    build_success = builds[0]["success"]
    if not results and build_success:
        raise RustReceiptError("Cargo reported a successful workspace with no test events")
    counts = {
        "started": sum(event.get("reason") == "test" and event.get("event") == "started" for event in events),
        "passed": sum(result["status"] == "ok" for result in results),
        "failed": sum(result["status"] == "failed" for result in results),
        "ignored": sum(result["status"] == "ignored" for result in results),
    }
    return {"build_success": build_success, "counts": counts, "tests": results}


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


def _write_json(path: Path, value: dict[str, Any]) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def _connector_dirty(context: ConnectorContext) -> bool:
    status = subprocess.run(
        ["git", "-C", str(context.connector), "status", "--porcelain", "--untracked-files=normal"],
        check=True,
        capture_output=True,
        text=True,
    )
    return bool(status.stdout.strip())


def _receipt(context: ConnectorContext, run_directory: Path, target: Path,
             manifest_digest: str, lock_digest: str, dirty: bool) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "execution_id": EXECUTION_ID,
        "case_ids": [CASE_ID],
        "connector_root": str(context.connector),
        "connector_revision": context.revision,
        "connector_worktree_dirty": dirty,
        "framework_revision": framework_revision(),
        "profile": context.profile,
        "output_directory": str(run_directory),
        "manifest": MANIFEST.as_posix(),
        "manifest_sha256": manifest_digest,
        "lockfile_sha256": lock_digest,
        "cargo_target_dir": str(target),
        "log": "cargo.log",
        "status": "failed",
        "observed": {},
        "exit_code": None,
    }


def main() -> int:
    try:
        context = ConnectorContext.from_environment()
        manifest = context.connector / MANIFEST
        lockfile = context.connector / LOCKFILE
        for label, path in (("manifest", manifest), ("lockfile", lockfile)):
            if path.is_symlink() or not path.is_file():
                raise RustInvocationError(f"Connector Rust workspace {label} is missing or not a regular file")
        output_root = active.validate_output_root(context.connector, context.output)
        target = _cargo_target_dir(context)
        run_directory = Path(tempfile.mkdtemp(prefix="rust-test-", dir=output_root))
        log = run_directory / "cargo.log"
        receipt = _receipt(
            context,
            run_directory,
            target,
            hashlib.sha256(manifest.read_bytes()).hexdigest(),
            hashlib.sha256(lockfile.read_bytes()).hexdigest(),
            _connector_dirty(context),
        )
        command = ["cargo", "test", "--workspace", "--locked", "--message-format=json",
                   "--manifest-path", str(manifest)]
        environment = dict(os.environ, CARGO_TARGET_DIR=str(target),
                           PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
        with log.open("x", encoding="utf-8") as stream:
            try:
                returncode = active._run_child(command, context.connector, environment, stream,
                                                timeout=TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired as error:
                if getattr(error, "__notes__", ()):
                    raise
                receipt.update(status="timed_out", reason=f"Cargo test exceeded {TIMEOUT_SECONDS} seconds")
                _write_json(run_directory / "summary.json", receipt)
                print(json.dumps(receipt, indent=2, sort_keys=True))
                return 124
            except OSError as error:
                receipt.update(status="setup_failed", reason=f"Cargo could not start: {error}")
                _write_json(run_directory / "summary.json", receipt)
                print(json.dumps(receipt, indent=2, sort_keys=True))
                return 2
        text = log.read_text(encoding="utf-8", errors="replace")
        try:
            observed = _cargo_result(text)
            if returncode == 0 and observed["build_success"] and observed["counts"]["failed"] == 0:
                status = "passed"
                reason = None
            elif not observed["build_success"] and observed["counts"]["started"] == 0:
                status = "setup_failed"
                reason = "Cargo workspace build failed before tests started"
            else:
                status = "failed"
                reason = "Cargo test did not complete successfully"
        except RustReceiptError as error:
            observed = {}
            status = "setup_failed" if returncode else "failed"
            reason = str(error)
        receipt.update(status=status, observed=observed, exit_code=returncode)
        if reason:
            receipt["reason"] = reason
        _write_json(run_directory / "summary.json", receipt)
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return returncode if returncode else (0 if status == "passed" else 2)
    except (ContextError, active.InventoryError, RustInvocationError, OSError,
            subprocess.SubprocessError) as error:
        print(f"RUST_TEST_REJECTED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
