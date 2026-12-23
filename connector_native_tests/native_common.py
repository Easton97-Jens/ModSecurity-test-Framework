"""Shared source/artifact, HTTP and lifecycle evidence for native host lanes."""
from __future__ import annotations
import hashlib
import http.client
import os
from pathlib import Path
import re
import stat
import time
import shutil
import signal
import subprocess
import tempfile
from modsecurity_connector_ci.lib import active_test_inventory as active
from connector_native_tests import rust_invoke
from modsecurity_test_framework.connector_context import ConnectorContext, framework_revision, validate_checkout

class NativeLaneError(ValueError):
    '''A native-lane input, binding or observed outcome is invalid.'''



def _artifact(path: Path) -> dict[str, str]:
    if not path.is_absolute() or path.is_symlink():
        raise NativeLaneError("artifact must be an explicit regular absolute file")
    observed = path.lstat()
    if not stat.S_ISREG(observed.st_mode) or observed.st_mode & 0o022:
        raise NativeLaneError("artifact is not a protected regular file")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return {"path": str(path), "sha256": digest.hexdigest()}



def _framework_sources(root: Path) -> str:
    names = rust_invoke._git(
        root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
        "connector_native_tests", "modsecurity_test_framework",
        "connector_suite/modsecurity_connector_ci/runtime/common",
        "connector_suite/modsecurity_connector_ci/lib",
    )
    digest = hashlib.sha256()
    for raw in sorted(set(names.split(b"\0")) - {b""}):
        if not raw.endswith(b".py"):
            continue
        path = root / os.fsdecode(raw)
        digest.update(raw + b"\0" + rust_invoke._source_digest(path).encode() + b"\0")
    return digest.hexdigest()



def _binding(context: ConnectorContext) -> dict:
    if validate_checkout() != context.connector:
        raise NativeLaneError("Connector checkout changed")
    return {
        "connector_revision": context.revision,
        "connector_worktree_dirty": rust_invoke._dirty(context.connector),
        "connector_rust_source_sha256": rust_invoke._rust_sources(context.connector),
        "framework_revision": framework_revision(),
        "framework_worktree_dirty": rust_invoke._dirty(context.tests),
        "framework_source_sha256": _framework_sources(context.tests),
    }



def _private_file(path: Path, text: str) -> None:
    with rust_invoke._open_log(path) as output:
        output.write(text)



def _workers(master: int) -> list[dict]:
    children = Path(f"/proc/{master}/task/{master}/children").read_text().split()
    results = []
    for value in children:
        pid = int(value)
        fields = {}
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(("Uid:", "Gid:")):
                fields[line.split(":")[0]] = [int(item) for item in line.split()[1:]]
        if os.getpgid(pid) != master:
            raise NativeLaneError("native host child escaped its owned process group")
        results.append({"pid": pid, **fields})
    return results



def _request(port: int, path: str = "/allow", *, headers=None, body=None,
             method="GET", split=False, connection=None) -> dict:
    client = connection or http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    owned = connection is None
    headers = {"Host": "example.test", **(headers or {})}
    try:
        if split:
            client.putrequest(method, path, skip_host=True)
            for name, value in headers.items():
                client.putheader(name, value)
            client.putheader("Content-Length", str(len(body)))
            client.endheaders()
            midpoint = len(body) // 2
            client.send(body[:midpoint])
            time.sleep(0.03)
            client.send(body[midpoint:])
        else:
            client.request(method, path, body=body, headers=headers)
        response = client.getresponse()
        expected_length = response.length
        truncated = False
        try:
            payload = response.read(64 * 1024 + 1)
        except http.client.IncompleteRead as error:
            payload, truncated = error.partial, True
        # A bounded HTTPResponse.read(amt) can return early EOF without
        # IncompleteRead. Preserve the parser's pre-read expected length.
        if expected_length is not None and len(payload) < expected_length:
            truncated = True
        if len(payload) > 64 * 1024:
            raise NativeLaneError("native response exceeds the fixture bound")
        return {"status": response.status, "body": payload, "truncated": truncated,
                "location": response.getheader("Location"),
                "content_length": response.getheader("Content-Length")}
    finally:
        if owned:
            client.close()



def _validate_events(rows: list[dict], run_id: str, worker_pids: set[int], *,
                     connector="nginx", integration_mode="native-nginx-http-module",
                     id_prefix="ngx") -> dict[str, list[dict]]:
    # Reuse the existing Common event projection; this is a same-host evidence
    # consistency check, with file permissions providing the trust boundary.
    from modsecurity_test_framework.event_integrity import event_integrity_hash

    groups: dict[str, list[dict]] = {}
    prior_hashes: dict[int, set[int]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("run_id") != run_id or \
                row.get("connector") != connector or \
                row.get("integration_mode") != integration_mode:
            raise NativeLaneError("event provenance differs from the native invocation")
        identity = row.get("transaction_id", "")
        match = re.fullmatch(rf"{re.escape(id_prefix)}-([1-9][0-9]*)-([1-9][0-9]*)", identity) if isinstance(identity, str) else None
        if match is None or int(match[1]) not in worker_pids:
            raise NativeLaneError("event transaction is not owned by an observed worker")
        pid = int(match[1])
        sequence, previous, observed_hash = (row.get(key) for key in (
            "sequence", "previous_event_hash", "event_hash"))
        if any(type(value) is not int or not 0 <= value < 2 ** 64
               for value in (sequence, previous, observed_hash)) or observed_hash == 0:
            raise NativeLaneError("event has invalid integrity counters")
        known = prior_hashes.setdefault(pid, {0})
        if previous not in known or observed_hash in known:
            raise NativeLaneError("event chain has a missing predecessor or replay")
        try:
            expected_hash = event_integrity_hash(row, previous)
        except (RuntimeError, ValueError, TypeError, KeyError) as error:
            raise NativeLaneError("event has an invalid Common projection") from error
        if observed_hash != expected_hash:
            raise NativeLaneError("event does not match its Common integrity hash")
        events = groups.setdefault(identity, [])
        if sequence != len(events) + 1 or \
                (events and events[-1].get("event") == "transaction_cleanup"):
            raise NativeLaneError("event transaction sequence is incomplete or already cleaned")
        events.append(row)
        known.add(observed_hash)
    if not groups:
        raise NativeLaneError("native event evidence is empty")
    for events in groups.values():
        cleanup = events[-1]
        if cleanup.get("event") != "transaction_cleanup" or cleanup.get("phase") != "logging" or \
                cleanup.get("status") != "ok" or cleanup.get("cleanup_reason") != "normal":
            raise NativeLaneError("native transaction did not finish logging and cleanup")
        if not any(row.get("event") == "engine_decision" for row in events):
            phases = [row.get("phase") for row in events[:-1]]
            if phases != ["request_headers", "request_body", "response_headers", "response_body"] or \
                    cleanup.get("eos_seen") is not True:
                raise NativeLaneError("allowed transaction lacks ordered phases or response EOS")
    return groups



class NativeLane:
    """Bounded shared lifecycle; host subclasses own their actual fixtures."""
    def __init__(self, args, *, profile, prefix, stop_signal):
        self.context = ConnectorContext.from_environment()
        if self.context.profile != profile:
            raise NativeLaneError("CONNECTOR_TEST_PROFILE must select the selected native host lane")
        active.validate_output_root(self.context.connector, self.context.output)
        self.directory = Path(tempfile.mkdtemp(prefix=prefix, dir=self.context.output))
        (self.directory / "logs").mkdir(mode=0o700)
        self.binding = _binding(self.context)
        self.receipt = {"schema_version": 1, "profile": profile,
                        "source_binding": self.binding, "status": "NOT_RUN",
                        "checks": [], "stages": [], "cleanup": {}, "artifacts": {}}
        self.args = args
        self.stop_signal = stop_signal
        self.environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1",
                                PYTHONSAFEPATH="1", CARGO_TERM_COLOR="never")
        self.environment.pop("LD_PRELOAD", None)
        self.environment.pop("LD_LIBRARY_PATH", None)
        self.worker_root = None
        self.process = None
        self.inputs: dict[Path, str] = {}
        self.deadline = time.monotonic() + 600


    def bindings(self):
        if _binding(self.context) != self.binding:
            raise NativeLaneError("selected sources changed during native invocation")


    def stage(self, name, command, timeout=60):
        self.bindings()
        stage = {"name": name, "argv": command, "exit_code": None}
        self.receipt["stages"].append(stage)
        remaining = min(timeout, self.deadline - time.monotonic())
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        with rust_invoke._open_log(self.directory / f"{name}.stdout") as out:
            with rust_invoke._open_log(self.directory / f"{name}.stderr") as err:
                code = active._run_child(command, self.context.connector, self.environment,
                                         out, timeout=remaining, stderr=err)
        stage["exit_code"] = code
        self.bindings()
        if code:
            raise NativeLaneError(f"{name} exited with {code}")
        return code


    def check(self, name, result, *, status=200, body=None, truncated=False, location=None):
        observed = {key: value for key, value in result.items() if key != "body"}
        observed["body_length"] = len(result["body"])
        passed = result["status"] == status and result["truncated"] == truncated
        if body is not None:
            passed &= result["body"] == body
        if location is not None:
            passed &= result["location"] == location
        self.receipt["checks"].append({"name": name, "status": "PASS" if passed else "FAIL",
                                       "observed": observed})
        if not passed:
            raise NativeLaneError(f"native case failed: {name}")


    def cleanup(self):
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    os.killpg(self.process.pid, self.stop_signal)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    active._terminate_process_group(self.process)
            elif active._process_group_exists(self.process.pid):
                active._terminate_process_group(self.process)
            self.receipt["cleanup"]["master_exit_code"] = self.process.returncode
            self.receipt["cleanup"]["process_group_gone"] = not active._process_group_exists(self.process.pid)
            if not self.receipt["cleanup"]["process_group_gone"]:
                raise NativeLaneError("task-owned native host process group survived cleanup")
        if self.worker_root is not None:
            shutil.rmtree(self.worker_root)
            self.receipt["cleanup"]["worker_projection_removed"] = not self.worker_root.exists()



def _loaded_artifacts(pid: int, artifacts: dict, *, names=("module", "libmodsecurity")) -> dict:
    """Check actual master mappings; ldd alone is not live-process evidence."""
    with Path(f"/proc/{pid}/maps").open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise NativeLaneError("native master maps exceed the evidence bound")
    paths = set()
    for line in raw.decode().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and fields[5].startswith("/"):
            paths.add(fields[5])
    observed = {}
    for name in names:
        record = artifacts[name]
        expected = Path(record["path"]).resolve(strict=True)
        if str(expected) not in paths or _artifact(expected)["sha256"] != record["sha256"]:
            raise NativeLaneError("actual host mappings differ from selected native artifacts")
        observed[name] = dict(record)
    return {"master_pid": pid, "mapped_artifacts": observed}
