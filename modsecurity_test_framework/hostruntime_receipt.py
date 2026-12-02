"""Bounded observations for a real No-CRS host process lifecycle.

The producer observes live processes, parses the real host configuration and
connects to its listener. Completion requires an actual successful case result
and absence of the same process identities after the harness has reaped them.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from typing import Any, Mapping

from modsecurity_connector_ci.lib.runtime_path_utils import (
    prepare_verified_runtime_artifact_root, runtime_artifact_path, open_runtime_artifact_parent,
    require_regular_runtime_artifact,
    write_runtime_artifact_text_atomic,
)

SCHEMA = "no-crs-hostruntime-receipt-v1"
MAXIMUM = 64 * 1024
PROC_ROOT = Path("/proc")
SHA256 = re.compile(r"[0-9a-f]{64}")
IDENTITY = ("connector", "run_id", "connector_commit", "framework_commit", "integration_mode")
DIMENSIONS = ("host_process_verified", "config_loaded", "readiness_verified",
              "real_interaction", "result_verified", "cleanup_verified")
FIELDS = {"schema_version", *IDENTITY, "case_id", "processes", "config_sha256",
          "binary_sha256", "config_check_stdout_sha256", "config_check_stderr_sha256",
          "listen_port", "config_path", "configuration_artifacts", "result_path", "result_sha256", "expected_status", "observed_status", *DIMENSIONS}
MODES = {"native-htx-filter", "spoe-spop-agent"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encoded(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def token(value: Any, label: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0," + str(maximum - 1) + r"}", value) is None:
        raise ValueError(f"invalid hostruntime {label}")
    return value


def identity_from_environment(mode: str) -> dict[str, str]:
    values = {"connector": "haproxy", "run_id": os.environ.get("NO_CRS_RUN_ID", ""),
              "connector_commit": os.environ.get("CONNECTOR_REVISION", ""),
              "framework_commit": subprocess.check_output(
                  ["git", "-C", os.environ["FRAMEWORK_ROOT"], "rev-parse", "HEAD"], text=True).strip(),
              "integration_mode": mode}
    for key, value in values.items():
        token(value, key)
    for key in ("connector_commit", "framework_commit"):
        if re.fullmatch(r"[0-9a-f]{40}", values[key]) is None:
            raise ValueError(f"invalid hostruntime {key}")
    if mode not in MODES:
        raise ValueError("unsupported hostruntime integration mode")
    return values


def artifact(root: Path, raw: str, maximum: int = MAXIMUM) -> bytes:
    target = runtime_artifact_path(root, Path(raw), "hostruntime input", must_exist=True)
    parent = open_runtime_artifact_parent(target)
    descriptor = -1
    try:
        descriptor = os.open(target.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        require_regular_runtime_artifact(descriptor, "hostruntime input")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError("hostruntime input exceeds size limit")
        return raw
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(parent)


def write(root: Path, raw: str, value: Any) -> None:
    write_runtime_artifact_text_atomic(root, Path(raw), encoded(value).decode() + "\n", "hostruntime output")


def process(pid: int) -> dict[str, Any]:
    if pid <= 1:
        raise ValueError("invalid hostruntime PID")
    proc = PROC_ROOT / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    if fields[0] == "Z":
        raise ValueError("hostruntime process is not live")
    return {"pid": pid, "start_time": int(fields[19]),
            "executable_sha256": digest((proc / "exe").read_bytes())}


def process_alive(record: Mapping[str, Any]) -> bool:
    try:
        fields = (PROC_ROOT / str(record["pid"]) / "stat").read_text().rsplit(")", 1)[1].split()
    except FileNotFoundError:
        return False
    return int(fields[19]) == record["start_time"]


def listener_owned(pid: int, port: int) -> bool:
    """Require the selected host to own the loopback listening socket."""
    sockets = set()
    for entry in (PROC_ROOT / str(pid) / "fd").iterdir():
        try:
            target = os.readlink(entry)
        except FileNotFoundError:
            continue
        match = re.fullmatch(r"socket:\[(\d+)\]", target, flags=re.ASCII)
        if match:
            sockets.add(match.group(1))
    for table in ("tcp", "tcp6"):
        for line in (Path("/proc/net") / table).read_text().splitlines()[1:]:
            fields = line.split()
            address, encoded_port = fields[1].split(":")
            if (fields[3] == "0A" and int(encoded_port, 16) == port and fields[9] in sockets
                    and address in {"0100007F", "00000000", "00000000000000000000000000000000",
                                    "00000000000000000000000001000000"}):
                return True
    return False


def begin(args: argparse.Namespace) -> None:
    root = prepare_verified_runtime_artifact_root(args.runtime_root)
    identity = identity_from_environment(args.integration_mode)
    config = runtime_artifact_path(root, Path(args.config), "hostruntime config", must_exist=True)
    binary = Path(args.binary).resolve(strict=True)
    expected_processes = 3 if args.integration_mode == "spoe-spop-agent" else 2
    if len(args.pid) != expected_processes:
        raise ValueError("hostruntime profile process observation is incomplete")
    configuration_artifacts = {str(Path(raw).relative_to(root)): digest(artifact(root, raw))
                               for raw in args.config_artifact}
    if not 1 <= len(configuration_artifacts) <= 4:
        raise ValueError("hostruntime profile configuration observation is incomplete")
    records = [process(pid) for pid in args.pid]
    if len({record["pid"] for record in records}) != len(records):
        raise ValueError("duplicate hostruntime PID")
    binary_sha = digest(binary.read_bytes())
    if records[0]["executable_sha256"] != binary_sha:
        raise ValueError("hostruntime process executable does not match host binary")
    command = (PROC_ROOT / str(records[0]["pid"]) / "cmdline").read_bytes().split(b"\0")
    if [b"-f", os.fsencode(config)] not in [command[i:i + 2] for i in range(len(command) - 1)]:
        raise ValueError("hostruntime process does not load selected configuration")
    checked = subprocess.run([str(binary), "-c", "-f", str(config)],
                             capture_output=True, timeout=30, check=False)
    if checked.returncode != 0:
        raise ValueError("hostruntime configuration check failed")
    if not 1024 <= args.port <= 65535:
        raise ValueError("invalid hostruntime listener port")
    if not listener_owned(args.pid[0], args.port):
        raise ValueError("hostruntime listener does not belong to selected host process")
    connection = socket.create_connection(("127.0.0.1", args.port), timeout=5)
    connection.close()
    if any(not process_alive(record) for record in records):
        raise ValueError("hostruntime process ended during readiness observation")
    state = {"schema_version": SCHEMA, **identity, "case_id": token(args.case_id, "case ID"),
             "processes": records, "configuration_artifacts": configuration_artifacts,
             "config_path": str(config.relative_to(root)), "config_sha256": digest(artifact(root, str(config))),
             "binary_sha256": binary_sha, "config_check_stdout_sha256": digest(checked.stdout),
             "config_check_stderr_sha256": digest(checked.stderr), "listen_port": args.port}
    state_path = runtime_artifact_path(root, Path(args.state), "hostruntime state", must_exist=False)
    if state_path.exists():
        raise ValueError("hostruntime state must be fresh")
    write(root, args.state, state)


def _validate_identity(receipt: Mapping[str, Any], identity: Mapping[str, Any]) -> None:
    for key in IDENTITY:
        token(receipt[key], key)
        if receipt[key] != identity.get(key):
            raise ValueError(f"hostruntime receipt {key} mismatch")
    if receipt["connector"] != "haproxy" or receipt["integration_mode"] not in MODES:
        raise ValueError("unsupported hostruntime receipt producer")
    token(receipt["case_id"], "case ID")
    for key in ("connector_commit", "framework_commit"):
        if re.fullmatch(r"[0-9a-f]{40}", receipt[key]) is None:
            raise ValueError(f"invalid hostruntime {key}")


def _artifact_reference_valid(reference: Any) -> bool:
    return (isinstance(reference, str) and bool(reference) and len(reference) <= 1024
            and not Path(reference).is_absolute()
            and all(part not in {"", ".", ".."} for part in reference.split("/")))


def _digest_valid(value: Any) -> bool:
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def _validate_artifacts(receipt: Mapping[str, Any]) -> None:
    for key in ("config_path", "result_path"):
        if not _artifact_reference_valid(receipt[key]):
            raise ValueError("invalid hostruntime artifact reference")
    for key in ("config_sha256", "binary_sha256", "result_sha256", "config_check_stdout_sha256", "config_check_stderr_sha256"):
        if not _digest_valid(receipt[key]):
            raise ValueError("invalid hostruntime artifact digest")
    configuration = receipt["configuration_artifacts"]
    if not isinstance(configuration, dict) or not 1 <= len(configuration) <= 4:
        raise ValueError("invalid hostruntime configuration artifacts")
    for reference, observed_digest in configuration.items():
        if not _artifact_reference_valid(reference) or not _digest_valid(observed_digest):
            raise ValueError("invalid hostruntime configuration artifact identity")


def _validate_processes(receipt: Mapping[str, Any]) -> None:
    processes = receipt["processes"]
    expected_processes = 3 if receipt["integration_mode"] == "spoe-spop-agent" else 2
    if not isinstance(processes, list) or len(processes) != expected_processes:
        raise ValueError("invalid hostruntime process observations")
    for record in processes:
        if (not isinstance(record, dict) or set(record) != {"pid", "start_time", "executable_sha256"}
                or type(record["pid"]) is not int or record["pid"] <= 1
                or type(record["start_time"]) is not int or record["start_time"] <= 0
                or not _digest_valid(record["executable_sha256"])):
            raise ValueError("invalid hostruntime process identity")
    if (len({record["pid"] for record in processes}) != len(processes)
            or processes[0]["executable_sha256"] != receipt["binary_sha256"]):
        raise ValueError("conflicting hostruntime process identity")


def _validate_result(receipt: Mapping[str, Any]) -> None:
    if type(receipt["listen_port"]) is not int or not 1024 <= receipt["listen_port"] <= 65535:
        raise ValueError("invalid hostruntime listener port")
    if (type(receipt["expected_status"]) is not int or not 100 <= receipt["expected_status"] <= 599
            or type(receipt["observed_status"]) is not int
            or receipt["observed_status"] != receipt["expected_status"]):
        raise ValueError("hostruntime result status mismatch")
    if any(receipt[key] is not True for key in DIMENSIONS):
        raise ValueError("hostruntime receipt has incomplete observations")


def validate(receipt: Any, identity: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(receipt, dict) or set(receipt) != FIELDS or receipt.get("schema_version") != SCHEMA:
        raise ValueError("invalid hostruntime receipt fields")
    _validate_identity(receipt, identity)
    _validate_artifacts(receipt)
    _validate_processes(receipt)
    _validate_result(receipt)
    return receipt


def admit(receipt: Any, root: Path, identity: Mapping[str, Any]) -> dict[str, Any]:
    """Check producer artifacts while they still exist in the private raw run."""
    validate(receipt, identity)
    for label in ("config", "result"):
        raw = artifact(root, str(root / receipt[f"{label}_path"]))
        if digest(raw) != receipt[f"{label}_sha256"]:
            raise ValueError(f"hostruntime {label} artifact digest mismatch")
    for reference, observed_digest in receipt["configuration_artifacts"].items():
        if digest(artifact(root, str(root / reference))) != observed_digest:
            raise ValueError("hostruntime configuration artifact digest mismatch")
    return receipt


def finish(args: argparse.Namespace) -> None:
    root = prepare_verified_runtime_artifact_root(args.runtime_root)
    state = json.loads(artifact(root, args.state))
    identity = identity_from_environment(args.integration_mode)
    if any(state.get(key) != value for key, value in identity.items()):
        raise ValueError("hostruntime state belongs to another invocation")
    if any(process_alive(record) for record in state["processes"]):
        raise ValueError("hostruntime process remains after cleanup")
    raw_result = artifact(root, args.result)
    result = json.loads(raw_result)
    observed = result.get("actual_status", result.get("status"))
    if (type(observed) is not int or observed != args.expected_status
            or ("actual_status" in result and result.get("status") != "pass")):
        raise ValueError("hostruntime successful client result is missing")
    if "actual_status" in result:
        if (result.get("run_id") != identity["run_id"]
                or result.get("source_revision") != identity["connector_commit"]
                or (result.get("case") or result.get("name")) != state["case_id"]):
            raise ValueError("hostruntime client result belongs to another invocation")
    receipt = {**state, "result_path": str(Path(args.result).relative_to(root)), "result_sha256": digest(raw_result), "expected_status": args.expected_status,
               "observed_status": observed, **dict.fromkeys(DIMENSIONS, True)}
    validate(receipt, identity)
    target = runtime_artifact_path(root, Path(args.output), "hostruntime receipt", must_exist=False)
    if target.exists():
        raise ValueError("hostruntime receipt must be fresh")
    write(root, args.output, receipt)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("begin")
    end = sub.add_parser("finish")
    for selected in (start, end):
        selected.add_argument("--runtime-root", required=True)
        selected.add_argument("--state", required=True)
        selected.add_argument("--integration-mode", required=True, choices=sorted(MODES))
    start.add_argument("--config", required=True)
    start.add_argument("--binary", required=True)
    start.add_argument("--config-artifact", action="append", required=True)
    start.add_argument("--pid", type=int, action="append", required=True)
    start.add_argument("--port", type=int, required=True)
    start.add_argument("--case-id", required=True)
    end.add_argument("--result", required=True)
    end.add_argument("--expected-status", type=int, required=True)
    end.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        (begin if args.command == "begin" else finish)(args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
