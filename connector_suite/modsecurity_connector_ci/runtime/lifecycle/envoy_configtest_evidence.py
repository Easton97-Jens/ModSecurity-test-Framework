"""Closed native Envoy configuration case and retained evidence validator."""
from __future__ import annotations

from collections.abc import Mapping
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time

CASE_ID = "unsafe_event_path"
DIAGNOSTIC = "envoy_ext_proc: event log: open event log: is a directory"
CONTRACT = {
    "operation": "configtest",
    "directive": "--event-log",
    "value": "unsafe-event-directory",
    "expected_exit_code": 2,
    "expected_outcome": "config_rejected",
    "error_class": CASE_ID,
    "diagnostic_fragments": [DIAGNOSTIC],
}
SCHEMA_FILE = "envoy-configtest-receipt.schema.json"
STAGE_IDENTITY_LOG = "envoy-configtest-stage.log"
STAGE_IDENTITY_FIELDS = ("service_sha256", "envoy_sha256", "options_sha256", "rules_sha256")
ARTIFACTS = {
    "service": ("service_sha256", 40 * 1024 * 1024),
    "service.json": ("options_sha256", 65536),
    "runtime.conf": ("runtime_sha256", 65536),
    "rules.conf": ("rules_sha256", 65536),
    "stdout.log": ("control_sha256", 32768),
    "stderr.log": ("rejection_sha256", 32768),
    "process.json": ("process_sha256", 65536),
    "envoy-version.txt": ("envoy_version_sha256", 4096),
}
TEXT_ARTIFACTS = frozenset(ARTIFACTS) - {"service"}


def matches(record: Mapping) -> bool:
    return record.get("connector") == "envoy" and record.get("case_id") == CASE_ID


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def git_sha(root, revision):
    output = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", revision], text=True, timeout=10,
    ).strip()
    require(re.fullmatch(r"[a-f0-9]{40}", output), "configuration probe requires a Git revision")
    return output


def commands(origin, port):
    command = [
        str(origin / "service"), "--listen", f"127.0.0.1:{port}", "--config",
        str(origin / "service.json"), "--runtime-config", str(origin / "runtime.conf"),
    ]
    return command + ["--check-config"], command + ["--event-log", str(origin / CONTRACT["value"])]


def fixture_identity(path: Path) -> list[int]:
    observation = path.stat(follow_symlinks=False)
    require(path.is_dir() and not path.is_symlink() and not any(path.iterdir()),
            "configuration fixture is not a private empty directory")
    return [observation.st_dev, observation.st_ino, observation.st_mode]


def free_port():
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        return reserve.getsockname()[1]


def attempt_rejected_start(command, destination: Path, port: int):
    probes = 0
    listening = False
    with destination.open("xb") as log, subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT) as proc:
        deadline = time.monotonic() + 10
        while True:
            with socket.socket() as listener:
                listener.settimeout(.03)
                listening = listener.connect_ex(("127.0.0.1", port)) == 0
            probes += 1
            if listening or proc.poll() is not None or time.monotonic() >= deadline:
                break
            time.sleep(.002)
        if proc.poll() is None:
            proc.kill()
        status = proc.wait(timeout=3)
    require(not listening and probes > 0, "unsafe configuration may have created a listener")
    require(status == CONTRACT["expected_exit_code"], f"unexpected Envoy configuration exit {status}")
    require(destination.read_bytes() == DIAGNOSTIC.encode() + b"\n", "expected specific event-sink rejection")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", port))
    return {"pid": proc.pid, "probes": probes, "exit": status, "listening": listening, "listener_released": True}


def run(args, bundle: Path, envoy_sha256: str) -> dict:
    parent, framework = args.connector_root, args.framework_root
    require(git_sha(parent, "HEAD") == args.parent_revision
            and git_sha(framework, "HEAD") == args.framework_revision, "configuration source revision mismatch")
    bundle.mkdir(mode=0o700)
    fixture = bundle / CONTRACT["value"]
    fixture.mkdir(mode=0o700)
    before = fixture_identity(fixture)
    shutil.copyfile(args.service, bundle / "service")
    (bundle / "service").chmod(0o700)
    shutil.copyfile(parent / "connectors/envoy/config/envoy-ext-proc-service.json", bundle / "service.json")
    shutil.copyfile(args.rules, bundle / "rules.conf")
    version = subprocess.check_output([str(args.envoy), "--version"], timeout=10)
    (bundle / "envoy-version.txt").write_bytes(version)
    env = os.environ | {
        "OUTPUT_CONFIG": str(bundle / "runtime.conf"), "RULES_FILE": str(bundle / "rules.conf"),
        "EVENT_PATH": str(bundle / "common-events.jsonl"), "ENVOY_EXT_PROC_PHASE4_MODE": "safe",
    }
    subprocess.run(["sh", str(parent / "connectors/envoy/config/prepare_envoy_ext_proc_runtime_config.sh")],
                   env=env, check=True, stdout=subprocess.DEVNULL, timeout=30)
    port = free_port()
    safe, unsafe = commands(bundle, port)
    with (bundle / "stdout.log").open("xb") as log:
        subprocess.run(safe, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=10)
    rejection = attempt_rejected_start(unsafe, bundle / "stderr.log", port)
    after = fixture_identity(fixture)
    require(before == after, "configuration probe modified its directory fixture")
    process = {"control": {"argv": safe, "exit": 0}, "rejection": {"argv": unsafe, **rejection},
               "directory_before": before, "directory_after": after}
    (bundle / "process.json").write_text(json.dumps(process, sort_keys=True) + "\n", encoding="utf-8")
    receipt = {
        "connector": "envoy", "integration_mode": "ext_proc", "case_id": CASE_ID,
        "run_id": args.run_id, "parent_sha": args.parent_revision, "framework_sha": args.framework_revision,
        "mrts_sha": git_sha(framework, "HEAD:tools/MRTS"), "envoy_sha256": envoy_sha256,
        "origin": str(bundle), "listen_port": port,
        "fixture_leaf": CONTRACT["value"], "fixture_state": "directory",
        **{field: sha256(bundle / name) for name, (field, _) in ARTIFACTS.items()},
    }
    return {
        "connector": "envoy", "integration_mode": "ext_proc", "case_id": CASE_ID,
        "run_id": args.run_id, "status": "PASS", "actual_status": rejection["exit"],
        "exit_code": rejection["exit"],
        "observed_result": CONTRACT["expected_outcome"], "live_executed": True,
        "configtest_receipt": receipt, "artifacts": {"configtest_dir": str(bundle)},
    }


def identity_errors(record, receipt, integration_mode):
    expected = {"connector": "envoy", "integration_mode": integration_mode, "case_id": CASE_ID,
                "run_id": record.get("run_id")}
    return [f"Envoy configuration receipt {field} does not match the case"
            for field, value in expected.items() if not value or receipt.get(field) != value]


def validate_process(process, origin, port):
    require(isinstance(process, Mapping)
            and set(process) == {"control", "rejection", "directory_before", "directory_after"},
            "unexpected Envoy configuration process evidence")
    safe, unsafe = commands(origin, port)
    control = process["control"]
    require(isinstance(control, Mapping) and control == {"argv": safe, "exit": 0}
            and type(control["exit"]) is int, "safe control did not pass with the same configuration")
    rejection = process["rejection"]
    required = {"argv": unsafe, "exit": 2, "listening": False, "listener_released": True}
    require(isinstance(rejection, Mapping) and set(rejection) == {*required, "pid", "probes"}
            and all(type(rejection[key]) is type(value) and rejection[key] == value for key, value in required.items())
            and all(type(rejection[key]) is int and rejection[key] > 0 for key in ("pid", "probes")),
            "invalid Envoy rejection process evidence")
    before, after = process["directory_before"], process["directory_after"]
    require(isinstance(before, list) and len(before) == 3 and all(type(part) is int for part in before)
            and before == after, "Envoy unsafe directory fixture identity changed")


def validate_captures(receipt, bundle, captures, *, canonical):
    origin_value = receipt.get("origin")
    require(isinstance(origin_value, str), "Envoy configuration process origin is missing")
    origin = Path(origin_value)
    require(origin.is_absolute() and ".." not in origin.parts and str(origin) == origin_value
            and (canonical or origin == bundle), "Envoy configuration process paths are not bound to the bundle")
    require(captures["stderr.log"] == DIAGNOSTIC.encode() + b"\n", "Envoy specific rejection diagnostic is missing")
    port = receipt.get("listen_port")
    require(type(port) is int and 1024 <= port <= 65535, "invalid Envoy configuration listener port")
    validate_process(json.loads(captures["process.json"]), origin, port)
    configuration = captures["runtime.conf"].decode("utf-8").splitlines()
    for entry in ("enabled=on", "phase4_mode=safe", f"rules_file={origin}/rules.conf",
                  f"event_path={origin}/common-events.jsonl"):
        require(configuration.count(entry) == 1, "Envoy runtime configuration does not bind its controls")
    require(b"/RELEASE/" in captures["envoy-version.txt"], "Envoy release version evidence is missing")
