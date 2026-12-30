"""Bounded kernel/process and original-journal evidence for gRPC Envoy workers."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct

from .native_common import NativeLaneError, _artifact, _loaded_artifacts

MAX_WORKERS = 8  # The host fixture's existing aggregate active-stream limit.
MAX_EVENT_BYTES = 4 * 1024 * 1024


def selection(value, *, adapter, entry, transport):
    """Keep the old owner by default; explicitly select only implemented pools."""
    if value is None:
        return None
    if adapter not in {"ext_proc", "ext_authz"} or entry != "engvoyext_proc" or transport != "grpc":
        raise NativeLaneError("engine workers require the gRPC engvoyext_proc fixture")
    if value == "auto":
        return value
    if not isinstance(value, str) or re.fullmatch(r"[1-8]", value) is None \
            or not 1 <= int(value) <= MAX_WORKERS:
        raise NativeLaneError("engine worker count must be auto or within 1..8")
    return value


def _identity(path, kind, mode):
    path = Path(path)
    try:
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise NativeLaneError("worker evidence path is not canonical")
        value = path.lstat()
    except OSError as error:
        raise NativeLaneError("worker evidence path is unavailable") from error
    if not kind(value.st_mode) or stat.S_IMODE(value.st_mode) != mode \
            or (value.st_uid, value.st_gid) != (os.geteuid(), os.getegid()):
        raise NativeLaneError("worker evidence type, identity or permissions differ")
    return {"device": value.st_dev, "inode": value.st_ino,
            "uid": value.st_uid, "gid": value.st_gid, "mode": mode}


def _birth(pid):
    with Path(f"/proc/{pid}/stat").open("rb") as source:
        raw = source.read(8193)
    if len(raw) > 8192:
        raise NativeLaneError("worker process identity exceeds its bound")
    parts = raw.rsplit(b") ", 1)
    fields = parts[1].split() if len(parts) == 2 else []
    if len(fields) < 20 or not fields[19].isdigit():
        raise NativeLaneError("worker process birth identity is incomplete")
    return int(fields[19])


def _credentials(pid):
    with Path(f"/proc/{pid}/status").open("rb") as source:
        raw = source.read(16385)
    if len(raw) > 16384:
        raise NativeLaneError("worker process credentials exceed their bound")
    values = {}
    for line in raw.decode().splitlines():
        key, _, content = line.partition(":")
        if key in {"PPid", "Uid", "Gid"}:
            values[key] = [int(value) for value in content.split()]
    return values


def capture_pool(directory, *, requested, reported_count, service_pid, events, artifacts):
    """Observe each actual child through its protected socket and /proc mappings."""
    directory, events = Path(directory), Path(events)
    directory_identity = _identity(directory, stat.S_ISDIR, 0o700)
    if type(reported_count) is not int or not 1 <= reported_count <= MAX_WORKERS \
            or (requested != "auto" and reported_count != int(requested)):
        raise NativeLaneError("actual engine worker count differs")
    expected_names = {f"w{index}.sock" for index in range(reported_count)}
    if {path.name for path in directory.iterdir()} != expected_names:
        raise NativeLaneError("private engine worker endpoints are missing or unexpected")
    if events.exists() or events.is_symlink():
        raise NativeLaneError("a process pool must not share the legacy event destination")
    parent_group = os.getpgid(service_pid)
    if parent_group != service_pid:
        raise NativeLaneError("service process group is not independently owned")
    workers, seen = [], set()
    for index in range(reported_count):
        path = directory / f"w{index}.sock"
        before = _identity(path, stat.S_ISSOCK, 0o600)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(1)
            peer.connect(str(path))
            pid, uid, gid = struct.unpack("3i", peer.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        # The child rejects this foreign probe before payload reads. Credentials
        # come from the kernel; no response or log line supplies its identity.
        if _identity(path, stat.S_ISSOCK, 0o600) != before or pid <= 0 \
                or pid == service_pid or pid in seen \
                or (uid, gid) != (os.geteuid(), os.getegid()):
            raise NativeLaneError("worker kernel peer identity differs or is duplicated")
        birth = _birth(pid)
        credentials = _credentials(pid)
        if credentials.get("PPid") != [service_pid] \
                or credentials.get("Uid") != [uid] * 4 \
                or credentials.get("Gid") != [gid] * 4 \
                or os.getpgid(pid) != parent_group:
            raise NativeLaneError("native worker escaped its parent, credentials or group")
        executable = _artifact(Path(f"/proc/{pid}/exe").resolve(strict=True))
        if executable != artifacts["module"]:
            raise NativeLaneError("native worker executable differs from the built service")
        loaded = _loaded_artifacts(pid, artifacts)
        journal = Path(str(events) + f".worker-{index}-{pid}")
        workers.append({"slot": index, "pid": pid, "parent_pid": service_pid,
                        "process_group": parent_group, "start_time_ticks": birth,
                        "kernel_peer": {"pid": pid, "uid": uid, "gid": gid},
                        "credentials": credentials, "executable": executable,
                        "mapped_artifacts": loaded["mapped_artifacts"],
                        "socket_path": str(path), "socket_identity": before,
                        "event_path": str(journal),
                        "event_identity": _identity(journal, stat.S_ISREG, 0o600)})
        if _birth(pid) != birth:
            raise NativeLaneError("native worker birth changed during evidence capture")
        seen.add(pid)
    return {"directory": str(directory), "directory_identity": directory_identity,
            "requested": requested,
            "observed_count": reported_count, "parent_pid": service_pid,
            "workers": workers}


def _pool_workers(pool):
    """Reject partial/duplicate pool descriptors before consuming any journal."""
    if not isinstance(pool, dict):
        raise NativeLaneError("native worker descriptor is not an object")
    count, parent, workers = (pool.get(key) for key in
                              ("observed_count", "parent_pid", "workers"))
    if type(count) is not int or not 1 <= count <= MAX_WORKERS \
            or type(parent) is not int or parent <= 0 \
            or not isinstance(workers, list) or len(workers) != count:
        raise NativeLaneError("native worker descriptor is incomplete")
    requested = selection(pool.get("requested"), adapter="ext_proc",
                          entry="engvoyext_proc", transport="grpc")
    if requested is None or (requested != "auto" and count != int(requested)):
        raise NativeLaneError("native worker descriptor count differs from selection")
    seen = set()
    for index, worker in enumerate(workers):
        if not isinstance(worker, dict):
            raise NativeLaneError("native worker descriptor contains a non-worker")
        pid, birth = worker.get("pid"), worker.get("start_time_ticks")
        if type(worker.get("slot")) is not int or worker["slot"] != index \
                or type(pid) is not int or pid <= 0 or pid == parent or pid in seen \
                or type(birth) is not int or birth <= 0 \
                or worker.get("parent_pid") != parent or worker.get("process_group") != parent:
            raise NativeLaneError("native worker slot/process descriptor differs")
        seen.add(pid)
    return workers


def verify_workers_live(pool, artifacts):
    """Re-observe live children after requests, before the supervisor is stopped."""
    workers = _pool_workers(pool)
    directory = Path(pool["directory"])
    if _identity(directory, stat.S_ISDIR, 0o700) != pool["directory_identity"] \
            or {path.name for path in directory.iterdir()} != {
                f"w{worker['slot']}.sock" for worker in workers}:
        raise NativeLaneError("native worker endpoint directory changed")
    for worker in workers:
        pid = worker["pid"]
        path = directory / f"w{worker['slot']}.sock"
        if str(path) != worker["socket_path"] \
                or _identity(path, stat.S_ISSOCK, 0o600) != worker["socket_identity"] \
                or _birth(pid) != worker["start_time_ticks"] \
                or _credentials(pid) != worker["credentials"] \
                or os.getpgid(pid) != pool["parent_pid"] \
                or _artifact(Path(f"/proc/{pid}/exe").resolve(strict=True)) != artifacts["module"] \
                or _loaded_artifacts(pid, artifacts)["mapped_artifacts"] != worker["mapped_artifacts"]:
            raise NativeLaneError("native worker live execution identity changed")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(1)
            peer.connect(str(path))
            identity = struct.unpack("3i", peer.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        expected = worker["kernel_peer"]
        if identity != (expected["pid"], expected["uid"], expected["gid"]) \
                or _birth(pid) != worker["start_time_ticks"] \
                or _identity(path, stat.S_ISSOCK, 0o600) != worker["socket_identity"]:
            raise NativeLaneError("native worker live kernel peer changed")


def _journal(path, identity, limit):
    if _identity(path, stat.S_ISREG, 0o600) != identity:
        raise NativeLaneError("native worker journal was replaced")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        value = os.fstat(source.fileno())
        if (value.st_dev, value.st_ino, value.st_uid, value.st_gid,
                stat.S_IMODE(value.st_mode)) != tuple(identity[key] for key in
                    ("device", "inode", "uid", "gid", "mode")) \
                or not stat.S_ISREG(value.st_mode):
            raise NativeLaneError("native worker journal descriptor differs")
        raw = source.read(limit + 1)
    if len(raw) > limit or _identity(path, stat.S_ISREG, 0o600) != identity:
        raise NativeLaneError("native worker journal changed or exceeds the shared bound")
    return raw


def event_sources(scenario):
    """Keep original journals separate; no merged or rewritten log is produced."""
    base = Path(scenario["event_path"])
    pool = scenario.get("native_worker_pool")
    if pool is None:
        raw = base.read_bytes()
        if len(raw) > MAX_EVENT_BYTES:
            raise NativeLaneError("native event evidence exceeds its bound")
        return [{"path": str(base), "sha256": hashlib.sha256(raw).hexdigest(),
                 "rows": [json.loads(line) for line in raw.splitlines()]}]
    workers = _pool_workers(pool)
    if pool["parent_pid"] != scenario["service_pid"]:
        raise NativeLaneError("native worker pool belongs to another scenario")
    paths = {Path(worker["event_path"]) for worker in workers}
    if base.exists() or base.is_symlink() \
            or set(base.parent.glob(base.name + ".worker-*")) != paths:
        raise NativeLaneError("native worker event sources are missing or unexpected")
    sources, consumed = [], 0
    for worker in workers:
        path = Path(worker["event_path"])
        expected = Path(str(base) + f".worker-{worker['slot']}-{worker['pid']}")
        if path != expected:
            raise NativeLaneError("native worker journal lost its slot/process association")
        raw = _journal(path, worker["event_identity"], MAX_EVENT_BYTES - consumed)
        consumed += len(raw)
        try:
            rows = [json.loads(line) for line in raw.splitlines()]
        except (ValueError, UnicodeError, RecursionError) as error:
            raise NativeLaneError("invalid original native worker JSON") from error
        if any(not isinstance(row, dict) for row in rows):
            raise NativeLaneError("native worker journal contains a non-event")
        sources.append({"slot": worker["slot"], "pid": worker["pid"],
                        "path": str(path), "sha256": hashlib.sha256(raw).hexdigest(),
                        "rows": rows})
    return sources


def read_rows(scenario):
    """Expose original rows to existing case assertions without changing bytes."""
    return [row for source in event_sources(scenario) for row in source["rows"]]


def verify_events(scenario, run_id, *, adapter, verifier):
    sources = event_sources(scenario)
    if "native_worker_pool" not in scenario:
        return verifier(sources[0]["rows"], run_id, scenario["service_pid"],
                        scenario["cases"], adapter=adapter)
    expected = {case["transaction_id"]: case for case in scenario["cases"]
                if not case.get("host_buffer_reject")}
    if not expected or len({case["transaction_id"] for case in scenario["cases"]}) \
            != len(scenario["cases"]):
        raise NativeLaneError("host case identities are missing or duplicated")
    owners, evidence, cleanup = {}, [], Counter()
    total_events = 0
    for source in sources:
        rows = source["rows"]
        identities = {row.get("transaction_id") for row in rows}
        if identities - expected.keys():
            raise NativeLaneError("native worker journal contains an unselected transaction")
        previous = 0
        for row in rows:
            if row.get("previous_event_hash") != previous:
                raise NativeLaneError("native worker predecessor chain is not continuous")
            previous = row.get("event_hash")
        for identity in identities:
            if identity in owners:
                raise NativeLaneError("a transaction crossed native worker journals")
            owners[identity] = source["pid"]
        checked = verifier(rows, run_id, scenario["service_pid"],
                           [expected[identity] for identity in sorted(identities)],
                           adapter=adapter) if rows else {
                               "transactions": 0, "events": 0, "cleanup_reasons": {},
                               "original_hashes_verified": True}
        cleanup.update(checked["cleanup_reasons"])
        total_events += len(rows)
        evidence.append({key: value for key, value in source.items() if key != "rows"}
                        | {"event_evidence": checked, "transaction_ids": sorted(identities)})
    if set(owners) != set(expected):
        raise NativeLaneError("missing original native worker transaction evidence")
    return {"transactions": len(owners), "events": total_events,
            "cleanup_reasons": dict(cleanup), "original_hashes_verified": True,
            "worker_event_sources": evidence, "transaction_workers": owners}


def verify_workers_gone(pool):
    """A re-used PID is distinct; the original process birth must be gone."""
    for worker in _pool_workers(pool):
        try:
            if _birth(worker["pid"]) == worker["start_time_ticks"]:
                raise NativeLaneError("native worker survived its supervisor shutdown")
        except FileNotFoundError:
            pass
    path = Path(pool["directory"])
    if path.exists() or path.is_symlink():
        raise NativeLaneError("native worker endpoints survived product shutdown")
    pool["removed_after_graceful_shutdown"] = True
