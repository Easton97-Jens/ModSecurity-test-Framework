"""Closed opt-in HAProxy H2 evidence bundles; no catalog promotion.

The producer seals original host/client records after cleanup. Validation
reopens those bytes and repeats the profile-owned semantic and artifact checks.
A report label or checksum by itself never establishes host behavior.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

SCHEMA_VERSION = 1
RECEIPT = "h2-bundle.json"
UPSTREAM_EVIDENCE = "upstream.json"
COMMON_EVENTS = "common.jsonl"
LIMIT = 8 * 1024 * 1024
TOTAL_LIMIT = 64 * 1024 * 1024
DEFAULT_CASES = ("allow", "phase1", "phase2", "phase3", "phase4_safe", "phase4_strict", "client_cancel", "upstream_reset")
EXTRA_CASES = ("phase4_off", "limit_reject", "limit_high_control", "limit_mime_control")
CASES = DEFAULT_CASES + EXTRA_CASES
LIMIT_CASES = EXTRA_CASES[1:]
LIMIT_TAIL = b"bounded-response-tail-00000"


def phase4_mode(case):
    require(case in CASES, "unknown H2 mode case")
    if case == "phase4_off":
        return "off"
    if case == "phase4_strict":
        return "strict"
    return "safe"


def rendered_rules(framework, case, *, companion=False):
    require(case in CASES, "unknown H2 rules case")
    rules = (framework / "tests/rules/protocol-acceptance.conf").read_text()
    if case in LIMIT_CASES:
        require(rules.count("SecResponseBodyMimeType text/plain") == 1,
                "canonical H2 MIME directive changed")
        mime = "application/json" if case == "limit_mime_control" else "text/plain"
        rules = rules.replace("SecResponseBodyMimeType text/plain", "SecResponseBodyMimeType " + mime)
        limit = 64 if case == "limit_high_control" else 32
        rules += f"\nSecResponseBodyLimit {limit}\nSecResponseBodyLimitAction Reject\n"
    rules += '\nSecRule RESPONSE_BODY "@contains acceptance-prefix-" "id:1100302,phase:4,pass,log,t:none"\n'
    if companion:
        rules += '\nSecRule REQUEST_HEADERS:X-Modsec-Smoke "@streq block" "id:1100001,phase:1,deny,status:403,log,t:none"\n'
    elif case == "phase1":
        rules += '\nSecRule REQUEST_URI "@endsWith /target" "id:1100001,phase:1,deny,status:403,log,t:none"\n'
    if companion or case == "phase2":
        rules += '\nSecRule REQUEST_BODY "@contains no-crs-request-body-marker" "id:1100101,phase:2,deny,status:403,log,t:none"\n'
    return rules

PROFILES = {
    "haproxy_htx_h2": "native-htx-filter",
    "haproxy_spop_htx_h2": "spoe-spop-response-companion",
}
COMMON_LEAVES = frozenset(("wire.json", "access.log", "native.log", UPSTREAM_EVIDENCE, "roles.json", "cleanup.json", "haproxy.cfg", "rules.conf", "preflight/status.json"))
LEAVES = {
    "haproxy_htx_h2": COMMON_LEAVES | {"configtest.stdout", "configtest.stderr"},
    "haproxy_spop_htx_h2": COMMON_LEAVES | {"agent.log", "decision.jsonl", "spoe.cfg", "agent.conf", "config-check.log"},
}
SOURCE_PATHS = frozenset((
    "modsecurity_test_framework/haproxy_h2_bundle.py",
    "tests/schemas/haproxy-h2-bundle.schema.json",
    "ci/provisioning/prepare-haproxy-h2-test-build.py",
    "ci/provisioning/prepare-haproxy-spop-h2-test-build.py",
    "connector_suite/adapters/haproxy/harness/haproxy_h2_acceptance.py",
    "connector_suite/adapters/haproxy/harness/haproxy_spop_h2_acceptance.py",
    "connector_suite/adapters/envoy/harness/envoy_h2_acceptance.py",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-protocol-acceptance.py",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-nginx-protocol-cases.py",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-nginx-valid-rules.py",
    "tests/runners/native_h2_probe.py", "tests/rules/protocol-acceptance.conf",
))
IDENTITY_KEYS = frozenset(("parent_sha", "framework_sha", "mrts_sha", "parent_framework_gitlink"))
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def require(value, message):
    if not value:
        raise ValueError(message)


def _regular_bytes(path, *, limit=LIMIT):
    require(path.is_absolute() and ".." not in path.parts
            and not any(item.is_symlink() for item in (path, *path.parents)), "unsafe evidence path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                and metadata.st_uid == os.geteuid() and metadata.st_size <= limit,
                "bounded owned regular evidence required")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "evidence bound exceeded")
    return raw


def _root(root):
    require(root.is_absolute() and ".." not in root.parts
            and not any(item.is_symlink() for item in (root, *root.parents)), "unsafe bundle root")
    metadata = root.stat()
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid()
            and not metadata.st_mode & 0o077, "private owned bundle root required")
    return root


def _json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON key")
            value[key] = item
        return value
    def nonfinite(_value):
        raise ValueError("nonfinite JSON value")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def _rows(raw, *, access_log=False):
    require(raw.endswith(b"\n"), "incomplete JSONL record")
    lines = [line for line in raw.splitlines() if line.startswith(b"{")] if access_log else raw.splitlines()
    result = [_json(line) for line in lines]
    require(all(isinstance(row, dict) for row in result), "JSONL object records required")
    return result


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_run_id(run_id):
    require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id) and ".." not in run_id, "invalid H2 run identity")
    return run_id



def validate_runtime_cleanup(cleanup, *, companion=False):
    """Require the original cleanup facts, not a contradictory PASS label."""
    common = {"verified", "tls_removed", "process_returncodes", "forced_kill", "upstream_stopped", "listeners_closed"}
    expected = common | ({"socket_removed"} if companion else {"master_stopped", "bound_workers_running"})
    require(isinstance(cleanup, dict) and set(cleanup) == expected, "closed real cleanup fields required")
    require(all(cleanup.get(name) is True for name in ("verified", "tls_removed", "upstream_stopped", "listeners_closed"))
            and cleanup.get("forced_kill") is False, "cleanup fact contradicts successful shutdown")
    codes = cleanup.get("process_returncodes")
    require(isinstance(codes, dict) and set(codes) == ({"haproxy", "agent"} if companion else {"haproxy"})
            and all(type(value) is int for value in codes.values())
            and codes["haproxy"] in (0, -15), "native process returncode missing or failed")
    if companion:
        require(codes["agent"] == 0 and cleanup.get("socket_removed") is True, "SPOP owner/socket cleanup failed")
    else:
        require(cleanup.get("master_stopped") is True and cleanup.get("bound_workers_running") is False,
                "native master/worker cleanup incomplete")


def expected_response_entity(case, *, companion=False):
    prefix = b"acceptance-prefix-"
    if case in ("phase1", "phase2") and companion:
        return b""
    if case in ("phase1", "phase2", "phase3"):
        # Pinned HAProxy 3.2.26 default 403 entity (src/http.c HTTP_ERR_403).
        return b"<html><body><h1>403 Forbidden</h1>\nRequest forbidden by administrative rules.\n</body></html>\n"
    if case in ("phase4_safe", "phase4_off"):
        return prefix + b"no-crs-response-body-marker"
    if case in LIMIT_CASES:
        return prefix + LIMIT_TAIL
    if case in ("phase4_strict", "client_cancel", "upstream_reset"):
        return prefix
    require(case == "allow", "unknown H2 entity contract")
    return prefix + b"complete"


def _wire_stream_entity(wire, stream, entity):
    bodies, hashes = wire.get("body_bytes", {}), wire.get("body_sha256", {})
    size = bodies.get(str(stream), 0)
    require(type(size) is int and size == len(entity), "wire response entity is missing/truncated/oversized")
    observed_hash = hashes.get(str(stream))
    require(observed_hash == digest(entity) if entity else observed_hash in (None, digest(b"")),
            "wire response entity digest mismatch")
    frames = [row for row in wire.get("frames", []) if row.get("stream_id") == stream]
    data = [row for row in frames if row.get("type") == 0]
    require(all(type(row.get("size")) is int and 0 <= row["size"] <= 65536
                and type(row.get("flags")) is int and not row["flags"] & 8 for row in data),
            "invalid/padded DATA outside closed native fixture contract")
    require(sum(row["size"] for row in data) == size, "wire DATA frames disagree with entity counter")
    return frames


def _wire_stream_terminal(wire, stream, frames, *, reset=False, cancelled=False, observed_reset=False):
    terminal = wire.get("terminal", {}).get(str(stream))
    actual = [row for row in frames if row.get("type") == 3
              or row.get("type") in (0, 1) and type(row.get("flags")) is int and row["flags"] & 1]
    if cancelled and terminal is None:
        require(not actual, "cancelled target has an undeclared server terminal")
        return
    require(isinstance(terminal, dict) and len(actual) == 1 and terminal == actual[0],
            "wire terminal lacks exactly one matching END_STREAM/RST frame")
    if observed_reset:
        require(terminal.get("type") == 3 and type(terminal.get("reset_code")) is int
                and 0 <= terminal["reset_code"] <= 13 and terminal.get("size") == 4
                and terminal.get("flags") == 0, "original target RST_STREAM frame/code required")
    elif reset or cancelled:
        require(terminal.get("type") == 3 and terminal.get("reset_code") == 8, "actual target RST_STREAM8 required")
    else:
        require(terminal.get("type") in (0, 1) and type(terminal.get("flags")) is int and terminal["flags"] & 1,
                "complete response requires END_STREAM")
    end = frames.index(terminal)
    require(not any(row.get("type") in (0, 1, 3) for row in frames[end + 1:]), "response frames follow its terminal")


def _validate_response_streams(case, wire, *, companion):
    for stream in (1, 3, 5):
        entity = expected_response_entity(case, companion=companion) if stream == 3 else b"acceptance-prefix-complete"
        if stream == 3 and case == "limit_reject":
            size = wire["body_bytes"].get("3")
            require(type(size) is int and 0 < size <= 32 and size < len(entity),
                    "Reject requires a bounded incomplete target entity")
            entity = entity[:size]
        frames = _wire_stream_entity(wire, stream, entity)
        _wire_stream_terminal(wire, stream, frames,
                              reset=stream == 3 and case in ("phase4_strict", "upstream_reset"),
                              cancelled=stream == 3 and case == "client_cancel",
                              observed_reset=stream == 3 and case == "limit_reject")


def validate_response_wire(case, wire, *, companion=False):
    """Bind complete fixture entities and terminals to original H2 frames."""
    require(case in CASES, "unknown H2 wire case")
    for key in ("body_bytes", "body_sha256", "terminal"):
        require(isinstance(wire.get(key), dict) and set(wire[key]) <= {"1", "3", "5"}, "foreign wire response stream")
    require(isinstance(wire.get("frames"), list) and len(wire["frames"]) <= 8192
            and all(isinstance(row, dict) and (type(row.get("type")) is int or row.get("type") == "client_rst_stream")
                    and type(row.get("stream_id")) is int
                    and row["stream_id"] in (0, 1, 3, 5) for row in wire["frames"]), "foreign/malformed wire frame stream")
    _validate_response_streams(case, wire, companion=companion)
    if case == "client_cancel":
        cancellations = [row for row in wire["frames"] if row.get("type") == "client_rst_stream"]
        require(len(cancellations) == 1 and cancellations[0].get("stream_id") == 3
                and cancellations[0].get("reset_code") == 8, "one actual target client reset8 required")


def _positive_process_starttime(value):
    # /proc starttime is emitted as a canonical positive decimal tick count.
    return isinstance(value, str) and re.fullmatch(r"[1-9]\d{0,19}", value, flags=re.ASCII) is not None


HEAD_REVISION = "HEAD"
SOURCE_SELECTORS = frozenset((HEAD_REVISION, "HEAD:tools/MRTS", "HEAD:modules/ModSecurity-test-Framework"))


def _source_root(root):
    """Accept only an existing, absolute source checkout without path aliases."""
    require(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts
            and not any(char in str(root) for char in ("\0", "\n", "\r"))
            and not any(part.is_symlink() for part in (root, *root.parents)),
            "unsafe selected source root")
    resolved = root.resolve(strict=True)
    require(resolved == root and resolved.is_dir(), "ambiguous selected source root")
    return resolved


def _revision(root, selector):
    require(selector in SOURCE_SELECTORS, "unsupported source revision selector")
    selected = _source_root(root)
    return subprocess.check_output(
        ["rtk", "bypass", "git", "rev-parse", "--verify", "--end-of-options", selector],
        cwd=selected, text=True).strip()


def source_identities(parent, framework):
    parent = _source_root(parent)
    framework = _source_root(framework)
    for root in (parent, framework):
        require(not subprocess.check_output(["rtk", "bypass", "git", "status", "--porcelain"],
                                            cwd=root, text=True).strip(),
                "clean selected source worktree required")
    return {"parent_sha": _revision(parent, HEAD_REVISION), "framework_sha": _revision(framework, HEAD_REVISION),
            "mrts_sha": _revision(framework, "HEAD:tools/MRTS"),
            "parent_framework_gitlink": _revision(parent, "HEAD:modules/ModSecurity-test-Framework")}


def source_hashes(framework):
    return {name: digest(_regular_bytes(framework / name)) for name in sorted(SOURCE_PATHS)}


def case_evidence_hashes(root, profile):
    require(profile in PROFILES, "unknown H2 profile")
    names = LEAVES[profile] | ({COMMON_EVENTS} if profile == "haproxy_htx_h2" and (root / COMMON_EVENTS).exists() else set())
    return {name: digest(_regular_bytes(root / name)) for name in sorted(names)}


def _adapter(profile):
    suffix = "haproxy_h2_acceptance" if profile == "haproxy_htx_h2" else "haproxy_spop_h2_acceptance"
    return importlib.import_module("connector_suite.adapters.haproxy.harness." + suffix)


def _admit_artifacts(manifests, parent, framework, identities):
    shared = _adapter("haproxy_htx_h2")
    names = {"haproxy"} | ({"spoa"} if "spoa" in manifests else set())
    require(set(manifests) == names, "unknown build manifest identity")
    result = {}
    for name in sorted(names):
        entry = manifests[name]
        require(set(entry) == {"path", "sha256"} and HEX64.fullmatch(str(entry["sha256"])), "invalid build manifest declaration")
        path = Path(entry["path"])
        _root(path.parent)
        raw = _regular_bytes(path)
        require(digest(raw) == entry["sha256"], "build manifest hash mismatch")
        manifest = _json(raw)
        require(manifest.get("parent_sha") == identities["parent_sha"]
                and manifest.get("framework_sha") == identities["framework_sha"], "build source revision mismatch")
        if name == "haproxy":
            binary = shared.admit_manifest(manifest, parent, framework, path)
        else:
            require(manifest.get("observer_source_sha256") == digest(_regular_bytes(framework / "ci/provisioning/prepare-haproxy-spop-h2-test-build.py")),
                    "SPOP observer builder identity changed")
            binary = _adapter("haproxy_spop_htx_h2").admit_spoa_manifest(manifest, parent, framework, path)
        require(digest(_regular_bytes(binary, limit=128 * 1024 * 1024)) == manifest["binary_sha256"], "artifact hash mismatch")
        require(digest(_regular_bytes(Path(manifest["modsecurity_library"]), limit=128 * 1024 * 1024)) == manifest["modsecurity_library_sha256"], "library hash mismatch")
        result[name] = manifest
    return result


def _effective_inputs(raws, root, profile, case, framework, socket_root):
    adapter = _adapter(profile)
    configuration = raws["haproxy.cfg"].decode()
    listener = re.findall(r"bind 127\.0\.0\.1:(\d+) ssl", configuration)
    upstream = re.findall(r"server (?:upstream|app) 127\.0\.0\.1:(\d+)", configuration)
    require(len(listener) == len(upstream) == 1, "ambiguous H2 endpoint configuration")
    ports = (int(listener[0]), int(upstream[0]))
    require(all(1024 <= value <= 65535 for value in ports) and len(set(ports)) == 2, "invalid H2 ports")
    rules = rendered_rules(framework, case, companion=profile != "haproxy_htx_h2")
    if profile == "haproxy_htx_h2":
        expected = adapter.configuration(root, *ports, case == "phase4_strict", phase4_mode=phase4_mode(case))
    else:
        agent = re.findall(r"server agent 127\.0\.0\.1:(\d+)", configuration)
        require(len(agent) == 1 and socket_root is not None, "missing SPOP endpoint identity")
        agent_port = int(agent[0]); socket_path = Path(socket_root) / case / "m.sock"
        require(1024 <= agent_port <= 65535 and agent_port not in ports and len(os.fsencode(socket_path)) < 100,
                "invalid SPOP endpoint")
        expected = adapter.configuration(root, *ports, agent_port, socket_path, case == "phase4_strict", phase4_mode=phase4_mode(case))
        require(raws["spoe.cfg"].decode() == adapter.spoe_configuration()
                and raws["agent.conf"].decode() == adapter.agent_configuration(root, agent_port, socket_path),
                "SPOP effective configuration mismatch")
    require(configuration == expected and raws["rules.conf"].decode() == rules, "effective H2 rules/listener mismatch")


def _case_proof(root, profile, case, run_id, framework, hashes, socket_root):
    require(set(hashes) in (LEAVES[profile], LEAVES[profile] | {COMMON_EVENTS})
            and (profile == "haproxy_htx_h2" or COMMON_EVENTS not in hashes), "closed case evidence map required")
    raws = {name: _regular_bytes(root / name) for name in hashes}
    require(sum(len(value) for value in raws.values()) <= TOTAL_LIMIT, "case evidence total bound exceeded")
    require(all(HEX64.fullmatch(str(hashes[name])) and digest(value) == hashes[name] for name, value in raws.items()), "case evidence hash mismatch")
    preflight = _json(raws["preflight/status.json"])
    require(preflight.get("status") == "PASS" and preflight.get("connector") == "haproxy"
            and preflight.get("evidence_kind") == "preflight"
            and preflight.get("profile") == ("haproxy-htx" if profile == "haproxy_htx_h2" else "haproxy-spoe-spop-h2"),
            "host context preflight missing")
    wire = _json(raws["wire.json"]); cleanup = _json(raws["cleanup.json"]); roles = _json(raws["roles.json"])
    require(wire.get("tls_version") == "TLSv1.3", "TLS1.3 witness required")
    require(roles.get("run_id") == run_id and roles.get("case") == case and roles.get("profile") == profile,
            "process role run/profile/case identity mismatch")
    if profile == "haproxy_htx_h2":
        require(type(roles.get("master_uid")) is int and type(roles.get("worker_uid")) is int
                and roles["master_uid"] == 0 and roles["worker_uid"] == 65534
                and type(roles.get("master_pid")) is int and type(roles.get("worker_pid")) is int
                and roles["master_pid"] > 1 and roles["worker_pid"] > 1
                and roles["master_pid"] != roles["worker_pid"]
                and all(_positive_process_starttime(roles.get(name)) for name in ("master_starttime", "worker_starttime")),
                "native HTX process roles mismatch")
    else:
        processes = roles.get("processes", {})
        require(set(processes) == {"haproxy", "agent"}, "SPOP process roles missing")
        require(len({item.get("pid") for item in processes.values()}) == 2, "duplicated SPOP process owner")
        require(all(type(item.get("pid")) is int and item["pid"] > 1 and type(item.get("uid")) is int and item["uid"] == os.geteuid()
                    and _positive_process_starttime(item.get("starttime")) and item.get("state") != "Z" for item in processes.values()),
                "observed SPOP process identity mismatch")
    _effective_inputs(raws, root, profile, case, framework, socket_root)
    adapter = _adapter(profile)
    wire_requests = wire.get("requests", [])
    expected_paths = {f"/acceptance/{run_id}-{case}/{role}" for role in ("peer", "target", "followup")}
    require({item.get("path") for item in wire_requests} == expected_paths and len(wire_requests) == 3,
            "wire request run/case identity mismatch")
    values = (case, wire, _rows(raws["access.log"], access_log=True), raws["native.log"].decode())
    if profile == "haproxy_htx_h2":
        proof = adapter.validate_case(*values, (_rows(raws[COMMON_EVENTS]) if raws.get(COMMON_EVENTS, b"").strip() else []), _json(raws[UPSTREAM_EVIDENCE]), cleanup, run_id)
    else:
        proof = adapter.validate_case(*values, raws["agent.log"].decode(), _rows(raws["decision.jsonl"]), _json(raws[UPSTREAM_EVIDENCE]), cleanup)
        proof["run_id"] = run_id
    proof["sha256"] = hashes
    return proof


def _admit_receipt_context(receipt, root, profile, run_id, parent, framework):
    keys = {"schema_version", "profile", "integration_mode", "run_id", "runtime_root", "socket_root", "identities", "framework_source_sha256", "build_manifests", "report_sha256", "cases", "catalog_promotion"}
    require(set(receipt) == keys and type(receipt["schema_version"]) is int
            and receipt["schema_version"] == SCHEMA_VERSION, "closed H2 receipt required")
    require(profile in PROFILES and receipt["profile"] == profile and receipt["integration_mode"] == PROFILES[profile]
            and RUN_ID.fullmatch(run_id) and ".." not in run_id and receipt["run_id"] == run_id,
            "H2 run/profile identity mismatch")
    require(receipt["runtime_root"] == str(root) and receipt["catalog_promotion"] == "not_performed", "bundle authority mismatch")
    identities = receipt["identities"]
    require(set(identities) == IDENTITY_KEYS and all(HEX40.fullmatch(str(value)) for value in identities.values())
            and identities == source_identities(parent, framework), "H2 source tuple mismatch")
    require(receipt["framework_source_sha256"] == source_hashes(framework), "H2 Framework source changed")
    manifests = receipt["build_manifests"]
    require(set(manifests) == ({"haproxy"} if profile == "haproxy_htx_h2" else {"haproxy", "spoa"}), "profile build selection mismatch")
    admitted = _admit_artifacts(manifests, parent, framework, identities)
    socket_root = receipt["socket_root"]
    if profile == "haproxy_spop_htx_h2":
        require(isinstance(socket_root, str) and Path(socket_root).is_absolute() and ".." not in Path(socket_root).parts
                and not any(path.is_symlink() for path in (Path(socket_root), *Path(socket_root).parents)), "unsafe SPOP socket identity")
    else:
        require(socket_root is None, "native HTX has no companion socket")
    return identities, manifests, admitted, socket_root


def _admit_report(receipt, root, profile, run_id, identities, manifests, admitted):
    raw_report = _regular_bytes(root / "report.json")
    require(digest(raw_report) == receipt["report_sha256"], "H2 report hash mismatch")
    report = _json(raw_report)
    if profile == "haproxy_htx_h2":
        require(report.get("profile") == "haproxy-native-htx"
                and all(report.get(key) == identities[key] for key in ("parent_sha", "framework_sha", "mrts_sha"))
                and report.get("binary_sha256") == admitted["haproxy"]["binary_sha256"]
                and report.get("build_manifest_sha256") == manifests["haproxy"]["sha256"], "native HTX report source/artifact mismatch")
    else:
        require(report.get("profile") == "haproxy-spop-htx-h2"
                and report.get("source_revisions") == {"parent": identities["parent_sha"], "framework": identities["framework_sha"]}
                and report.get("driver_sha256") == receipt["framework_source_sha256"]["connector_suite/adapters/haproxy/harness/haproxy_spop_h2_acceptance.py"],
                "SPOP report source mismatch")
    entries = receipt["cases"]
    require(isinstance(entries, dict) and entries and set(entries) <= set(CASES), "invalid H2 case selection")
    expected_ids = {profile + "_" + case for case in entries}
    require(report.get("status") == "PASS" and report.get("run_id") == run_id
            and isinstance(report.get("results"), list)
            and len(report["results"]) == len(entries)
            and {item.get("case_id") for item in report["results"]} == expected_ids, "report case/run mismatch")
    return report, entries


def _reopen_case_entries(root, profile, run_id, framework, socket_root, report, entries):
    proofs = []
    for case, entry in entries.items():
        require(set(entry) == {"result_sha256", "evidence_sha256"}, "closed H2 case entry required")
        case_root = _root(root / case)
        original = _regular_bytes(case_root / "result.json")
        require(digest(original) == entry["result_sha256"], "case result hash mismatch")
        record = _json(original)
        proof = _case_proof(case_root, profile, case, run_id, framework, entry["evidence_sha256"], socket_root)
        require(record == proof and report["results"].count(record) == 1, "case label differs from reopened host facts")
        proofs.append(proof)
    return proofs


def validate_bundle(root, *, profile, run_id, parent, framework, expected_receipt_sha256=None,
                    required_cases=()):
    """Reopen the original bytes and recompute each selected host result."""
    _root(root)
    validate_run_id(run_id)
    raw = _regular_bytes(root / RECEIPT)
    if expected_receipt_sha256 is not None:
        require(HEX64.fullmatch(expected_receipt_sha256) and digest(raw) == expected_receipt_sha256,
                "external H2 receipt seal mismatch")
    receipt = _json(raw)
    identities, manifests, admitted, socket_root = _admit_receipt_context(
        receipt, root, profile, run_id, parent, framework)
    report, entries = _admit_report(receipt, root, profile, run_id, identities, manifests, admitted)
    require(isinstance(required_cases, (tuple, list, set, frozenset))
            and set(required_cases) <= set(CASES) and len(required_cases) == len(set(required_cases)),
            "invalid required H2 case selection")
    require(set(required_cases) <= set(entries), "required H2 profile cases are incomplete")
    proofs = _reopen_case_entries(root, profile, run_id, framework, socket_root, report, entries)
    require(receipt["framework_source_sha256"] == source_hashes(framework)
            and identities == source_identities(parent, framework), "source changed during H2 validation")
    return {"status": "PASS", "profile": profile, "run_id": run_id, "identities": identities,
            "evaluated": len(proofs), "complete_profile": set(CASES) <= set(entries),
            "catalog_promotion": "not_performed", "request_body_contract": "host_buffered",
            "receipt_sha256": digest(raw), "results": proofs}


def produce_bundle(root, *, profile, run_id, parent, framework, build_manifests, socket_root=None,
                   required_cases=()):
    """Seal only terminal original host files, then validate the sealed bundle."""
    _root(root)
    validate_run_id(run_id)
    require(profile in PROFILES, "invalid H2 producer profile")
    report_raw = _regular_bytes(root / "report.json")
    report = _json(report_raw)
    require(report.get("status") == "PASS" and report.get("run_id") == run_id, "successful same-run H2 report required")
    cases = {}
    for record in report["results"]:
        prefix = profile + "_"
        case_id = record.get("case_id", "")
        require(case_id.startswith(prefix), "foreign profile case")
        case = case_id.removeprefix(prefix)
        require(case in CASES and case not in cases, "foreign/duplicate H2 case")
        cases[case] = {"result_sha256": digest(_regular_bytes(root / case / "result.json")),
                       "evidence_sha256": case_evidence_hashes(root / case, profile)}
    receipt = {"schema_version": SCHEMA_VERSION, "profile": profile, "integration_mode": PROFILES[profile],
               "run_id": run_id, "runtime_root": str(root), "socket_root": str(socket_root) if socket_root is not None else None,
               "identities": source_identities(parent, framework), "framework_source_sha256": source_hashes(framework),
               "build_manifests": {name: {"path": str(path), "sha256": digest(_regular_bytes(path))} for name, path in build_manifests.items()},
               "report_sha256": digest(report_raw), "cases": cases, "catalog_promotion": "not_performed"}
    fd = os.open(root / RECEIPT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return validate_bundle(root, profile=profile, run_id=run_id, parent=parent, framework=framework,
                           expected_receipt_sha256=digest(_regular_bytes(root / RECEIPT)),
                           required_cases=required_cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--profile", choices=tuple(PROFILES), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--connector-root", type=Path, required=True)
    parser.add_argument("--framework-root", type=Path, required=True)
    parser.add_argument("--receipt-sha256")
    parser.add_argument("--require-complete-profile", action="store_true")
    args = parser.parse_args()
    proof = validate_bundle(args.root, profile=args.profile, run_id=args.run_id, parent=args.connector_root,
                            framework=args.framework_root, expected_receipt_sha256=args.receipt_sha256,
                            required_cases=CASES if args.require_complete_profile else ())
    print(json.dumps({key: value for key, value in proof.items() if key != "results"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
