#!/usr/bin/env python3
"""Relocate Traefik's fixed runtime outputs into the canonical raw run.

The Traefik runtime intentionally writes beneath its private build root.  The
No-CRS collector intentionally accepts source artifacts only from the separate
per-run raw root.  This narrow bridge moves exactly the two fixed producer
files after the host stage has stopped; it never adds another collector trust
root or accepts caller-selected artifact paths.
"""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys


from modsecurity_test_framework import traefik_native_config_snapshot as config_snapshot


CI_LIB = source_path('ci') / "lib"


from modsecurity_connector_ci.lib.runtime_path_utils import is_under, move_runtime_artifact_atomic, prepare_verified_runtime_artifact_root, runtime_artifact_path, write_runtime_artifact_text_atomic


RESULT_LEAF = "result.json"
PROBE_OBSERVATIONS_LEAF = "probe-observations.jsonl"
TRAEFIK_RUNTIME_DIRECTORY = Path("traefik-runtime")
NATIVE_RUNTIME_VALUES_LEAF = "native-runtime-value-receipts.json"
MAX_NATIVE_RUNTIME_VALUES_BYTES = 128 * 1024
NATIVE_RUNTIME_UNATTESTED = (
    "canonical_evidence", "full_effective_config_attested", "rules_loaded_attested",
    "host_protocol_attested", "terminal_status_attested", "engine_values_compared_to_expected",
)
TRAEFIK_ARTIFACTS = (
    (Path(NATIVE_RUNTIME_VALUES_LEAF), Path("traefik-source") / NATIVE_RUNTIME_VALUES_LEAF, "Native runtime value receipts"),
    *((Path(leaf), Path("traefik-source") / leaf, "Native cleanup " + leaf)
      for leaf in ("process-terminal.json", "native-filesystem-cleanup.json")),
    *((Path(leaf), Path("traefik-source") / leaf, "Native upstream " + leaf)
      for leaf in ("upstream-receipts.jsonl", "upstream-terminal.json")),
    (Path(config_snapshot.LEAF), Path("traefik-source") / config_snapshot.LEAF, "Native config snapshot"),
    *((Path("logs") / leaf, Path("traefik-source") / leaf, "Traefik sentinel " + leaf)
      for leaf in ("phase4-audit.log", "phase4-base-rules.conf", "phase4-probe-rules.conf")),
    (Path(PROBE_OBSERVATIONS_LEAF), Path("traefik-source") / PROBE_OBSERVATIONS_LEAF, "Traefik client observations"),
    (Path(RESULT_LEAF), Path("traefik-source") / RESULT_LEAF, "Traefik result"),
    (
        Path("logs") / "events.jsonl",
        Path("traefik-source") / "events.jsonl",
        "Traefik events",
    ),
)


def optional_source_exists(path: Path) -> bool:
    """Report existence without following a final symlink.

    An existing symlink is deliberately treated as present so the checked
    no-follow relocation rejects it.  Only genuine absence remains absence.
    """

    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


def relocate_sentinel_proof(row, runtime_root: Path, raw_root: Path, staged: list[Path]) -> None:
    proof = row.get("native_sentinel_proof")
    if proof is None:
        return
    from modsecurity_test_framework.traefik_sentinel_proof import FILES
    if not isinstance(proof, dict) or not isinstance(proof.get("files"), dict):
        raise ValueError("Traefik sentinel lacks its fixed artifact map")
    for name, leaf in FILES.items():
        if proof["files"].get(name) != str(runtime_root / "logs" / leaf):
            raise ValueError("Traefik sentinel references a foreign artifact")
        destination = raw_root / "traefik-source" / leaf
        if destination not in staged:
            raise ValueError("Traefik sentinel artifact was not staged")
        proof["files"][name] = str(destination)


def native_config_artifact(runtime_root):
    """Validate the fixed generated snapshot before any artifact is relocated."""
    result = runtime_root / RESULT_LEAF
    if not optional_source_exists(result):
        if optional_source_exists(runtime_root / config_snapshot.LEAF):
            raise ValueError("Native config snapshot requires its source result")
        return None
    summary = json.loads(config_snapshot.read_regular(result, 2 * 1024 * 1024))
    lifecycle = summary.get("hostruntime_observations", {})
    reference = lifecycle.get("config", {}).get("native_config_snapshot")
    path = runtime_root / config_snapshot.LEAF
    required = lifecycle.get("host_profile") == "native-middleware"
    if reference is None and not optional_source_exists(path) and not required:
        return None
    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise ValueError("Native config snapshot reference is missing")
    if reference["path"] != str(path):
        raise ValueError("Native config snapshot references a foreign path")
    data = config_snapshot.read_regular(path, config_snapshot.MAX_SNAPSHOT_BYTES)
    if reference["sha256"] != hashlib.sha256(data).hexdigest():
        raise ValueError("Native config snapshot digest differs")
    snapshot = config_snapshot.decode_snapshot(data, {key: lifecycle.get(key) for key in config_snapshot.IDENTITY})
    context = snapshot["context"]
    if context["runtime_root"] != str(runtime_root) or context["phase4_mode"] != lifecycle.get("phase4_mode"):
        raise ValueError("Native config snapshot runtime or mode differs")
    hashes = {role: record["sha256"] for role, record in snapshot["configs"].items()}
    if hashes != lifecycle.get("config", {}).get("effective_config_sha256"):
        raise ValueError("Native config snapshot differs from loaded config inventory")
    return reference



def unique_json_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Native runtime value artifact contains duplicate fields")
        value[key] = item
    return value


def native_runtime_value_artifact(runtime_root):
    """Bind fixed diagnostic bytes without promoting their partial claims."""
    result = runtime_root / RESULT_LEAF
    path = runtime_root / NATIVE_RUNTIME_VALUES_LEAF
    if not optional_source_exists(result):
        if optional_source_exists(path):
            raise ValueError("Native runtime values require their source result")
        return None
    summary = json.loads(config_snapshot.read_regular(result, 2 * 1024 * 1024),
                         object_pairs_hook=unique_json_object)
    if not isinstance(summary, dict):
        raise ValueError("Native runtime value source result must be an object")
    lifecycle = summary.get("hostruntime_observations", {})
    if not isinstance(lifecycle, dict):
        raise ValueError("Native runtime value lifecycle must be an object")
    reference = summary.get("native_runtime_value_receipts")
    required = (lifecycle.get("host_profile") == "native-middleware"
                and lifecycle.get("phase4_mode") == "safe")
    if reference is None and not optional_source_exists(path) and not required:
        return None
    if not isinstance(reference, dict) or set(reference) != {"path", "sha256"}:
        raise ValueError("Native runtime value receipt reference is missing")
    if reference["path"] != str(path):
        raise ValueError("Native runtime value receipt references a foreign path")
    data = config_snapshot.read_regular(path, MAX_NATIVE_RUNTIME_VALUES_BYTES)
    if reference["sha256"] != hashlib.sha256(data).hexdigest():
        raise ValueError("Native runtime value receipt digest differs")
    envelope = json.loads(data, object_pairs_hook=unique_json_object)
    validate_native_runtime_value_envelope(envelope, lifecycle)
    return dict(reference)


def validate_native_runtime_value_envelope(envelope, lifecycle):
    fields = {"schema_version", "kind", "run_id", "source_revision", "framework_revision", "selection", "roles"}
    if not isinstance(envelope, dict) or set(envelope) != fields | set(NATIVE_RUNTIME_UNATTESTED):
        raise ValueError("Native runtime value receipt envelope differs")
    if (type(envelope["schema_version"]) is not int or envelope["schema_version"] != 1
            or envelope["kind"] != "native-runtime-value-receipts"
            or any(envelope.get(key) != lifecycle.get(key) for key in config_snapshot.IDENTITY)
            or any(envelope[key] is not False for key in NATIVE_RUNTIME_UNATTESTED)
            or not isinstance(envelope["selection"], dict)
            or not isinstance(envelope["roles"], dict) or set(envelope["roles"]) != {"engine", "traefik"}
            or any(not isinstance(value, dict) for value in envelope["roles"].values())):
        raise ValueError("Native runtime value receipt identity or partial claims differ")


def relocate_native_runtime_value_reference(raw_root, reference, staged):
    if reference is None:
        return
    target = raw_root / "traefik-source" / NATIVE_RUNTIME_VALUES_LEAF
    if target not in staged:
        raise ValueError("Native runtime value receipt was not staged")
    data = config_snapshot.read_regular(target, MAX_NATIVE_RUNTIME_VALUES_BYTES)
    if hashlib.sha256(data).hexdigest() != reference["sha256"]:
        raise ValueError("Staged Native runtime value receipt digest differs")
    result = raw_root / "traefik-source/result.json"
    summary = json.loads(config_snapshot.read_regular(result, 2 * 1024 * 1024),
                         object_pairs_hook=unique_json_object)
    if summary.get("native_runtime_value_receipts") != reference:
        raise ValueError("Staged Native runtime value source reference differs")
    summary["native_runtime_value_receipts"]["path"] = str(target)
    write_runtime_artifact_text_atomic(raw_root, result, json.dumps(summary, sort_keys=True) + "\n",
                                       "Native runtime value result reference")


def relocate_traefik_observations(runtime_root, raw_root, observations, result, staged):
    rows = [json.loads(line) for line in observations.read_text().splitlines() if line.strip()]
    expected_events = str(runtime_root / "logs/events.jsonl")
    for row in rows:
        if row.get("decision_log_path") != expected_events:
            raise ValueError("Traefik observation references a foreign event stream")
        row["decision_log_path"] = str(raw_root / "traefik-source/events.jsonl")
        relocate_sentinel_proof(row, runtime_root, raw_root, staged)
    summary = json.loads(result.read_text())
    if summary.get("probe_observations_path") != str(runtime_root / PROBE_OBSERVATIONS_LEAF):
        raise ValueError("Traefik summary references a foreign observation stream")
    summary["probe_observations_path"] = str(observations)
    observations.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    result.write_text(json.dumps(summary, sort_keys=True) + "\n")


def stage_traefik_runtime_artifacts(build_root_value: Path, raw_root_value: Path) -> tuple[Path, ...]:
    """Move the fixed Traefik result and event stream into the raw run."""

    build_root = prepare_verified_runtime_artifact_root(build_root_value)
    raw_root = prepare_verified_runtime_artifact_root(raw_root_value)
    if (
        build_root == raw_root
        or is_under(build_root, raw_root)
        or is_under(raw_root, build_root)
    ):
        raise ValueError("Traefik build and raw roots must remain separate")
    runtime_root = build_root / TRAEFIK_RUNTIME_DIRECTORY

    if not optional_source_exists(runtime_root):
        return ()
    # Validate the fixed source directory even when an expected leaf is absent:
    # a dangling directory symlink must not silently look like no evidence.
    runtime_artifact_path(
        build_root,
        runtime_root / ".stage-probe",
        "Traefik runtime artifact directory",
    )
    logs_root = runtime_root / "logs"
    if optional_source_exists(logs_root):
        runtime_artifact_path(
            build_root,
            logs_root / ".stage-probe",
            "Traefik runtime event directory",
        )

    runtime_values_reference = native_runtime_value_artifact(runtime_root)
    config_reference = native_config_artifact(runtime_root)
    staged: list[Path] = []
    for source_relative, destination_relative, label in TRAEFIK_ARTIFACTS:
        source = runtime_root / source_relative
        if not optional_source_exists(source):
            continue
        staged.append(
            move_runtime_artifact_atomic(
                build_root,
                source,
                raw_root,
                raw_root / destination_relative,
                label,
            )
        )
    # Relocation changes only the two fixed producer references, after all
    # descriptor-validated moves succeeded. Caller-controlled paths are rejected.
    observations = raw_root / "traefik-source" / PROBE_OBSERVATIONS_LEAF
    result = raw_root / "traefik-source/result.json"
    if observations in staged:
        relocate_traefik_observations(runtime_root, raw_root, observations, result, staged)
    if config_reference is not None:
        summary = json.loads(result.read_text())
        summary["hostruntime_observations"]["config"]["native_config_snapshot"]["path"] = str(
            raw_root / "traefik-source" / config_snapshot.LEAF)
        result.write_text(json.dumps(summary, sort_keys=True) + "\n")
    relocate_native_runtime_value_reference(raw_root, runtime_values_reference, staged)
    return tuple(staged)


def argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-root", required=True, type=Path)
    parser.add_argument("--raw-root", required=True, type=Path)
    return parser


def main() -> int:
    parser = argument_parser()
    args = parser.parse_args()
    try:
        stage_traefik_runtime_artifacts(args.build_root, args.raw_root)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
