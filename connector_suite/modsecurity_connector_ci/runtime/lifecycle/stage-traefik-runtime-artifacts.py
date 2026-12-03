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
import json
import os
from pathlib import Path
import sys


CI_LIB = source_path('ci') / "lib"


from modsecurity_connector_ci.lib.runtime_path_utils import is_under, move_runtime_artifact_atomic, prepare_verified_runtime_artifact_root, runtime_artifact_path


PROBE_OBSERVATIONS_LEAF = "probe-observations.jsonl"
TRAEFIK_RUNTIME_DIRECTORY = Path("traefik-runtime")
TRAEFIK_ARTIFACTS = (
    *((Path("logs") / leaf, Path("traefik-source") / leaf, "Traefik sentinel " + leaf)
      for leaf in ("phase4-audit.log", "phase4-base-rules.conf", "phase4-probe-rules.conf")),
    (Path(PROBE_OBSERVATIONS_LEAF), Path("traefik-source") / PROBE_OBSERVATIONS_LEAF, "Traefik client observations"),
    (Path("result.json"), Path("traefik-source") / "result.json", "Traefik result"),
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
