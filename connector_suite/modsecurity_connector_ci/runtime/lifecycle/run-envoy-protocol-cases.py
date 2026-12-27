#!/usr/bin/env python3
"""Run the selected, native Envoy transport cases and publish source rows."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from connector_suite.adapters.envoy.harness import envoy_h1_event_boundary
from connector_suite.adapters.envoy.harness import envoy_h1_event_json_budget
from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle
from connector_suite.adapters.envoy.harness import envoy_h1_phase2_lifecycle
from connector_suite.adapters.envoy.harness import envoy_h1_sequence_lifecycle
from connector_suite.adapters.envoy.harness import envoy_h1_strict_lifecycle
from connector_suite.adapters.envoy.harness import envoy_h2_lifecycle_evidence
from modsecurity_connector_ci.runtime.lifecycle import envoy_configtest_evidence, envoy_protocol_cases


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("connector-root", "framework-root", "runtime-root", "envoy", "service", "rules", "plan"):
        parser.add_argument("--" + field, type=Path, required=True)
    for field in ("run-id", "parent-revision", "framework-revision"):
        parser.add_argument("--" + field, required=True)
    return parser.parse_args()


def native_command(args, root, protocol, native_case, envoy_sha256):
    common = [
        "--connector-root", str(args.connector_root),
        "--framework-root", str(args.framework_root),
        "--runtime-root", str(root),
        "--envoy", str(args.envoy),
        "--service", str(args.service),
        "--connector-revision", args.parent_revision,
        "--framework-revision", args.framework_revision,
    ]
    if protocol == "h2":
        module = "connector_suite.adapters.envoy.harness.envoy_h2_acceptance"
        mode = "strict" if native_case == "phase4_strict" else "safe"
        options = ["--lifecycle-run-id", args.run_id, "--case", native_case, "--late-action-policy", mode]
    else:
        options = ["--run-id", args.run_id, "--rules", str(args.rules), "--host-sha256", envoy_sha256]
        if native_case == "strict":
            module = "connector_suite.adapters.envoy.harness.envoy_h1_strict_lifecycle"
        elif native_case == "phase1":
            module = "connector_suite.adapters.envoy.harness.envoy_h1_phase1_lifecycle"
        elif native_case in envoy_h1_event_boundary.CASES:
            module = "connector_suite.adapters.envoy.harness.envoy_h1_event_boundary"
            options += ["--scenario", native_case]
        elif native_case == "phase2":
            module = "connector_suite.adapters.envoy.harness.envoy_h1_phase2_lifecycle"
        else:
            module = "connector_suite.adapters.envoy.harness.envoy_h1_sequence_lifecycle"
            options += ["--scenario", native_case]
    return [sys.executable, "-P", "-B", "-m", module, *common, *options]


def selected_transports(plan):
    selected = {row["case_id"] for row in plan["cases"] if row["selection_status"] == "SELECTED"}
    groups = {}
    for case_id, (native_case, *_details) in envoy_protocol_cases.H2_CASES.items():
        if case_id in selected:
            groups.setdefault(("h2", native_case), []).append(case_id)
    for case_id in envoy_protocol_cases.H1_CASES:
        if case_id in selected:
            groups.setdefault(("http1", "strict"), []).append(case_id)
    for case_id, (scenario, *_details) in envoy_protocol_cases.H1_LIFECYCLE_CASES.items():
        if case_id in selected:
            groups.setdefault(("http1", scenario), []).append(case_id)
    phase1_cases = [case_id for case_id in envoy_protocol_cases.phase1_probe_cases() if case_id in selected]
    if phase1_cases:
        groups[("http1", "phase1")] = phase1_cases
    if envoy_protocol_cases.P2_SPLIT_CASE in selected:
        groups[("http1", "phase2")] = [envoy_protocol_cases.P2_SPLIT_CASE]
    for case_id in envoy_h1_event_boundary.CASES:
        if case_id in selected:
            groups[("http1", case_id)] = [case_id]
    return groups


def bundle_hashes(args, root, protocol, native_case):
    if protocol == "h2":
        return envoy_h2_lifecycle_evidence.digest_files(envoy_h2_lifecycle_evidence.read_bundle(root, native_case))
    if native_case == "phase1":
        return envoy_h1_phase1_lifecycle.sealed_files(root, None)[1]
    if native_case == envoy_h1_event_json_budget.CASE:
        return envoy_h1_phase1_lifecycle.sealed_files(root, None, files=envoy_h1_event_json_budget.FILES)[1]
    if native_case in envoy_h1_event_boundary.CASES:
        return envoy_h1_phase1_lifecycle.sealed_files(root, None, files=envoy_h1_event_boundary.FILES)[1]
    identity = {"run_id": args.run_id, "parent_revision": args.parent_revision,
                "framework_revision": args.framework_revision}
    if native_case == "strict":
        return envoy_h1_strict_lifecycle.validate_bundle(root, **identity)["sha256"]
    if native_case == "phase2":
        return envoy_h1_phase2_lifecycle.validate_bundle(root, **identity)["sha256"]
    return envoy_h1_sequence_lifecycle.validate_bundle(root, scenario=native_case, **identity)["sha256"]


def attach_case_bundle(row, args, root, hashes, audit_catalog):
    if row["case_id"] in audit_catalog:
        try:
            envoy_protocol_cases.validate_bundle(
                root, audit_catalog[row["case_id"]], args.run_id, args.parent_revision,
                args.framework_revision, hashes,
            )
        except (OSError, ValueError, TypeError, KeyError) as error:
            row.update(status="FAIL", reason=str(error))
            return
    row.update(
        protocol_bundle=str(root), protocol_bundle_sha256=hashes,
        protocol_source_revisions={"parent": args.parent_revision, "framework": args.framework_revision},
    )


def run_group(args, protocol, native_case, case_ids, envoy_sha256, audit_catalog):
    root = args.runtime_root / f"{protocol}-{native_case}"
    command = native_command(args, root, protocol, native_case, envoy_sha256)
    with (args.runtime_root / f"{root.name}.log").open("xb") as log:
        status = subprocess.run(["timeout", "--kill-after=5s", "90s", *command],
                                stdout=log, stderr=subprocess.STDOUT, check=False).returncode
    hashes = None
    reason = f"native Envoy {protocol} probe exit {status}"
    if status == 0:
        try:
            hashes = bundle_hashes(args, root, protocol, native_case)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            status = 1
            reason = f"native Envoy {protocol} evidence validation failed: {exc}"
    rows = []
    for case_id in case_ids:
        rows.append({
            "case_id": case_id, "connector": "envoy", "integration_mode": "ext_proc",
            "run_id": args.run_id, "status": "FAIL" if status else "PASS",
            "live_executed": status == 0, "promotion_allowed": False,
            "reason": reason,
        })
    if hashes is None:
        return rows
    for row in rows:
        attach_case_bundle(row, args, root, hashes, audit_catalog)
    return rows


def main():
    args = arguments()
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    if plan.get("connector") != "envoy" or plan.get("artifact_profile") != "full_lifecycle":
        raise ValueError("Envoy transport driver requires the native full-lifecycle plan")
    root = args.runtime_root
    if (not root.is_absolute() or root.resolve() != root
            or any(root.is_relative_to(path.resolve()) for path in (args.connector_root, args.framework_root))):
        raise ValueError("Envoy transport runtime root is invalid")
    root.mkdir(mode=0o700)
    with args.envoy.open("rb") as binary:
        envoy_sha256 = hashlib.file_digest(binary, "sha256").hexdigest()
    groups = selected_transports(plan)
    audit_catalog = {}
    audit_cases = {*envoy_protocol_cases.phase1_probe_cases(), *envoy_h1_event_boundary.CASES}
    selected_audit_cases = audit_cases.intersection(case_id for rows in groups.values() for case_id in rows)
    if selected_audit_cases:
        catalog_file = args.framework_root / "tests/cases/no-crs-baseline/catalog.json"
        catalog = json.loads(catalog_file.read_text(encoding="utf-8"))
        audit_catalog = {case["case_id"]: case for case in catalog["cases"]
                         if case["case_id"] in selected_audit_cases}
        if set(audit_catalog) != selected_audit_cases:
            raise ValueError("Selected Envoy audit case is missing from the catalog")
    with (root / "results.jsonl").open("x", encoding="utf-8") as results:
        selected = {row["case_id"]: row for row in plan["cases"] if row["selection_status"] == "SELECTED"}
        selected_config = selected.get(envoy_configtest_evidence.CASE_ID)
        if selected_config is not None:
            if selected_config.get("config_invocation") != envoy_configtest_evidence.CONTRACT:
                raise ValueError("Selected Envoy configuration case lacks the exact native contract")
            try:
                row = envoy_configtest_evidence.run(args, root / "event-directory", envoy_sha256)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                row = {"case_id": envoy_configtest_evidence.CASE_ID, "connector": "envoy",
                       "integration_mode": "ext_proc", "run_id": args.run_id, "status": "FAIL",
                       "reason": f"native Envoy configuration probe failed: {error}"}
            results.write(json.dumps(row, sort_keys=True) + "\n")
        for (protocol, native_case), case_ids in groups.items():
            for row in run_group(args, protocol, native_case, case_ids, envoy_sha256, audit_catalog):
                results.write(json.dumps(row, sort_keys=True) + "\n")
            results.flush()


if __name__ == "__main__":
    main()
