#!/usr/bin/env python3
"""Explicit prepared SPOP/HTX H1 observer dispatch with conservative NoCRS retention."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from modsecurity_test_framework import haproxy_spop_h1_admission as contract
from modsecurity_test_framework.connector_context import connector_root, load_source, test_root
from modsecurity_connector_ci.lib.runtime_path_utils import prepare_verified_runtime_artifact_root

LIFECYCLE = "connector_suite/modsecurity_connector_ci/runtime/lifecycle/"


def require(value, message):
    if not value:
        raise ValueError(message)


def required_path(environment, name):
    value = environment.get(name, "")
    require(isinstance(value, str) and value, name + " is required explicitly")
    path = Path(value)
    require(path.is_absolute() and str(path) == value and ".." not in path.parts,
            name + " must be a canonical absolute path")
    require(not any(item.is_symlink() for item in (path, *path.parents)), name + " cannot contain symlinks")
    return path


def context_from_environment(environment):
    require(environment.get("ON_DEMAND_TESTS") == "1", "explicit ON_DEMAND_TESTS=1 required")
    require(environment.get("NO_CRS_SELECTION_PROFILE") == contract.SELECTION_PROFILE,
            "explicit SPOP H1 observer selection required")
    require(environment.get("NO_CRS_ARTIFACT_PROFILE", "generic") == "generic",
            "SPOP H1 test observer cannot use full_lifecycle artifacts")
    require(not environment.get("FIVE_CONNECTOR_PROFILE") and not environment.get("FULL_LIFECYCLE_HOST_PROFILE")
            and not environment.get("FULL_LIFECYCLE_EXECUTED_TARGET"), "conflicting selected host route")
    require(environment.get("NO_CRS_DOWNSTREAM_PROTOCOL", "http1") == "http1"
            and environment.get("NO_CRS_PROTOCOL_CLIENT", "0") == "0", "SPOP H1 observer requires http1")
    parent, framework = connector_root(), test_root()
    require(framework == Path(__file__).resolve().parents[4], "named SPOP H1 Framework checkout mismatch")
    observer = load_source(framework / contract.OBSERVER_RELATIVE)
    run_id = observer.evidence.validate_run_id(environment.get("NO_CRS_RUN_ID", ""))
    haproxy = required_path(environment, "HAPROXY_SPOP_H1_HTX_MANIFEST")
    spoa = required_path(environment, "HAPROXY_SPOP_H1_SPOA_MANIFEST")
    selected = observer.PREPARED.validate_observer_pair(parent, framework, haproxy, spoa)
    run_base = required_path(environment, "RUNTIME_RUN_ROOT")
    log_base = required_path(environment, "RUNTIME_LOG_ROOT")
    evidence = required_path(environment, "EVIDENCE_ROOT")
    sockets = required_path(environment, "HAPROXY_SPOP_H1_SOCKET_ROOT")
    raw = run_base / "haproxy" / run_id
    canonical = evidence / "haproxy" / run_id
    logs = log_base / "haproxy" / run_id
    require(log_base != run_base and log_base.parent == run_base.parent,
            "SPOP H1 raw/log roots must be distinct siblings")
    for left, right in ((raw, canonical), (raw, sockets), (canonical, sockets),
                        (raw, logs), (canonical, logs), (sockets, logs)):
        require(left != right and not left.is_relative_to(right) and not right.is_relative_to(left),
                "distinct SPOP H1 raw, canonical and socket roots required")
    require(all(len(os.fsencode(sockets / case / "m.sock")) < 100 for case in observer.CASES),
            "SPOP H1 private socket path too long")
    return argparse.Namespace(parent=parent, framework=framework, observer=observer, admission=selected,
                              run_id=run_id, raw=raw, canonical=canonical, sockets=sockets,
                              log_root=logs)


def prepare_directories(context):
    for path in (context.raw, context.log_root):
        prepare_verified_runtime_artifact_root(path)
        path.chmod(0o700)


def run_host(context):
    """Use the original owner/cleanup implementation in the same process."""
    if context.raw.exists():
        require({path.name for path in context.raw.iterdir()} <= {"effective-capabilities.json"},
                "SPOP H1 host raw root already contains runtime evidence")
    require(not (context.raw / "observer").exists() and not context.sockets.exists(),
            "SPOP H1 host requires fresh observer/socket roots")
    prepare_directories(context)
    args = argparse.Namespace(connector_root=context.parent, framework_root=context.framework,
                              runtime_root=context.raw / "observer", socket_root=context.sockets,
                              run_id=context.run_id)
    return context.observer.produce_run(args, context.admission)


def write_json(path, value):
    with path.open("x") as output:
        json.dump(value, output, sort_keys=True, indent=2)
        output.write("\n")
    path.chmod(0o600)


def collect_host(context):
    collector = load_source(context.framework / (LIFECYCLE + "collect-no-crs-source.py"))
    receipt = context.raw / "observer/h1-observer.json"
    source = context.raw / "source-result.json"
    require(collector.main([
        "--connector", "haproxy", "--stage-rc", "0", "--framework-root", str(context.framework),
        "--catalog", str(context.framework / "tests/cases/no-crs-baseline/catalog.json"),
        "--allowed-source-root", str(context.raw), "--allowed-log-root", str(context.log_root),
        "--spop-h1-observer-receipt", str(receipt),
        "--spop-h1-observer-sha256", context.observer.PREPARED.digest(receipt),
        "--spop-h1-observer-profile", contract.SELECTION_PROFILE, "--output", str(source),
    ]) == 0, "SPOP H1 observer collection failed")
    return source


def run_named(context):
    require(not context.raw.exists() and not context.canonical.exists() and not context.sockets.exists()
            and not context.log_root.exists(),
            "named SPOP H1 run requires fresh raw, canonical and socket roots")
    prepare_directories(context)
    resolver = load_source(context.framework / (LIFECYCLE + "resolve-full-lifecycle-profile.py"))
    baseline = load_source(context.framework / "ci/checks/catalog/no_crs_baseline.py")
    original = json.loads((context.parent / "connectors/haproxy/capabilities.json").read_text())
    capabilities = context.raw / "effective-capabilities.json"
    write_json(capabilities, resolver.effective_manifest(original, contract.HOST_PROFILE))
    common = ["--connector-root", str(context.parent), "--capabilities", str(capabilities)]
    require(baseline.main([
        "init", "--connector", "haproxy", "--run-dir", str(context.canonical), "--run-id", context.run_id,
        "--artifact-profile", "generic", "--downstream-protocol", "http1",
        "--selection-profile", contract.SELECTION_PROFILE, "--host-profile", contract.HOST_PROFILE,
        "--executed-target", contract.EXECUTED_TARGET, *common,
    ]) == 0, "named SPOP H1 canonical init failed")
    try:
        run_host(context)
        source = collect_host(context)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        baseline.main(["finalize", "--run-dir", str(context.canonical), "--stage-rc", "1", *common])
        raise
    require(baseline.main(["finalize", "--run-dir", str(context.canonical), "--stage-rc", "0",
                           "--source-result", str(source), *common]) == 0, "named SPOP H1 finalization failed")
    require(baseline.main(["validate", "--evidence-root", str(context.canonical), "--connector", "haproxy",
                           "--connector-root", str(context.parent), "--check", "all"]) == 0,
            "named SPOP H1 retained validation failed")
    result = json.loads((context.canonical / "result.json").read_text())
    require(result["status"] == "NOT_EXECUTED" and result["cases_passed"] == 0,
            "named observer cannot claim canonical lifecycle PASS")
    return {"status": result["status"], "selection_profile": contract.SELECTION_PROFILE,
            "producer_identity": "test_only_observer", "canonical_run": str(context.canonical)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("run", "host"))
    args = parser.parse_args(argv)
    try:
        context = context_from_environment(os.environ)
        result = run_named(context) if args.mode == "run" else run_host(context)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("named SPOP H1 observer failed: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
