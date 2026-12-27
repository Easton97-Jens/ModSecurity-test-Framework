#!/usr/bin/env python3
"""Explicit prepared SPOP/HTX H1 observer dispatch with conservative NoCRS retention."""
from __future__ import annotations

import argparse
from copy import deepcopy
import ctypes
import json
import os
from pathlib import Path
import re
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


EARNED_CAPABILITIES = ("late_intervention_abort", "first_byte_before_response_end", "response_body_limits")


def admit_host_originals(context):
    root = context.raw / "observer"
    receipt_sha = context.observer.PREPARED.digest(root / contract.OBSERVER_FILENAME)
    proof = contract.admit_original_receipt(root, parent=context.parent, framework=context.framework,
        run_id=context.run_id, receipt_sha256=receipt_sha, selection_profile=contract.SELECTION_PROFILE)
    require(proof.get("status") == "PASS" and proof.get("canonical_import") == "PASS"
            and not proof.get("pending_obligations")
            and set(proof.get("canonical_cases", {})) == set(contract.CANONICAL_CASES)
            and proof.get("source_identities") == context.admission["source_identities"],
            "complete source-bound original SPOP H1 evidence required before capability selection")
    return proof


def earned_manifest(base, proof, context):
    """Enable only the three operations proved by this exact completed host run."""
    output = deepcopy(base)
    require(output.get("integration_mode") == contract.INTEGRATION_MODE,
            "named SPOP H1 capability profile mismatch")
    binding = "; ".join(("receipt=" + proof["receipt_sha256"], "run=" + context.run_id,
                         "profile=" + contract.SELECTION_PROFILE,
                         *[key + "=" + value for key, value in sorted(proof["source_identities"].items())]))
    for name in EARNED_CAPABILITIES:
        require(name in output["capabilities"], "named SPOP H1 capability is undeclared: " + name)
        output["capabilities"][name] = {"state": "implemented_not_asserted",
            "reason": "Exact original native H1 operation admitted before init; canonical PASS is still required; " + binding}
    conservative_note = ("Selected " + contract.HOST_PROFILE
                         + "; test_only_observer; no canonical case projection or lifecycle PASS.")
    earned_note = ("Selected " + contract.HOST_PROFILE
                   + "; test_only_observer; canonical promotion requires the sealed exact receipt/source "
                     "and all eight original validations; " + binding)
    output["host_model_constraints"] = [earned_note if note == conservative_note else note
                                        for note in output.get("host_model_constraints", [])]
    return output


def native_versions(context):
    """Read versions from the exact admitted binary and native library."""
    entry = context.admission["build_manifests"]["haproxy"]
    path = Path(entry["path"])
    require(context.observer.PREPARED.digest(path) == entry["sha256"], "native version build manifest changed")
    manifest = json.loads(context.observer.evidence._regular_bytes(path))
    binary = context.admission["binaries"]["haproxy"]
    require(context.observer.PREPARED.digest(Path(binary)) == manifest["binary_sha256"],
            "native version HAProxy binary changed")
    result = subprocess.run([binary, "-v"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=5, check=True)
    require(len(result.stdout) <= 16384, "native HAProxy version output exceeds bound")
    host = re.search(r"^HAProxy version (\d[\w.+-]*)[ \r\n]", result.stdout, re.ASCII | re.MULTILINE)
    require(host is not None, "concrete admitted HAProxy version missing")
    library = Path(manifest["modsecurity_library"])
    require(context.observer.PREPARED.digest(library) == manifest["modsecurity_library_sha256"],
            "native version ModSecurity library changed")
    try:
        api = ctypes.CDLL(str(library))
        initialize = api.msc_init
        initialize.argtypes, initialize.restype = [], ctypes.c_void_p
        identity = api.msc_who_am_i
        identity.argtypes, identity.restype = [ctypes.c_void_p], ctypes.c_char_p
        cleanup = api.msc_cleanup
        cleanup.argtypes, cleanup.restype = [ctypes.c_void_p], None
        instance = initialize()
        require(bool(instance), "native ModSecurity version instance missing")
        try:
            raw = identity(instance)
        finally:
            cleanup(instance)
    except (OSError, AttributeError) as error:
        raise ValueError("native ModSecurity version API unavailable") from error
    require(isinstance(raw, bytes) and len(raw) <= 1024, "bounded native ModSecurity version missing")
    engine = re.search(r"ModSecurity v(\d[\w.+-]*)", raw.decode("ascii"), re.ASCII)
    require(engine is not None, "concrete admitted ModSecurity version missing")
    return {"host_version": host[1], "libmodsecurity_version": engine[1],
            "run_id": context.run_id, "source_identities": context.admission["source_identities"],
            "build_manifest_sha256": entry["sha256"], "binary_sha256": manifest["binary_sha256"],
            "modsecurity_library_sha256": manifest["modsecurity_library_sha256"],
            "host_output_sha256": context.observer.digest(result.stdout.encode()),
            "engine_output_sha256": context.observer.digest(raw)}


def initialize_canonical(context, baseline, common, versions):
    host_version = versions["host_version"] if versions else ""
    engine_version = versions["libmodsecurity_version"] if versions else ""
    require(baseline.main([
        "init", "--connector", "haproxy", "--run-dir", str(context.canonical), "--run-id", context.run_id,
        "--artifact-profile", "generic", "--downstream-protocol", "http1",
        "--selection-profile", contract.SELECTION_PROFILE, "--host-profile", contract.HOST_PROFILE,
        "--executed-target", contract.EXECUTED_TARGET,
        "--host-version", host_version, "--libmodsecurity-version", engine_version, *common,
    ]) == 0, "named SPOP H1 canonical init failed")


def run_named(context):
    require(not context.raw.exists() and not context.canonical.exists() and not context.sockets.exists()
            and not context.log_root.exists(), "named SPOP H1 run requires fresh raw, canonical and socket roots")
    prepare_directories(context)
    resolver = load_source(context.framework / (LIFECYCLE + "resolve-full-lifecycle-profile.py"))
    baseline = load_source(context.framework / "ci/checks/catalog/no_crs_baseline.py")
    original = json.loads((context.parent / "connectors/haproxy/capabilities.json").read_text())
    conservative = resolver.effective_manifest(original, contract.HOST_PROFILE)
    selected, proof, versions, failure = conservative, None, None, None
    try:
        run_host(context)
        proof = admit_host_originals(context)
        versions = native_versions(context)
        require(versions["run_id"] == context.run_id
                and versions["source_identities"] == context.admission["source_identities"]
                and versions["build_manifest_sha256"] == context.admission["build_manifests"]["haproxy"]["sha256"],
                "native version evidence differs from admitted source/run/build")
        selected = earned_manifest(conservative, proof, context)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        failure, versions = error, None
    version_log = context.raw / "native-versions.json"
    if failure is None:
        write_json(version_log, versions)
    capabilities = context.raw / "effective-capabilities.json"
    write_json(capabilities, selected)
    common = ["--connector-root", str(context.parent), "--capabilities", str(capabilities)]
    initialize_canonical(context, baseline, common, versions)
    if failure is not None:
        baseline.main(["finalize", "--run-dir", str(context.canonical), "--stage-rc", "1", *common])
        raise failure
    try:
        source = collect_host(context)
        payload = json.loads(source.read_text())
        require(payload["spop_h1_observer_receipt"]["receipt_sha256"] == proof["receipt_sha256"],
                "named SPOP H1 original receipt changed after capability selection")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        baseline.main(["finalize", "--run-dir", str(context.canonical), "--stage-rc", "1", *common])
        raise
    require(baseline.main(["finalize", "--run-dir", str(context.canonical), "--stage-rc", "0",
                           "--source-result", str(source), "--source-log", "native_versions=" + str(version_log),
                           *common]) == 0, "named SPOP H1 finalization failed")
    require(baseline.main(["validate", "--evidence-root", str(context.canonical), "--connector", "haproxy",
                           "--connector-root", str(context.parent), "--check", "all"]) == 0,
            "named SPOP H1 retained validation failed")
    result = json.loads((context.canonical / "result.json").read_text())
    require(result["status"] == "PASS" and result["cases_passed"] == len(contract.CANONICAL_CASES)
            and result["cases_not_executed"] == 0
            and result["spop_h1_observer_receipt"]["receipt_sha256"] == proof["receipt_sha256"],
            "named SPOP H1 requires eight canonical cases revalidated against exact originals")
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
