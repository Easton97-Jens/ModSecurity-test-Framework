"""Closed opt-in admission of original H1 SPOP companion observer receipts.

This contract preserves incomplete lifecycle obligations while transporting
original receipts. Canonical lifecycle selection and native host dispatch remain
separate integration work; the transport itself cannot promote a lifecycle PASS.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess

from modsecurity_test_framework.connector_context import load_source

SELECTION_PROFILE = "haproxy_spop_h1_observer_v1"
HOST_PROFILE = "spop-htx-h1-test-observer"
INTEGRATION_MODE = "spoe-spop-response-companion-h1-observer"
EXECUTED_TARGET = "on-demand-haproxy-spop-htx-h1"
ADMISSION_FILENAME = "admission.json"
OBSERVER_FILENAME = "h1-observer.json"
PENDING_OBLIGATIONS = (
    "phase4_strict",
    "phase4_reject",
)
RECEIPT_SHA256 = re.compile(r"[0-9a-f]{64}")
OBSERVER_RELATIVE = Path("connector_suite/adapters/haproxy/harness/combined_spop_htx/observer_h1.py")


def admit_original_receipt(root: Path, *, parent: Path, framework: Path,
                           run_id: str, receipt_sha256: str,
                           selection_profile: str) -> dict:
    """Reopen the original observer proof and return its bounded obligations."""
    if selection_profile != SELECTION_PROFILE:
        raise ValueError("explicit SPOP H1 observer selection profile required")
    if not isinstance(receipt_sha256, str) or RECEIPT_SHA256.fullmatch(receipt_sha256) is None:
        raise ValueError("original SPOP H1 receipt SHA256 required")
    framework = Path(framework)
    selected_framework = Path(__file__).resolve().parent.parent
    if framework != selected_framework or framework != framework.resolve():
        raise ValueError("SPOP H1 admission Framework checkout mismatch")
    observer = load_source(framework / OBSERVER_RELATIVE)
    observer.evidence.validate_run_id(run_id)
    result = observer.validate_run(Path(root), parent=Path(parent), framework=framework,
                                   run_id=run_id, expected_receipt_sha256=receipt_sha256)
    return _projection(observer, result, parent, framework, run_id, receipt_sha256)


def _projection(observer, result, parent, framework, run_id, receipt_sha256):
    expected = [observer.PROFILE + "_" + case for case in observer.CASES]
    actual = result.get("results", [])
    if (result.get("profile") != observer.PROFILE or result.get("run_id") != run_id
            or result.get("status") != "PASS"
            or result.get("producer_identity") != "test_only_observer"
            or result.get("active_inventory_promotion") != "not_performed"
            or [case.get("case_id") for case in actual] != expected):
        raise ValueError("SPOP H1 observer admission identity or cases differ")
    measured = {}
    for case, record in zip(observer.CASES, actual):
        name, measurement = _measured_obligation(observer, case, record)
        measured[name] = measurement
    return {
        "schema_version": 1, "selection_profile": SELECTION_PROFILE,
        "status": "NOT_EXECUTED", "result_scope": "observer_receipt_admission",
        "producer_identity": "test_only_observer", "run_id": run_id,
        "receipt_sha256": receipt_sha256,
        "source_identities": observer.evidence.source_identities(Path(parent), framework),
        "measured_obligations": measured,
        "pending_obligations": dict.fromkeys(PENDING_OBLIGATIONS, "NOT_EXECUTED"),
        "canonical_import": "NOT_EXECUTED", "active_inventory_promotion": "not_performed",
    }


def _request_control(record, case):
    required = {"request_deny_with_legitimate_control": True,
                "same_transaction_companion_join": False,
                "legitimate_followup_companion_join": True,
                "target_phase": int(case[-1]),
                "target_rule_id": 1100001 if case == "phase1" else 1100101,
                "target_upstream_absent": True, "target_response_lease_absent": True,
                "same_tcp_connection": False}
    if any(type(record.get(key)) is not type(value) or record.get(key) != value
           for key, value in required.items()):
        raise ValueError("SPOP H1 original request denial control is incomplete")
    return required


def _measured_obligation(observer, case, record):
    if (record.get("status") != "PASS"
            or record.get("legitimate_followup_status") != 200
            or (record.get("first_byte_before_eos") is not True if case in ("phase4_safe", "phase4_off")
                else record.get("first_byte_before_eos") != "NOT_MEASURED")
            or record.get("generic_catalog_promotion") != "not_performed"):
        raise ValueError("SPOP H1 observer obligation is incomplete")
    request_control = case in observer.REQUEST_CASES
    if request_control:
        required = _request_control(record, case)
    elif record.get("same_transaction_companion_join") is not True:
        raise ValueError("SPOP H1 response companion join is incomplete")
    if case == "phase4_off" and (record.get("effective_phase4_mode") != "off"
                                  or record.get("same_tcp_connection") is not True):
        raise ValueError("SPOP H1 Off mode or followup connection identity is incomplete")
    obligation = case + ("_deny_with_legitimate_control" if request_control
                         else "_same_transaction_companion_join")
    measurement = {
        "status": "PASS", "original_case_id": record["case_id"],
        "transactions": record["transactions"],
        "same_tcp_connection": record["same_tcp_connection"],
        "legitimate_followup_status": record["legitimate_followup_status"],
    }
    if request_control:
        measurement.update(required)
    if case in ("phase4_safe", "phase4_off"):
        measurement["first_byte_before_eos"] = True
    if case == "phase4_off":
        measurement["effective_phase4_mode"] = "off"
    return obligation, measurement

REFERENCE_FIELDS = frozenset(("schema_version", "selection_profile", "bundle_root", "producer_root",
                              "run_id", "receipt_sha256", "source_identities", "status",
                              "producer_identity", "canonical_import"))


def _reference(reference, *, parent, framework, artifact_root=None):
    framework = Path(framework)
    if framework != Path(__file__).resolve().parent.parent or framework != framework.resolve():
        raise ValueError("SPOP H1 retention Framework checkout mismatch")
    if (not isinstance(reference, dict) or set(reference) != REFERENCE_FIELDS
            or type(reference["schema_version"]) is not int or reference["schema_version"] != 1
            or reference["selection_profile"] != SELECTION_PROFILE
            or reference["status"] != "NOT_EXECUTED" or reference["canonical_import"] != "NOT_EXECUTED"
            or reference["producer_identity"] != "test_only_observer"):
        raise ValueError("closed SPOP H1 receipt reference required")
    observer = load_source(Path(framework) / OBSERVER_RELATIVE)
    observer.evidence.validate_run_id(reference["run_id"])
    if (not isinstance(reference["receipt_sha256"], str)
            or RECEIPT_SHA256.fullmatch(reference["receipt_sha256"]) is None):
        raise ValueError("original SPOP H1 receipt hash required")
    if reference["source_identities"] != observer.evidence.source_identities(Path(parent), Path(framework)):
        raise ValueError("SPOP H1 source identity differs from explicit authority")
    producer = Path(reference["producer_root"])
    if not producer.is_absolute() or ".." in producer.parts or str(producer) != reference["producer_root"]:
        raise ValueError("canonical absolute SPOP H1 producer root required")
    selected = Path(reference["bundle_root"])
    if artifact_root is not None:
        if reference["bundle_root"] != "inventory/spop-h1-observer":
            raise ValueError("closed retained SPOP H1 bundle path required")
        selected = Path(artifact_root) / selected
    elif not selected.is_absolute() or str(selected) != reference["bundle_root"]:
        raise ValueError("absolute raw SPOP H1 bundle root required")
    observer.evidence._root(selected)
    return observer, selected


def validate_transported_receipt(reference, *, parent, framework, artifact_root=None):
    """Reopen retained originals; never trust a projected admission as proof."""
    observer, selected = _reference(reference, parent=parent, framework=framework, artifact_root=artifact_root)
    result = observer.validate_run(selected, parent=Path(parent), framework=Path(framework),
                                   run_id=reference["run_id"],
                                   expected_receipt_sha256=reference["receipt_sha256"],
                                   retained_origin={"producer_root": reference["producer_root"]})
    projection = _projection(observer, result, Path(parent), Path(framework),
                             reference["run_id"], reference["receipt_sha256"])
    _original_files(observer, selected)
    raw = observer.evidence._regular_bytes(selected / ADMISSION_FILENAME)
    if json.loads(raw) != projection:
        raise ValueError("SPOP H1 retained projection differs from reopened originals")
    return projection


def _original_files(observer, root):
    names = [OBSERVER_FILENAME, "build/haproxy.json", "build/spoa.json", ADMISSION_FILENAME]
    names.extend(case + "/" + name for case in observer.CASES for name in sorted(observer.LEAVES))
    originals = {name: observer.evidence._regular_bytes(root / name) for name in names}
    _check_transport_bytes(observer, originals)
    return originals


def _check_transport_bytes(observer, originals):
    if sum(map(len, originals.values())) > observer.evidence.TOTAL_LIMIT:
        raise ValueError("SPOP H1 retained total bound exceeded")
    for name, raw in originals.items():
        if name.endswith(".bin") and re.search(
                rb"(?im)^(?:authorization|proxy-authorization|cookie|set-cookie)[ \t]*:",
                raw.partition(b"\r\n\r\n")[0]):
            raise ValueError("sensitive header forbidden in retained SPOP H1 wire")


def _copy_closed_files(observer, originals, destination):
    if not destination.is_absolute() or ".." in destination.parts:
        raise ValueError("absolute SPOP H1 retention destination required")
    if any(item.is_symlink() for item in (destination, *destination.parents)):
        raise ValueError("SPOP H1 retention symlink forbidden")
    _check_transport_bytes(observer, originals)
    destination.mkdir(mode=0o700)
    for name, raw in originals.items():
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o600)
        if observer.evidence._regular_bytes(target) != raw:
            raise ValueError("SPOP H1 original bytes changed during retention")


def collect_original_receipt(root, destination, *, parent, framework, run_id, receipt_sha256,
                              selection_profile):
    """Admit and copy one closed producer proof into the raw collector root."""
    root, destination = Path(root), Path(destination)
    projection = admit_original_receipt(root, parent=Path(parent), framework=Path(framework),
                                        run_id=run_id, receipt_sha256=receipt_sha256,
                                        selection_profile=selection_profile)
    observer = load_source(Path(framework) / OBSERVER_RELATIVE)
    receipt_raw = observer.evidence._regular_bytes(root / OBSERVER_FILENAME)
    if observer.digest(receipt_raw) != receipt_sha256:
        raise ValueError("SPOP H1 producer receipt changed during collection")
    receipt = json.loads(receipt_raw)
    originals = {OBSERVER_FILENAME: receipt_raw,
                 ADMISSION_FILENAME: (json.dumps(projection, sort_keys=True) + "\n").encode()}
    for name in ("haproxy", "spoa"):
        record = receipt["admission"]["build_manifests"][name]
        raw = observer.evidence._regular_bytes(Path(record["path"]))
        if observer.digest(raw) != record["sha256"]:
            raise ValueError("SPOP H1 original build manifest changed")
        originals["build/" + name + ".json"] = raw
    for case in observer.CASES:
        for name in observer.LEAVES:
            raw = observer.evidence._regular_bytes(root / case / name)
            if observer.digest(raw) != receipt["cases"][case][name]:
                raise ValueError("SPOP H1 original changed during collection")
            originals[case + "/" + name] = raw
    _copy_closed_files(observer, originals, destination)
    reference = {"schema_version": 1, "selection_profile": SELECTION_PROFILE,
                 "bundle_root": str(destination), "producer_root": str(root), "run_id": run_id,
                 "receipt_sha256": receipt_sha256, "source_identities": projection["source_identities"],
                 "status": "NOT_EXECUTED", "producer_identity": "test_only_observer",
                 "canonical_import": "NOT_EXECUTED"}
    validate_transported_receipt(reference, parent=parent, framework=framework)
    return reference


def retain_transported_receipt(reference, destination, *, parent, framework, allowed_source_root):
    """Copy an admitted raw bundle into its sole canonical inventory location."""
    observer, source = _reference(reference, parent=parent, framework=framework)
    allowed = Path(allowed_source_root)
    if (not allowed.is_absolute() or not source.is_relative_to(allowed)
            or source == allowed):
        raise ValueError("SPOP H1 bundle lies outside explicit source authority")
    validate_transported_receipt(reference, parent=parent, framework=framework)
    originals = _original_files(observer, source)
    _copy_closed_files(observer, originals, Path(destination))
    retained = {**reference, "bundle_root": "inventory/spop-h1-observer"}
    root = Path(destination).parents[1]
    validate_transported_receipt(retained, parent=parent, framework=framework, artifact_root=root)
    return retained, {name: observer.digest(raw) for name, raw in originals.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-root", "connector-root", "framework-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("run-id", "receipt-sha256", "selection-profile"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        result = admit_original_receipt(args.runtime_root, parent=args.connector_root,
                                        framework=args.framework_root, run_id=args.run_id,
                                        receipt_sha256=args.receipt_sha256,
                                        selection_profile=args.selection_profile)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, "SPOP H1 receipt admission failed: " + str(error) + "\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
