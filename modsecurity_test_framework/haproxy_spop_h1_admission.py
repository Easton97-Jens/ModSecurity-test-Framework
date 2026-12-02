"""Closed opt-in admission of original H1 SPOP companion observer receipts.

This intermediate contract preserves incomplete lifecycle obligations. Canonical
catalog selection, retained-copy collection and finalization must be wired by a
separate integration before a canonical lifecycle result can be produced.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess

from modsecurity_test_framework.connector_context import load_source

SELECTION_PROFILE = "haproxy_spop_h1_observer_v1"
PENDING_OBLIGATIONS = (
    "phase1_deny_with_legitimate_control",
    "phase2_deny_with_legitimate_control",
    "phase4_strict",
    "phase4_off",
    "phase4_reject",
    "first_byte_before_eos",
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
        if (record.get("status") != "PASS"
                or record.get("same_transaction_companion_join") is not True
                or record.get("legitimate_followup_status") != 200
                or record.get("first_byte_before_eos") != "NOT_MEASURED"
                or record.get("generic_catalog_promotion") != "not_performed"):
            raise ValueError("SPOP H1 observer obligation is incomplete")
        measured[case + "_same_transaction_companion_join"] = {
            "status": "PASS", "original_case_id": record["case_id"],
            "transactions": record["transactions"],
            "same_tcp_connection": record["same_tcp_connection"],
            "legitimate_followup_status": record["legitimate_followup_status"],
        }
    return {
        "schema_version": 1, "selection_profile": SELECTION_PROFILE,
        "status": "NOT_EXECUTED", "result_scope": "observer_receipt_admission",
        "producer_identity": "test_only_observer", "run_id": run_id,
        "receipt_sha256": receipt_sha256,
        "source_identities": observer.evidence.source_identities(Path(parent), framework),
        "measured_obligations": measured,
        "pending_obligations": {name: "NOT_EXECUTED" for name in PENDING_OBLIGATIONS},
        "canonical_import": "NOT_EXECUTED", "active_inventory_promotion": "not_performed",
    }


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
