"""Source-bound admission and canonical mapping of original H1 SPOP receipts.

A complete native receipt may satisfy the closed eight-case H1 selection.
Incomplete observer receipts remain non-promoting, and every transported or
canonical projection is checked again against the retained original bytes.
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
CLIENT_FILENAME = "client.json"
AGENT_LOG_FILENAME = "agent.log"
UPSTREAM_FILENAME = "upstream.json"
NATIVE_LOG_FILENAME = "native.log"
TARGET_RESPONSE_FILENAME = "response-0.bin"
DECISION_FILENAME = "decision.jsonl"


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
    return _projection(observer, result, parent, framework, run_id, receipt_sha256, root=Path(root))


# These IDs are deliberately closed; the catalog reader must confirm the same
# descriptor before it can import any projection into canonical case results.
CANONICAL_CASES = {
    "allow_without_marker": ("phase1", "followup", 1, None),
    "deny_header_marker_403": ("phase1", "target", 1, 1100001),
    "deny_request_body_marker_403": ("phase2", "target", 2, 1100101),
    "phase3_deny_before_commit": ("phase3", "target", 3, 1100201),
    "phase4_deny_after_commit_log_only_safe": ("phase4_safe", "target", 4, 1100301),
    "phase4_deny_after_commit_abort_strict": ("phase4_strict", "target", 4, 1100301),
    "phase4_body_reject": ("phase4_reject", "target", 4, None),
    "phase4_first_byte_before_response_end": ("phase4_safe", "target", 4, 1100301),
}
TERMINAL_CASES = frozenset(("phase4_strict", "phase4_reject"))
HOST_OBSERVATION_FILES = {
    "legitimate_followup_status": "response-1.bin", "same_tcp_connection": CLIENT_FILENAME,
    "same_transaction_companion_join": AGENT_LOG_FILENAME, "first_byte_before_eos": UPSTREAM_FILENAME,
    "target_host_action": NATIVE_LOG_FILENAME, "target_client_observation": CLIENT_FILENAME,
    "target_terminal": CLIENT_FILENAME, "target_framing": TARGET_RESPONSE_FILENAME,
    "target_received_body_bytes": TARGET_RESPONSE_FILENAME, "target_declared_body_bytes": TARGET_RESPONSE_FILENAME,
}


REQUEST_EVIDENCE_FILES = {"engine_phase_rule": DECISION_FILENAME, "target_upstream_absent": UPSTREAM_FILENAME,
                          "target_response_lease_absent": AGENT_LOG_FILENAME}
RESPONSE_EVIDENCE_FILES = {"same_transaction_companion_join": AGENT_LOG_FILENAME}
TERMINAL_EVIDENCE_FILES = {**RESPONSE_EVIDENCE_FILES, "native_terminal_action": NATIVE_LOG_FILENAME,
                           "incomplete_client_entity": TARGET_RESPONSE_FILENAME, "first_byte_barrier": UPSTREAM_FILENAME,
                           "fresh_followup_connection": CLIENT_FILENAME}
CASE_EVIDENCE_FILES = {
    "phase1": REQUEST_EVIDENCE_FILES, "phase2": REQUEST_EVIDENCE_FILES,
    "phase3": {**RESPONSE_EVIDENCE_FILES, "precommit_denial": DECISION_FILENAME},
    "phase4_safe": {**RESPONSE_EVIDENCE_FILES, "safe_eos_decision": DECISION_FILENAME,
                    "first_byte_barrier": UPSTREAM_FILENAME, "complete_client_entity": TARGET_RESPONSE_FILENAME},
    "phase4_strict": {**TERMINAL_EVIDENCE_FILES, "strict_owner_eos": AGENT_LOG_FILENAME},
    "phase4_reject": {**TERMINAL_EVIDENCE_FILES, "engine_reject_limit": NATIVE_LOG_FILENAME,
                      "reject_owner_eos": AGENT_LOG_FILENAME},
}
VALIDATED_NATIVE_SEMANTIC_KEYS = {
    "phase1": ("http_status",), "phase2": ("http_status",),
    "phase3": ("http_status", "requested_action", "actual_action", "original_http_status",
               "visible_http_status", "headers_sent", "response_committed", "transport_result"),
    "phase4_safe": ("http_status", "requested_action", "actual_action", "visible_http_status",
                    "original_http_status", "headers_sent", "body_started", "response_committed",
                    "eos_seen", "connection_aborted"),
}
TERMINAL_SEMANTICS = {"http_status": 403, "requested_action": "deny", "actual_action": "abort_connection",
                      "original_http_status": 200, "visible_http_status": 200, "headers_sent": True,
                      "body_started": True, "response_committed": True, "connection_aborted": True,
                      "transport_result": "connection_aborted"}
CANONICAL_SEMANTIC_OVERRIDES = {
    "phase4_safe": {"late_intervention": True, "late_intervention_mode": "safe", "transport_result": "log_only",
                    "end_of_stream_evaluation": True},
    "phase4_strict": {**TERMINAL_SEMANTICS, "late_intervention": True, "late_intervention_mode": "strict",
                      "end_of_stream_evaluation": True, "eos_seen": True},
    "phase4_reject": {**TERMINAL_SEMANTICS, "body_limit_outcome": "reject"},
}


def canonical_case_facts(observer, result, root):
    """Map only transactions whose complete original proof was reopened first."""
    records = dict(zip(observer.CASES, result["results"]))
    if not {item[0] for item in CANONICAL_CASES.values()}.issubset(records):
        return {}
    return {case_id: _canonical_case_fact(observer, root, case_id, records[descriptor[0]])
            for case_id, descriptor in CANONICAL_CASES.items()}


def _original_native_fields(observer, root, case_id, transaction):
    case, _, _, rule = CANONICAL_CASES[case_id]
    raw = observer.evidence._regular_bytes(Path(root) / case / DECISION_FILENAME)
    rows = observer.evidence._rows(raw)
    # Terminal actions are verified in the bound host and owner logs. Their P2
    # request rows cannot be projected as a P4 native response event.
    candidates = [] if case_id == "allow_without_marker" or case in TERMINAL_CASES else [
        row for row in rows if row.get("transaction_id") == transaction
        and (rule is None or str(row.get("rule_id")) == str(rule))]
    fields = sorted(set().union(*(set(row) for row in candidates))) if candidates else []
    origin = {"artifact": case + "/decision.jsonl", "sha256": observer.digest(raw)}
    origins = {field: {**origin, "field": field} for field in fields}
    # Only independently checked original fields can influence semantics. Added
    # and resealed native keys grant no additional claims.
    checked = candidates[-1] if candidates else {}
    semantics = {key: checked[key] for key in VALIDATED_NATIVE_SEMANTIC_KEYS.get(case, ()) if key in checked}
    semantics.update(CANONICAL_SEMANTIC_OVERRIDES.get(case, {}))
    return fields, origins, semantics


def _first_byte_observations(observer, root, case_id):
    if case_id != "phase4_first_byte_before_response_end":
        return {}
    case = CANONICAL_CASES[case_id][0]
    upstream = observer.evidence._json(observer.evidence._regular_bytes(Path(root) / case / UPSTREAM_FILENAME))
    observation = upstream["first_byte"]["client_observation"]
    return {"client_first_byte_received": True, "first_byte_before_response_end": True,
            "first_chunk_size": observation["body_bytes"], "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False, "upstream_response_finished_at_first_byte": False}


def _host_observations(record, case):
    keys = ["legitimate_followup_status", "same_tcp_connection", "same_transaction_companion_join", "first_byte_before_eos"]
    if case in TERMINAL_CASES:
        keys.extend(("target_host_action", "target_client_observation", "target_terminal", "target_framing",
                     "target_received_body_bytes", "target_declared_body_bytes"))
    return {key: record[key] for key in keys}


def _case_evidence_files(case, role):
    files = {"native_transaction_identity": "access.log", "legitimate_followup": CLIENT_FILENAME,
             "native_wire_status": "response-" + ("1" if role == "followup" else "0") + ".bin"}
    files.update({"followup_owner_join": AGENT_LOG_FILENAME} if role == "followup" else CASE_EVIDENCE_FILES[case])
    return files


def _verified_case_evidence(observer, root, case, role):
    files = _case_evidence_files(case, role)
    origins = {key: {"artifact": case + "/" + leaf,
                     "sha256": observer.digest(observer.evidence._regular_bytes(Path(root) / case / leaf)),
                     "validator": "observer_h1.validate_case", "observation": key}
               for key, leaf in files.items()}
    return dict.fromkeys(files, True), origins


def _canonical_case_fact(observer, root, case_id, record):
    case, role, phase, rule = CANONICAL_CASES[case_id]
    if case in TERMINAL_CASES:
        _terminal_control(record, case)
    selected = record["transactions"][role]
    transaction = selected["spop_transaction_id"]
    fields, native_origins, semantics = _original_native_fields(observer, root, case_id, transaction)
    verified, verified_origins = _verified_case_evidence(observer, root, case, role)
    host = _host_observations(record, case)
    return {"verified_evidence_fields": verified, "verified_evidence_origins": verified_origins,
            "canonical_events": [], "original_case_id": record["case_id"], "original_case": case,
            "original_role": role, "phase": phase, "expected_rule_id": rule,
            "actual_status": selected["status"], "transaction_ids": [transaction],
            "native_event_fields": fields, "native_event_origins": native_origins,
            "native_semantics": semantics, "first_byte_observations": _first_byte_observations(observer, root, case_id),
            "host_observations": host,
            "host_observation_origins": {key: case + "/" + HOST_OBSERVATION_FILES[key] for key in host}}


EXPECTED_RESULTS = {
    "allow_without_marker": "allow", "deny_header_marker_403": "deny",
    "deny_request_body_marker_403": "deny", "phase3_deny_before_commit": "phase3_deny_before_commit",
    "phase4_deny_after_commit_log_only_safe": "late_intervention_log_only_safe",
    "phase4_deny_after_commit_abort_strict": "connection_aborted_strict",
    "phase4_body_reject": "response_body_reject",
    "phase4_first_byte_before_response_end": "first_byte_before_response_end",
}


def canonical_case_descriptor(case_id):
    case, role, phase, rule = CANONICAL_CASES[case_id]
    return {"operation": "source_bound_spop_h1", "source_case": case,
            "source_role": role, "phase": phase, "expected_rule_id": rule,
            "expected_result": EXPECTED_RESULTS[case_id],
            "evidence_contract": "validated_original_native_owner_client_v1"}


def canonical_import_ready(facts, framework):
    if set(facts) != set(CANONICAL_CASES):
        return False
    catalog = json.loads((Path(framework) / "tests/cases/no-crs-baseline/catalog.json").read_bytes())
    cases = {case["case_id"]: case for case in catalog["cases"]}
    return all(not canonical_case_contract_errors(case_id, facts[case_id], cases[case_id])
               for case_id in CANONICAL_CASES)


def canonical_case_contract_errors(case_id, facts, catalog_case):
    descriptor = canonical_case_descriptor(case_id)
    if catalog_case.get("haproxy_spop_h1_invocation") != descriptor:
        return ["closed SPOP H1 catalog descriptor differs"]
    if (catalog_case.get("phase") != descriptor["phase"]
            or catalog_case.get("expected_result") != descriptor["expected_result"]
            or catalog_case.get("expected_rule_id") != (1100301 if case_id == "phase4_body_reject"
                                                       else descriptor["expected_rule_id"])
            or (catalog_case.get("expected_status") is not None
                and facts["actual_status"] != catalog_case["expected_status"])):
        return ["SPOP H1 native observation differs from catalog semantics"]
    required = _case_evidence_files(descriptor["source_case"], descriptor["source_role"])
    fields = facts["verified_evidence_fields"]
    origins = facts["verified_evidence_origins"]
    return ["SPOP H1 alternate native evidence is incomplete: " + field for field in sorted(required)
            if fields.get(field) is not True or not origins.get(field)]


def _terminal_control(record, case):
    required = {"same_transaction_companion_join": True, "legitimate_followup_status": 200,
                "same_tcp_connection": False, "first_byte_before_eos": True,
                "target_host_action": "abort_connection", "target_client_observation": "truncated_response",
                "target_phase": 4, "target_rule_id": 1100301 if case == "phase4_strict" else 0}
    if (any(type(record.get(key)) is not type(value) or record.get(key) != value
            for key, value in required.items())
            or record.get("target_terminal") not in ("peer_eof", "connection_reset")
            or record.get("target_framing") not in ("chunked", "content_length")
            or type(record.get("target_received_body_bytes")) is not int
            or record["target_received_body_bytes"] <= 0):
        raise ValueError("SPOP H1 original terminal intervention control is incomplete")
    declared = record.get("target_declared_body_bytes")
    if (record["target_framing"] == "content_length"
            and (type(declared) is not int or declared <= record["target_received_body_bytes"])):
        raise ValueError("SPOP H1 terminal response body is complete")
    return required


def _projection(observer, result, parent, framework, run_id, receipt_sha256, *, root):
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
    canonical = canonical_case_facts(observer, result, root)
    complete = canonical_import_ready(canonical, framework)
    projection = {
        "schema_version": 1, "selection_profile": SELECTION_PROFILE,
        "status": "PASS" if complete else "NOT_EXECUTED", "result_scope": "observer_receipt_admission",
        "producer_identity": "test_only_observer", "run_id": run_id,
        "receipt_sha256": receipt_sha256,
        "source_identities": observer.evidence.source_identities(Path(parent), framework),
        "measured_obligations": measured,
        "pending_obligations": dict.fromkeys((case for case in PENDING_OBLIGATIONS
                                              if case not in observer.CASES), "NOT_EXECUTED"),
        "canonical_import": "PASS" if complete else "NOT_EXECUTED",
        "active_inventory_promotion": "not_performed",
    }
    if canonical:
        projection["canonical_cases"] = canonical
    return projection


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
            or (record.get("first_byte_before_eos") is not True if case in ("phase4_safe", "phase4_off", "phase4_strict", "phase4_reject")
                else record.get("first_byte_before_eos") != "NOT_MEASURED")
            or record.get("generic_catalog_promotion") != "not_performed"):
        raise ValueError("SPOP H1 observer obligation is incomplete")
    request_control = case in observer.REQUEST_CASES
    if request_control:
        required = _request_control(record, case)
    elif case in TERMINAL_CASES:
        required = _terminal_control(record, case)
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
    if request_control or case in TERMINAL_CASES:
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
            or (reference["status"], reference["canonical_import"]) not in
               (("NOT_EXECUTED", "NOT_EXECUTED"), ("PASS", "PASS"))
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
                             reference["run_id"], reference["receipt_sha256"], root=selected)
    if (reference["status"] != projection["status"]
            or reference["canonical_import"] != projection["canonical_import"]):
        raise ValueError("SPOP H1 reference status differs from reopened originals")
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
                 "status": projection["status"], "producer_identity": "test_only_observer",
                 "canonical_import": projection["canonical_import"]}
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
