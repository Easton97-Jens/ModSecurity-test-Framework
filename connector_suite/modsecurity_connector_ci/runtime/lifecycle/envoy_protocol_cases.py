"""Source contracts for the maintained Envoy lifecycle host probes."""

from pathlib import Path
from typing import Any

from connector_suite.adapters.envoy.harness import envoy_h1_event_boundary as event_boundary
from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle as phase1

BUNDLE_LIMIT = 4 * 1024 * 1024

PHASE1_TRANSACTION_ALIAS = "phase1_transaction_id"
P2_SPLIT_CASE = "phase2_marker_split_across_chunks"
LEGACY_P4_SAFE_CASE = "phase4_deny_after_commit_log_only_minimal"

# Reused catalog claims describe narrower facts of the same observed exchange.
# The H2 peer and follow-up are independently exercised by the native probe.
H2_CASES = {
    "protocol_h2_negotiated": ("phase1", 1100001, 1, "protocol_h2_negotiated"),
    "protocol_h2_no_http1_fallback": ("phase1", 1100001, 1, "protocol_h2_no_http1_fallback"),
    "h2_phase1_deny": ("phase1", 1100001, 1, "h2_phase1_deny"),
    "h2_phase2_deny": ("phase2", 1100101, 2, "h2_phase2_deny"),
    "h2_phase3_deny": ("phase3", 1100201, 3, "h2_phase3_deny"),
    "h2_phase4_safe": ("phase4_safe", 1100301, 4, "late_intervention_log_only_safe"),
    LEGACY_P4_SAFE_CASE: ("phase4_safe", 1100301, 4, "late_intervention_log_only_safe"),
    "h2_phase4_strict": ("phase4_strict", 1100301, 4, "connection_aborted_strict"),
    "h2_server_rst_stream": ("phase4_strict", 1100301, 5, "protocol_server_stream_reset"),
    "phase4_strict_http2_stream_reset": ("phase4_strict", 1100301, 4, "connection_aborted_strict"),
}

H1_CASES = {
    "phase4_deny_after_commit_abort": "connection_aborted",
    "phase4_deny_after_commit_abort_strict": "connection_aborted_strict",
    "phase4_strict_http1_client_abort": "connection_aborted_strict",
    "phase4_strict_host_survives": "connection_aborted_strict",
    "phase4_strict_followup_request_succeeds": "connection_aborted_strict",
}


H1_LIFECYCLE_CASES = {
    "single_request_cleanup": ("single", ("allow_without_marker", "shutdown"), None, "clean_shutdown"),
    "clean_shutdown": ("single", ("allow_without_marker", "shutdown"), None, "clean_shutdown"),
    "multiple_sequential_requests": (
        "sequence", ("allow_without_marker", "deny_header_marker_403", "allow_without_marker"),
        1100001, "sequence_complete",
    ),
}


def phase1_probe_cases():
    return (*phase1.CASES, PHASE1_TRANSACTION_ALIAS)


def validate_phase1_bundle(root, case, run_id, parent_revision, framework_revision, expected_sha256):
    case_id = case["case_id"]
    scenario = "transaction_id_present" if case_id == PHASE1_TRANSACTION_ALIAS else case_id
    path, headers, rule_id, expected_result = phase1.CASES[scenario]
    expected_request = ({"reuses": scenario} if scenario != case_id else {
        "method": "GET", "path": path,
    })
    if headers and scenario == case_id:
        expected_request["headers"] = [{"name": name.lower(), "value": value} for name, value in headers]
    configured_request = dict(case["request"])
    if "headers" in configured_request:
        configured_request["headers"] = [
            {"name": header["name"].lower(), "value": header["value"]}
            for header in configured_request["headers"]
        ]
    if (configured_request != expected_request or case["phase"] != 1
            or case["expected_rule_id"] != rule_id or case["expected_status"] != 200
            or case["expected_result"] != expected_result):
        raise ValueError("catalog P1 case differs from the native fixture contract")
    proof = phase1.validate_case(root, scenario, run_id=run_id, parent_revision=parent_revision,
                                 framework_revision=framework_revision, expected_sha256=expected_sha256)
    observed = set(proof["event"]) | set(proof["facts"])
    if not set(case.get("expected_event_fields", ())).issubset(observed):
        raise ValueError("Envoy P1 case lacks required audit or completion metadata")
    return proof


def validate_event_boundary_bundle(root, case, run_id, parent_revision, framework_revision, expected_sha256):
    case_id = case["case_id"]
    generator, result, _ = event_boundary.CASES[case_id]
    if (case["request"] != {"generator": generator} or case["phase"] != 1
            or case["expected_rule_id"] != event_boundary.RULE_ID or case["expected_status"] != 200
            or case["expected_result"] != result):
        raise ValueError("catalog event boundary differs from the native Envoy fixture")
    proof = event_boundary.validate_case(root, case_id, run_id=run_id, parent_revision=parent_revision,
                                         framework_revision=framework_revision, expected_sha256=expected_sha256)
    observed = set(proof["event"]) | set(proof["facts"])
    if not set(case.get("expected_event_fields", ())).issubset(observed):
        raise ValueError("Envoy event boundary lacks required native metadata")
    return proof


def validate_phase2_bundle(root, request, run_id, parent_revision, framework_revision, expected_sha256):
    from connector_suite.adapters.envoy.harness.envoy_h1_phase2_lifecycle import validate_bundle as validate_phase2

    if request != {
        "fixture": "full-lifecycle/phase2_marker_split_across_chunks.yaml",
        "chunk_contract": "marker_spans_two_chunks",
    }:
        raise ValueError("Envoy P2 bundle differs from the declared chunk fixture")
    return validate_phase2(
        root, run_id=run_id, parent_revision=parent_revision,
        framework_revision=framework_revision, expected_sha256=expected_sha256,
    )


def open_h2_bundle(root, case_id, request, run_id, parent_revision, framework_revision, expected_sha256):
    from connector_suite.adapters.envoy.harness.envoy_h2_lifecycle_evidence import validate_bundle as validate_h2

    native_case, rule_id, phase, result = H2_CASES[case_id]
    if case_id == LEGACY_P4_SAFE_CASE:
        if request != {
            "fixture": "full-lifecycle/phase4_late_intervention.yaml",
            "late_intervention_mode": "safe",
        }:
            raise ValueError("legacy P4 identity requires the current Safe fixture")
    elif request.get("protocol_profile") != "h2":
        raise ValueError("Envoy H2 bundle requires the catalog's H2 protocol contract")
    proof = validate_h2(
        root, case=native_case, parent_revision=parent_revision, framework_revision=framework_revision,
        expected_sha256=expected_sha256, run_id=run_id,
    )
    return proof, rule_id, phase, result


def open_transport_bundle(root, case, run_id, parent_revision, framework_revision, expected_sha256):
    case_id = case["case_id"]
    request = case["request"]
    if case_id in H2_CASES:
        return open_h2_bundle(
            root, case_id, request, run_id, parent_revision, framework_revision, expected_sha256,
        )
    if case_id in H1_CASES:
        from connector_suite.adapters.envoy.harness.envoy_h1_strict_lifecycle import validate_bundle as validate_h1

        rule_id, phase, result = 1100301, 4, H1_CASES[case_id]
        if request.get("protocol_profile", "http1") != "http1":
            raise ValueError("Envoy Strict H1 bundle cannot attest another transport")
        proof = validate_h1(root, run_id=run_id, parent_revision=parent_revision,
                            framework_revision=framework_revision, expected_sha256=expected_sha256)
    elif case_id == P2_SPLIT_CASE:
        rule_id, phase, result = 1100101, 2, "request_marker_split_across_chunks"
        proof = validate_phase2_bundle(
            root, request, run_id, parent_revision, framework_revision, expected_sha256,
        )
    elif case_id in H1_LIFECYCLE_CASES:
        from connector_suite.adapters.envoy.harness.envoy_h1_sequence_lifecycle import validate_bundle as validate_sequence

        scenario, sequence, rule_id, result = H1_LIFECYCLE_CASES[case_id]
        if (request.get("protocol_profile", "http1") != "http1"
                or request.get("sequence") != list(sequence)):
            raise ValueError("Envoy lifecycle bundle differs from the declared request sequence")
        phase = 5
        proof = validate_sequence(root, scenario=scenario, run_id=run_id, parent_revision=parent_revision,
                                  framework_revision=framework_revision, expected_sha256=expected_sha256)
        if case_id == "clean_shutdown":
            proof["actual_status"] = proof["operation_exit_code"]
    else:
        raise ValueError("catalog case has no declared Envoy transport probe")
    return proof, rule_id, phase, result


def validate_safe_late_intervention(proof):
    decision = proof["event"]
    facts = proof["facts"]
    interventions = [event for event in proof["native"] if event.get("event") == "phase4_intervention"]
    if len(interventions) != 1:
        raise ValueError("Safe late intervention requires exactly one native intervention")
    intervention = interventions[0]
    if (decision.get("requested_action") != "deny" or decision.get("response_committed") is not True
            or int(intervention.get("rule_id", 0)) != 1100301
            or intervention.get("requested_action") != "deny"
            or intervention.get("actual_action") != "log_only"
            or intervention.get("late_intervention_mode") != "safe"
            or intervention.get("response_committed") is not True
            or proof["actual_status"] != 200
            or facts.get("response_completed") is not True
            or facts.get("upstream_eos_observed") is not True):
        raise ValueError("Safe late intervention requires a committed, completed native response")


def validate_bundle(
    root: Path,
    case: dict[str, Any],
    run_id: str,
    parent_revision: str,
    framework_revision: str,
    expected_sha256: dict[str, str],
) -> dict[str, Any]:
    """Validate a declared catalog claim against reopened Envoy observations."""
    case_id = case["case_id"]
    if case_id in phase1_probe_cases():
        return validate_phase1_bundle(
            root, case, run_id, parent_revision, framework_revision, expected_sha256,
        )
    if case_id in event_boundary.CASES:
        return validate_event_boundary_bundle(
            root, case, run_id, parent_revision, framework_revision, expected_sha256,
        )
    proof, rule_id, phase, result = open_transport_bundle(
        root, case, run_id, parent_revision, framework_revision, expected_sha256,
    )
    expected = case.get("expected_status")
    if (case["expected_result"] != result or case["expected_rule_id"] != rule_id
            or case["phase"] != phase
            or (rule_id is not None and int(proof["event"]["rule_id"]) != rule_id)
            or (expected is not None and proof["actual_status"] != expected)):
        raise ValueError("catalog outcome differs from the native Envoy probe contract")
    if case_id == LEGACY_P4_SAFE_CASE:
        validate_safe_late_intervention(proof)
    facts = proof["facts"]
    available = {key for key, value in (proof["event"] | facts).items() if value is not None and value != ""}
    available.update(("run_id", "transport_case_id"))
    if not set(case.get("expected_event_fields", ())).issubset(available):
        raise ValueError("Envoy transport case lacks one or more required native or client fields")
    if case_id == "phase4_strict_host_survives" and facts.get("peer_healthy") is not True:
        raise ValueError("Envoy Strict host-survival case requires the concurrent peer to complete")
    if case_id == "phase4_strict_followup_request_succeeds" and facts.get("followup_healthy") is not True:
        raise ValueError("Envoy Strict follow-up case requires a completed successful follow-up")
    return proof
