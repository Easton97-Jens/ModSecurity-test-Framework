"""Closed Traefik hostruntime observation contract shared by collection and finalization."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any


HOSTRUNTIME_EVIDENCE_FIELDS = frozenset({
    "host_process_verified", "config_loaded", "readiness_verified",
    "interaction_verified", "result_verified", "cleanup_verified",
})
HOSTRUNTIME_PROFILES = {
    "native-middleware": ("native-traefik-middleware", "traefik_native_h1_v1"),
    "classic-mrc1-response-observer": (
        "forwardAuth",
        "traefik_mrc1_h1_v1",
    ),
}
HOSTRUNTIME_IDENTITY_FIELDS = frozenset({
    "schema_version", "run_id", "source_revision", "framework_revision",
    "integration_mode", "host_profile", "selection_profile", "artifact_profile",
    "phase4_mode", "transport_protocol",
})
HOSTRUNTIME_DETAIL_FIELDS = {
    "native-middleware": {
        "process": {"host", "engine"},
        "config": {"plugin_loaded", "effective_config_sha256"},
        "readiness": {"engine_socket_ready", "host_port_ready"},
        "interaction": {"upstream_requests", "request_body_bytes", "response_chunks"},
        "result": {"host_outcome_events", "client_observations_verified"},
        "cleanup": {"processes", "upstream_thread", "socket", "workspaces", "verified"},
    },
    "classic-mrc1-response-observer": {
        "process": {"host", "service", "upstream_thread_alive"},
        "config": {"check_exit_code", "service_sha256", "dynamic_sha256", "rules_sha256"},
        "readiness": {"route_verified", "companion_socket_verified", "provenance_socket_verified"},
        "interaction": {"case_ids", "transaction_ids", "completed_case_count", "expected_case_count"},
        "result": {"native_rule_match_verified", "sentinel_observation_verified", "first_byte_verified",
                   "identity_verified", "status"},
        "cleanup": {"processes", "upstream", "socket", "provenance_socket", "verified"},
    },
}


def _hostruntime_token(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}", value) is not None


def _hostruntime_hash(value: Any) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("hostruntime configuration hash is invalid")
    return value


def _hostruntime_process(value: Any) -> dict[str, Any]:
    if (not isinstance(value, dict) or set(value) != {"pid", "observed_alive"}
            or type(value["pid"]) is not int or not 0 < value["pid"] <= 2**31 - 1
            or type(value["observed_alive"]) is not bool):
        raise ValueError("hostruntime process observation is invalid")
    return dict(value)


def _native_process_start(value: Any, expected: dict[str, Any]) -> dict[str, Any]:
    fields = {"pid", "observed_alive", "process_identity", "observed_start_ns",
              "run_id", "source_revision", "framework_revision"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("hostruntime native process start metadata is invalid")
    compact = _hostruntime_process({name: value[name] for name in ("pid", "observed_alive")})
    if any(type(value[name]) is not str or value[name] != expected[name]
           for name in ("run_id", "source_revision", "framework_revision")):
        raise ValueError("hostruntime native process identity conflicts with execution")
    identity = value["process_identity"]
    if (not isinstance(identity, dict) or set(identity) != {"pid", "device", "inode", "created_ns"}
            or any(type(item) is not int or not 0 <= item <= 2**63 - 1 for item in identity.values())
            or identity["pid"] != compact["pid"] or not identity["inode"] or not identity["created_ns"]
            or type(value["observed_start_ns"]) is not int
            or not identity["created_ns"] <= value["observed_start_ns"] <= 2**63 - 1):
        raise ValueError("hostruntime native process directory identity is invalid")
    return compact


def _native_process_terminal(value: Any, start: dict[str, Any], expected: dict[str, Any]) -> bool:
    booleans = {"identity_verified", "premature_exit", "termination_requested", "timed_out",
                "forced_kill", "wait_completed", "identity_absent_after_wait", "verified"}
    fields = booleans | {"start", "pid", "returncode", "stop_method"}
    if (not isinstance(value, dict) or set(value) != fields
            or any(type(value[name]) is not bool for name in booleans)
            or value["start"] != start or type(value["pid"]) is not int or value["pid"] != start["pid"]
            or value["stop_method"] != "SIGTERM"
            or value["returncode"] is not None
            and (type(value["returncode"]) is not int or not -(2**31) <= value["returncode"] < 2**31)):
        raise ValueError("hostruntime native process terminal metadata is invalid")
    _native_process_start(value["start"], expected)
    verified = (
        start["observed_alive"] and value["identity_verified"] and value["wait_completed"]
        and type(value["returncode"]) is int and value["returncode"] in (0, -15)
        and value["termination_requested"] and value["identity_absent_after_wait"]
        and not value["premature_exit"] and not value["timed_out"] and not value["forced_kill"]
    )
    if value["verified"] is not verified:
        raise ValueError("hostruntime native process terminal verification is inconsistent")
    return verified


def _native_snapshot_reference(value: Any) -> None:
    if not isinstance(value, dict) or set(value) != {"path", "sha256"}:
        raise ValueError("hostruntime native configuration snapshot reference is invalid")
    path = value["path"]
    if (not isinstance(path, str) or not 0 < len(path) <= 4096 or "\x00" in path
            or not PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
            or PurePosixPath(path).name != "native-config-snapshot.json"):
        raise ValueError("hostruntime native configuration snapshot path is invalid")
    _hostruntime_hash(value["sha256"])


def _native_compact_observations(observations: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
    process, config = observations.get("process"), observations.get("config")
    terminals = observations.get("process_terminal_receipts")
    if (not isinstance(process, dict) or set(process) != {"host", "engine"}
            or not isinstance(config, dict)
            or set(config) != {"plugin_loaded", "effective_config_sha256", "native_config_snapshot"}
            or not isinstance(terminals, dict) or set(terminals) != {"traefik", "engine"}):
        raise ValueError("hostruntime native lifecycle extension is incomplete")
    compact_process = {name: _native_process_start(start, expected) for name, start in process.items()}
    if compact_process["host"]["pid"] == compact_process["engine"]["pid"]:
        raise ValueError("hostruntime native child process identities overlap")
    host_terminal_ok = _native_process_terminal(terminals["traefik"], process["host"], expected)
    engine_terminal_ok = _native_process_terminal(terminals["engine"], process["engine"], expected)
    cleanup = observations.get("cleanup")
    if (not isinstance(cleanup, dict)
            or cleanup.get("processes") is not (host_terminal_ok and engine_terminal_ok)):
        raise ValueError("hostruntime native cleanup conflicts with terminal receipts")
    _native_snapshot_reference(config["native_config_snapshot"])
    compact = {name: value for name, value in observations.items() if name != "process_terminal_receipts"}
    compact["process"] = compact_process
    compact["config"] = {name: value for name, value in config.items() if name != "native_config_snapshot"}
    return compact


def _hostruntime_hashes(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"static", "dynamic", "engine"}:
        raise ValueError("hostruntime effective configuration hashes are invalid")
    return {name: _hostruntime_hash(digest) for name, digest in value.items()}


def _hostruntime_identities(value: Any) -> list[str]:
    if (not isinstance(value, list) or not 0 < len(value) <= 256
            or not all(_hostruntime_token(token) for token in value)
            or len(set(value)) != len(value)):
        raise ValueError("hostruntime interaction identities are invalid")
    return list(value)


def _hostruntime_counter(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError("hostruntime counter is invalid")
    return value


def _hostruntime_status(value: Any) -> str:
    if not isinstance(value, str) or value not in {"PASS", "FAIL"}:
        raise ValueError("hostruntime result status is invalid")
    return value


def _hostruntime_boolean(value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("hostruntime observation must contain bounded metadata")
    return value


def _hostruntime_detail(profile: str, dimension: str, value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != HOSTRUNTIME_DETAIL_FIELDS[profile][dimension]:
        raise ValueError(f"hostruntime {dimension} contains missing or unexpected metadata")
    validators = {
        "effective_config_sha256": _hostruntime_hashes,
        "service_sha256": _hostruntime_hash, "dynamic_sha256": _hostruntime_hash,
        "rules_sha256": _hostruntime_hash, "case_ids": _hostruntime_identities,
        "transaction_ids": _hostruntime_identities, "status": _hostruntime_status,
    }
    for name in ("upstream_requests", "request_body_bytes", "response_chunks", "completed_case_count",
                 "expected_case_count", "host_outcome_events", "check_exit_code"):
        validators[name] = _hostruntime_counter
    if dimension == "process":
        validators.update(dict.fromkeys(("host", "engine", "service"), _hostruntime_process))
    return {name: validators.get(name, _hostruntime_boolean)(item) for name, item in value.items()}


def _hostruntime_observed_dimensions(observations: dict[str, Any]) -> dict[str, bool]:
    process = observations["process"]
    process_verified = all(
        item["observed_alive"] if isinstance(item, dict) else item
        for item in process.values()
    )
    config = observations["config"]
    interaction = observations["interaction"]
    result = observations["result"]
    if observations["host_profile"] == "native-middleware":
        config_verified = config["plugin_loaded"]
        interaction_verified = (interaction["upstream_requests"] >= 3
                                and interaction["request_body_bytes"] > 0
                                and interaction["response_chunks"] > 0)
        result_verified = result["host_outcome_events"] > 0 and result["client_observations_verified"]
    else:
        config_verified = config["check_exit_code"] == 0
        expected = interaction["expected_case_count"]
        interaction_verified = (expected > 0 and interaction["completed_case_count"] == expected
                                and len(interaction["case_ids"]) == expected
                                and len(interaction["transaction_ids"]) == expected)
        result_verified = result["status"] == "PASS" and all(
            value for name, value in result.items() if name != "status"
        )
    return {
        "host_process_verified": process_verified,
        "config_loaded": config_verified,
        "readiness_verified": all(observations["readiness"].values()),
        "interaction_verified": interaction_verified,
        "result_verified": result_verified,
        "cleanup_verified": all(observations["cleanup"].values()),
    }


def _validate_hostruntime_identity(expected: dict[str, Any]) -> None:
    profile = expected.get("host_profile")
    if profile not in HOSTRUNTIME_PROFILES:
        raise ValueError("hostruntime requires the explicit canonical Traefik host profile")
    integration_mode, selection_profile = HOSTRUNTIME_PROFILES[profile]
    mode = "safe"
    if profile == "classic-mrc1-response-observer" and expected.get("selection_profile") == "traefik_mrc1_h1_off_v1":
        selection_profile, mode = "traefik_mrc1_h1_off_v1", "off"
    if (set(expected) != HOSTRUNTIME_IDENTITY_FIELDS
            or type(expected.get("schema_version")) is not int or expected["schema_version"] != 1
            or not _hostruntime_token(expected.get("run_id"))
            or any(not isinstance(expected.get(name), str)
                   or re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", expected[name]) is None
                   for name in ("source_revision", "framework_revision"))
            or expected.get("integration_mode") != integration_mode
            or expected.get("selection_profile") != selection_profile
            or expected.get("artifact_profile") != "full_lifecycle"
            or expected.get("phase4_mode") != mode
            or expected.get("transport_protocol") != "http1"):
        raise ValueError("hostruntime canonical execution identity is incomplete or inconsistent")


def _canonical_hostruntime_observations(source: dict[str, Any], expected: dict[str, Any]) -> Any:
    observations = source.get("hostruntime_observations")
    if (expected["host_profile"] == "native-middleware" and isinstance(observations, dict)
            and "process_terminal_receipts" in observations):
        return _native_compact_observations(observations, expected)
    return observations


def validate_hostruntime_source(source: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
    """Validate producer observations against an independently supplied run identity."""
    _validate_hostruntime_identity(expected)
    evidence = source.get("hostruntime_evidence")
    if (not isinstance(evidence, dict) or set(evidence) != HOSTRUNTIME_EVIDENCE_FIELDS
            or any(type(value) is not bool for value in evidence.values())):
        raise ValueError("hostruntime evidence requires six explicit boolean dimensions")
    dimensions = {"process", "config", "readiness", "interaction", "result", "cleanup"}
    allowed = HOSTRUNTIME_IDENTITY_FIELDS | dimensions | {"evidence"}
    observations = _canonical_hostruntime_observations(source, expected)
    if not isinstance(observations, dict) or not set(observations) <= allowed:
        raise ValueError("hostruntime observations contain unexpected metadata")
    if any(type(observations.get(name)) is not type(value) or observations.get(name) != value
           for name, value in expected.items()):
        raise ValueError("hostruntime observations do not bind to canonical execution")
    if "evidence" in observations and observations["evidence"] != evidence:
        raise ValueError("hostruntime observation evidence conflicts with producer evidence")
    retained = dict(expected)
    for dimension in dimensions:
        retained[dimension] = _hostruntime_detail(expected["host_profile"], dimension, observations.get(dimension))
    observed = _hostruntime_observed_dimensions(retained)
    if any(claimed and not observed[name] for name, claimed in evidence.items()):
        raise ValueError("hostruntime evidence contradicts an observed lifecycle dimension")
    cleanup = retained["cleanup"]
    if cleanup.get("verified") is not evidence["cleanup_verified"]:
        raise ValueError("hostruntime cleanup verification conflicts with evidence")
    if evidence["cleanup_verified"] and not all(value is True for value in cleanup.values()):
        raise ValueError("hostruntime cleanup contains an incomplete observation")
    return {"hostruntime_evidence": dict(evidence), "hostruntime_observations": retained}
