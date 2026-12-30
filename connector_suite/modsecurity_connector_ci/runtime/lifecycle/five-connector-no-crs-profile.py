#!/usr/bin/env python3
"""Resolve and attest the closed ``no-crs`` CI connector profile.

This intentionally does not infer a row from a capability file: the small
checked-in inventory is the profile boundary, and rows outside it are rejected.
The historical ``five-connector`` name stays because Parent workflows pin the
file path; the row inventory below is the actual profile boundary.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from modsecurity_test_framework.connector_context import connector_root as _selected_connector_root
from typing import Any, Callable, Mapping, Sequence



from modsecurity_connector_ci.lib.runtime_path_utils import prepare_verified_runtime_artifact_root, runtime_artifact_path, write_runtime_artifact_text_atomic

PROFILE = "no-crs"
CONNECTORS = ("apache", "nginx", "haproxy", "envoy", "traefik", "lighttpd")
RECEIPT_KEY = "five_connector_profile_receipt"
RECEIPT_PATH = "logs/five_connector_profile_receipt.log"
SHA256 = re.compile(r"[0-9a-f]{40,64}\Z")
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")

# This is proven row metadata, not a derived compatibility claim.  Keep the
# rows compact because this JSON is emitted directly as a GitHub matrix.
# Every row names the connector's selected integration (Parent readiness
# report, "Selected integration" column): Apache and NGINX run their native
# modules directly, while HAProxy, Envoy, Traefik, and lighttpd run the
# selected native host route (HTX filter, ext_proc, native middleware with
# the persistent UDS engine service, patched-native module) instead of the
# compatibility route their checked-in manifest describes by default.
ROWS: tuple[dict[str, str], ...] = (
    {"connector": "apache", "integration_mode": "native-httpd-module", "protocol": "http1", "phase4_mode": "safe", "connector_profile": "full-lifecycle-low-latency", "evidence_scope": "source-wiring-and-baseline-only"},
    {"connector": "nginx", "integration_mode": "native-nginx-http-module", "protocol": "http1", "phase4_mode": "not_applicable", "connector_profile": "header-compatibility", "evidence_scope": "no-native-body-host-path"},
    {"connector": "haproxy", "integration_mode": "native-htx-filter", "protocol": "http1", "phase4_mode": "not_applicable", "connector_profile": "full-lifecycle-native", "evidence_scope": "no-native-body-host-path"},
    {"connector": "envoy", "integration_mode": "ext_proc", "protocol": "http1", "phase4_mode": "not_applicable", "connector_profile": "full-lifecycle-native", "evidence_scope": "no-native-body-host-path"},
    {"connector": "traefik", "integration_mode": "native-traefik-middleware", "protocol": "http1", "phase4_mode": "not_applicable", "connector_profile": "full-lifecycle-native", "evidence_scope": "no-native-body-host-path"},
    {"connector": "lighttpd", "integration_mode": "patched-native-lighttpd", "protocol": "http1", "phase4_mode": "not_applicable", "connector_profile": "full-lifecycle-native", "evidence_scope": "no-native-body-host-path"},
)
ROW_BY_CONNECTOR = {row["connector"]: row for row in ROWS}

# The checked-in Parent manifests describe each connector's default
# compatibility path.  For the four connectors whose selected route differs,
# verification therefore binds the row to the route the manifest itself
# declares: the manifest keeps its compatibility identity and must list the
# selected transaction contract profile.  The run-local effective manifest
# for the selected route is materialized by resolve-full-lifecycle-profile.py
# (the same overlay the full-lifecycle targets use), so canonical evidence
# records the selected identity instead of the compatibility identity.
SELECTED_ROUTES: dict[str, dict[str, str]] = {
    "haproxy": {
        "integration_mode": "native-htx-filter",
        "contract_profile": "haproxy-htx",
    },
    "envoy": {
        "integration_mode": "ext_proc",
        "contract_profile": "envoy-ext-proc",
        "manifest_integration_mode": "http-ext-authz-service",
    },
    "traefik": {
        "integration_mode": "native-traefik-middleware",
        "contract_profile": "traefik-native-uds",
        "manifest_integration_mode": "http-forwardauth-service",
    },
    "lighttpd": {
        "integration_mode": "patched-native-lighttpd",
        "contract_profile": "lighttpd-patched",
        "manifest_integration_mode": "native-lighttpd-plugin",
    },
}

UNAVAILABLE_PHASE4_STATES = frozenset({"not_implemented", "unsupported_by_host_model"})
# A lane whose evidence scope never reaches the response-body host path cannot
# exercise Phase 4. An implemented but unasserted Phase-4 path, such as one
# that needs a patched host, therefore leaves such a lane not_applicable. Any
# asserted or exercised Phase-4 state still requires the row to be requalified.
UNASSERTED_PHASE4_STATES = frozenset({"implemented_not_asserted"})
NO_RESPONSE_BODY_EVIDENCE_SCOPES = frozenset({
    "no-native-body-host-path", "no-response-body-host-path", "no-response-host-path",
})


def fail(message: str) -> ValueError:
    return ValueError(message)


def profile_row(connector: str) -> dict[str, str]:
    if connector == "haproxy":
        raise fail("unavailable: the legacy HAProxy cell retired with SPOP; select the separate native HTX lane")
    try:
        return dict(ROW_BY_CONNECTOR[connector])
    except KeyError as exc:
        raise fail(f"connector is not in the closed {PROFILE} profile: {connector!r}") from exc


def canonical_capabilities_path(connector: str) -> Path:
    return _selected_connector_root() / "connectors" / connector / "capabilities.json"


def load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise fail(f"cannot read {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise fail(f"{label} must be a JSON object")
    return value


def verify_connector(connector: str) -> dict[str, str]:
    """Verify an allowlisted connector against its canonical source manifest."""
    row = profile_row(connector)
    manifest = load_json(canonical_capabilities_path(connector), "capability manifest")
    if manifest.get("connector") != connector:
        raise fail("capability manifest connector does not match selected row")
    selected = SELECTED_ROUTES.get(connector)
    if selected is None:
        if manifest.get("integration_mode") != row["integration_mode"]:
            raise fail("capability manifest integration_mode does not match selected row")
    else:
        # The checked-in manifest keeps its compatibility identity; the
        # selected native route must be one of the manifest's own declared
        # transaction contract profiles and must match the row exactly.
        if manifest.get("integration_mode") != selected["manifest_integration_mode"]:
            raise fail("capability manifest integration_mode does not match the declared compatibility identity")
        if row["integration_mode"] != selected["integration_mode"]:
            raise fail("selected row integration_mode does not match the selected route")
        contract_profiles = manifest.get("transaction_contract_profiles")
        if (not isinstance(contract_profiles, list)
                or selected["contract_profile"] not in contract_profiles):
            raise fail("capability manifest does not declare the selected transaction contract profile")
    capabilities_value = manifest.get("capabilities")
    if not isinstance(capabilities_value, dict):
        raise fail("capability manifest is missing capabilities")
    if row["protocol"] == "http1":
        http1 = capabilities_value.get("http1_content_length")
        http1_state = http1.get("state") if isinstance(http1, dict) else None
        if http1_state in {None, "not_implemented", "not_applicable", "unsupported_by_host_model"}:
            raise fail("http1 row requires an available http1_content_length capability")
    else:
        raise fail(f"unsupported profile protocol: {row['protocol']}")
    phase4 = capabilities_value.get("phase4")
    phase4_state = phase4.get("state") if isinstance(phase4, dict) else None
    if not phase4_state_matches_row(row, phase4_state):
        if row["phase4_mode"] == "safe":
            raise fail("safe row requires a capability manifest Phase-4 path")
        raise fail("not_applicable row requires an unavailable Phase-4 manifest state")
    return row


def phase4_state_matches_row(row: Mapping[str, str], phase4_state: object) -> bool:
    """Return whether the manifest Phase-4 state supports the row's Phase-4 label."""
    if row["phase4_mode"] == "safe":
        return phase4_state not in {"not_implemented", "unsupported_by_host_model", None}
    if phase4_state in UNAVAILABLE_PHASE4_STATES:
        return True
    return (phase4_state in UNASSERTED_PHASE4_STATES
            and row["evidence_scope"] in NO_RESPONSE_BODY_EVIDENCE_SCOPES)


def verify_row(values: Mapping[str, str]) -> dict[str, str]:
    connector = values.get("connector", "")
    expected = verify_connector(connector)
    for name, expected_value in expected.items():
        if values.get(name) != expected_value:
            raise fail(f"row {name} must be {expected_value!r}, got {values.get(name)!r}")
    return expected


def _token(value: str, label: str, pattern: re.Pattern[str]) -> str:
    if not pattern.fullmatch(value):
        raise fail(f"{label} is invalid")
    return value


def receipt_payload(*, connector: str, run_id: str, connector_commit: str,
                    framework_commit: str, cleanup_status: str) -> dict[str, str | int]:
    row = profile_row(connector)
    _token(run_id, "run id", RUN_ID)
    _token(connector_commit, "connector commit", SHA256)
    _token(framework_commit, "framework commit", SHA256)
    if cleanup_status not in {"passed", "failed"}:
        raise fail("cleanup status must be passed or failed")
    return {
        "schema_version": 1,
        "profile": PROFILE,
        "connector": connector,
        "integration_mode": row["integration_mode"],
        "protocol": row["protocol"],
        "phase4_mode": row["phase4_mode"],
        "connector_profile": row["connector_profile"],
        "evidence_scope": row["evidence_scope"],
        "run_id": run_id,
        "connector_commit": connector_commit,
        "framework_commit": framework_commit,
        "cleanup_status": cleanup_status,
    }


def write_receipt(runtime_root: Path, output: Path, **values: str) -> Path:
    root = prepare_verified_runtime_artifact_root(runtime_root)
    destination = runtime_artifact_path(root, output, "five-connector profile receipt")
    payload = receipt_payload(**values)
    write_runtime_artifact_text_atomic(root, destination, json.dumps(payload, sort_keys=True) + "\n", "five-connector profile receipt")
    return destination


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=(PROFILE,))
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--emit-github-matrix", action="store_true")
    action.add_argument("--emit-connectors", action="store_true")
    action.add_argument("--verify-row", action="store_true")
    action.add_argument("--verify-connector", action="store_true")
    action.add_argument("--write-receipt", action="store_true")
    parser.add_argument("--connector")
    parser.add_argument("--integration-mode")
    parser.add_argument("--protocol")
    parser.add_argument("--phase4-mode")
    parser.add_argument("--connector-profile")
    parser.add_argument("--evidence-scope")
    parser.add_argument("--runtime-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--run-id")
    parser.add_argument("--connector-commit")
    parser.add_argument("--framework-commit")
    parser.add_argument("--cleanup-status")
    return parser.parse_args(argv)


def emit_github_matrix(_: argparse.Namespace) -> str:
    return json.dumps({"include": list(ROWS)}, separators=(",", ":"), sort_keys=True)


def emit_connectors(_: argparse.Namespace) -> str:
    return "\n".join(CONNECTORS)


def verify_declared_row(args: argparse.Namespace) -> None:
    verify_row({
        "connector": args.connector or "",
        "integration_mode": args.integration_mode or "",
        "protocol": args.protocol or "",
        "phase4_mode": args.phase4_mode or "",
        "connector_profile": args.connector_profile or "",
        "evidence_scope": args.evidence_scope or "",
    })


def verify_declared_connector(args: argparse.Namespace) -> None:
    if not args.connector:
        raise fail("--verify-connector requires --connector")
    verify_connector(args.connector)


def write_declared_receipt(args: argparse.Namespace) -> None:
    required = (
        args.runtime_root,
        args.output,
        args.connector,
        args.run_id,
        args.connector_commit,
        args.framework_commit,
        args.cleanup_status,
    )
    if any(value is None for value in required):
        raise fail("--write-receipt requires runtime/output/identity/cleanup arguments")
    write_receipt(
        args.runtime_root,
        args.output,
        connector=args.connector,
        run_id=args.run_id,
        connector_commit=args.connector_commit,
        framework_commit=args.framework_commit,
        cleanup_status=args.cleanup_status,
    )


ACTION_HANDLERS: tuple[tuple[str, Callable[[argparse.Namespace], str | None]], ...] = (
    ("emit_github_matrix", emit_github_matrix),
    ("emit_connectors", emit_connectors),
    ("verify_row", verify_declared_row),
    ("verify_connector", verify_declared_connector),
    ("write_receipt", write_declared_receipt),
)


def execute_action(args: argparse.Namespace) -> None:
    for attribute, action in ACTION_HANDLERS:
        if getattr(args, attribute):
            output = action(args)
            if output is not None:
                print(output)
            return
    raise fail("an action is required")


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        execute_action(args)
        return 0
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
