"""Bind existing Framework cases and their unchanged assertions to native lanes."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from connector_native_tests.native_common import NativeLaneError, _artifact
from modsecurity_test_framework.runners import runner_core as core

MAX_CASES = 32
MAX_CASE_BYTES = 256 * 1024
MAX_ENTITY = 64 * 1024
TRACE_HEADERS = {"x-request-id", "x-msconnector-composite-lease"}
MAX_ORIGIN_HEADER_FIELDS = 64
MAX_ORIGIN_HEADER_BYTES = 8192
ORIGIN_MANAGED_HEADERS = {"content-length", "transfer-encoding", "content-type", "connection",
                          "keep-alive", "upgrade", "trailer", "te", "server", "date",
                          "proxy-authenticate", "proxy-authorization"}


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def origin_response_header_entries(case: dict) -> list[tuple[str, str]]:
    """Bound the literal headers emitted beside the origin's own HTTP/1 framing."""
    response = case.get("response", {})
    if not isinstance(response, dict) or not isinstance(response.get("headers", {}), dict):
        raise NativeLaneError("catalogue origin headers require a scalar mapping")
    headers = response.get("headers", {})
    if len(headers) > MAX_ORIGIN_HEADER_FIELDS:
        raise NativeLaneError("catalogue origin header count exceeds its bound")
    entries, seen, size = [], set(), 0
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str) or \
                not re.fullmatch(r"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+", name) or \
                re.search(r"[\x00-\x1f\x7f]", value) or value != value.strip():
            raise NativeLaneError("catalogue origin header cannot be materialized faithfully")
        lowered = name.lower()
        if lowered in ORIGIN_MANAGED_HEADERS or lowered in seen:
            raise NativeLaneError("catalogue origin header collides with owned framing or fields")
        try:
            size += len((name + ": " + value + "\r\n").encode("latin-1"))
        except UnicodeEncodeError as error:
            raise NativeLaneError("catalogue origin header exceeds its HTTP/1 encoding") from error
        if size > MAX_ORIGIN_HEADER_BYTES:
            raise NativeLaneError("catalogue origin header bytes exceed their bound")
        seen.add(lowered)
        entries.append((name, value))
    return entries


def origin_response_content_type_value(case: dict) -> str:
    value = case.get("response", {}).get("content_type", "text/plain")
    if not isinstance(value, str) or not 1 <= len(value) <= 256 or \
            not value.isascii() or value != value.strip() or re.search(r"[\x00-\x1f\x7f]", value):
        raise NativeLaneError("catalogue origin content type cannot be materialized faithfully")
    return value


def validate_supported(case: dict, *, origin_response_headers: bool = False,
                       origin_response_content_type: bool = False) -> tuple[dict, str]:
    """Refuse unsupported semantics before building or sending host traffic."""
    if type(origin_response_headers) is not bool or type(origin_response_content_type) is not bool:
        raise NativeLaneError("catalogue origin materializer selection must be boolean")
    if not core.is_runtime_materializable(case) or core.case_requires_crs(case) or \
            core.modsecurity_test_variant() == "with-crs":
        raise NativeLaneError("catalogue lane requires materializable cases without CRS")
    if case.get("config") or case.get("nginx") or case.get("full_lifecycle"):
        raise NativeLaneError("catalogue host-specific configuration is not supported")
    expect = core.effective_expect(case)
    if set(expect) - {"status", "intervention", "rule_id", "response_contains",
                      "audit_log", "phase4_log", "transport"} or expect.get("phase4_log") or \
            expect.get("transport", "http_status") != "http_status":
        raise NativeLaneError("catalogue expectation requires unsupported evidence")
    disruptive = expect.get("intervention") in {"deny", "block", "redirect"}
    named_rule = expect.get("rule_id") not in (None, "", "none")
    if disruptive != named_rule:
        raise NativeLaneError("catalogue native rule expectation is not observable in this lane")
    capabilities = case.get("capabilities", {})
    if isinstance(capabilities, dict):
        phases = [phase for phase in ("phase1", "phase2", "phase3", "phase4")
                  if capabilities.get(phase)]
    else:
        phases = [phase for phase in capabilities
                  if phase in {"phase1", "phase2", "phase3", "phase4"}]
    if len(phases) != 1:
        raise NativeLaneError("catalogue lane requires exactly one declared native phase")
    request = case["request"]
    if set(request) - {"method", "path", "headers", "body"}:
        raise NativeLaneError("catalogue request needs an unsupported materializer")
    target = str(request.get("path", "/"))
    if not target.startswith("/") or re.search(r"[\x00-\x20\x7f]", target) or "#" in target:
        raise NativeLaneError("catalogue request target is not a bounded origin target")
    entries = core.request_header_entries(case)
    names = [name.lower() for name, _ in entries]
    if set(names) & TRACE_HEADERS or "transfer-encoding" in names or \
            any(names.count(name) != 1 for name in ("host", "content-length") if name in names):
        raise NativeLaneError("catalogue request collides with bounded fixture framing or correlation")
    body = core.request_body_bytes(case)
    if len(body) > MAX_ENTITY or len(core.response_body(case).encode()) > MAX_ENTITY:
        raise NativeLaneError("catalogue entity exceeds the fixture bound")
    for name, value in entries:
        if not re.fullmatch(r"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+", name) or \
                re.search(r"[\r\n\x00]", str(value)):
            raise NativeLaneError("catalogue header cannot be materialized faithfully")
        if name.lower() == "content-length" and str(value) != str(len(body)):
            raise NativeLaneError("catalogue declared length differs from its original body")
    response_fields = {"body", "headers"} if origin_response_headers else {"body"}
    if origin_response_content_type:
        response_fields.add("content_type")
    if set(case.get("response", {})) - response_fields:
        raise NativeLaneError("catalogue response needs an unsupported origin materializer")
    if origin_response_headers:
        origin_response_header_entries(case)
    if origin_response_content_type:
        origin_response_content_type_value(case)
    return expect, phases[0]


@dataclass(frozen=True)
class CatalogCase:
    path: Path
    document: dict
    source: dict
    case_id: str
    expect: dict
    phase: str
    origin_response_headers: bool = False
    origin_response_content_type: bool = False

    def binding(self) -> dict:
        binding = {"case_id": self.case_id, "yaml": self.source,
                "expect": self.expect, "expect_sha256": _digest(self.expect),
                "rules_sha256": hashlib.sha256(self.document["rules"].encode()).hexdigest(),
                "request_sha256": _digest(self.document["request"]),
                "variant": core.modsecurity_test_variant()}
        if self.origin_response_headers or self.origin_response_content_type:
            return {**binding,
                    **({"origin_response_headers": True} if self.origin_response_headers else {}),
                    **({"origin_response_content_type": True} if self.origin_response_content_type else {}),
                    "response_sha256": _digest(self.document.get("response", {}))}
        return binding

    def verify_unchanged(self):
        if _artifact(self.path) != self.source or \
                core.load_case(self.path) != self.document or \
                core.effective_expect(self.document) != self.expect:
            raise NativeLaneError("selected catalogue source or expectations changed")

    def native_case(self, identity: str) -> dict:
        disruptive = self.expect.get("intervention") in {"deny", "block", "redirect"}
        return {"name": self.case_id, "transaction_id": identity,
                "rule_id": str(self.expect["rule_id"]) if disruptive else None,
                "requested_action": "redirect" if self.expect.get("intervention") == "redirect" else "deny",
                "native_http_status": self.expect["status"],
                "upstream_expected": not (disruptive and self.phase in {"phase1", "phase2"}),
                "expected_request_bytes": len(core.request_body_bytes(self.document))}


def load_cases(paths: list[Path], framework: Path, *,
               origin_response_headers: bool = False,
               origin_response_content_type: bool = False) -> list[CatalogCase]:
    if not 1 <= len(paths) <= MAX_CASES:
        raise NativeLaneError("explicit catalogue selection must contain 1..32 cases")
    allowed = (framework / "tests/cases").resolve(strict=True)
    results = []
    identities = set()
    for path in paths:
        path = path if path.is_absolute() else framework / path
        if ".." in path.parts or path.suffix not in {".yaml", ".yml"} or \
                any(parent.is_symlink() for parent in (path, *path.parents)) or \
                not path.resolve(strict=True).is_relative_to(allowed):
            raise NativeLaneError("catalogue source is not a regular in-Framework case")
        path = path.resolve(strict=True)
        if path.stat().st_size > MAX_CASE_BYTES:
            raise NativeLaneError("catalogue source exceeds its bound")
        source = _artifact(path)
        case = dict(core.load_case(path))
        expect, phase = validate_supported(case, origin_response_headers=origin_response_headers,
                                          origin_response_content_type=origin_response_content_type)
        identity = core.runtime_case_id(case, path)
        if identity in identities:
            raise NativeLaneError("catalogue case identity is duplicated")
        identities.add(identity)
        selected = CatalogCase(path, case, source, identity, expect, phase,
                               origin_response_headers=origin_response_headers,
                               origin_response_content_type=origin_response_content_type)
        selected.verify_unchanged()
        results.append(selected)
    return results


def assert_observation(selected: CatalogCase, response: dict, *, body_file: Path,
                       audit_file: Path, rows: list[dict]) -> list[str]:
    """Use original assertions and require original observed native rule/phase."""
    selected.verify_unchanged()
    errors = core.assert_case_artifacts(selected.document, response,
                                       response_body_file=body_file, audit_log_file=audit_file)
    with body_file.open("rb") as source:
        actual_body = source.read(MAX_ENTITY + 1)
    payload = response.get("body")
    expected_digest = hashlib.sha256(payload).hexdigest() if isinstance(payload, bytes) else \
        response.get("body_sha256")
    expected_length = len(payload) if isinstance(payload, bytes) else response.get("body_length")
    if len(actual_body) > MAX_ENTITY or len(actual_body) != expected_length or \
            hashlib.sha256(actual_body).hexdigest() != expected_digest:
        errors.append("catalogue response body file differs from actual client bytes")
    if response.get("truncated"):
        errors.append("catalogue HTTP response ended before its declared framing")
    decisions = [row for row in rows if row.get("event") == "engine_decision"]
    disruptive = selected.expect.get("intervention") in {"deny", "block", "redirect"}
    if disruptive:
        phase = {"phase1": "request_headers", "phase2": "request_body",
                 "phase3": "response_headers", "phase4": "response_body"}[selected.phase]
        if len(decisions) != 1 or decisions[0].get("phase") != phase or \
                decisions[0].get("rule_id") != str(selected.expect["rule_id"]) or \
                decisions[0].get("http_status") != selected.expect["status"]:
            errors.append("catalogue original native rule/phase/status differs")
    elif decisions:
        errors.append("catalogue pass-through received a native intervention")
    return errors
