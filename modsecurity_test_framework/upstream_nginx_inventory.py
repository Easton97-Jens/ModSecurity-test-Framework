"""Complete, payload-free inventory for the upstream NGINX adapter.

This module reads Framework data; it does not start a host or execute a case.
``ready`` describes an executable contract, never an observed test result.
The upstream adapter deliberately does not inherit the Parent source layout,
active-inventory selectors, capability declarations, or native-event evidence.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any

from .contracts import normalize_expectation
from .runners import runner_core


PROFILE = "nginx-upstream"
CONTRACT_CATALOG = "modsecurity_test_framework/data/framework-contract-catalog.json"
NO_CRS_CATALOG = "tests/cases/no-crs-baseline/catalog.json"
_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_YAML_KINDS = frozenset({"yaml_case", "native_operation_fixture"})
_SOURCE_KINDS = _YAML_KINDS | {"no_crs_catalog"}
_UPSTREAM_DIRECTIVES = frozenset({
    "modsecurity", "modsecurity_rules", "modsecurity_rules_file",
    "modsecurity_rules_remote", "modsecurity_transaction_id", "modsecurity_use_error_log",
})
_HTTP_EXPECTATIONS = frozenset({
    "status", "intervention", "rule_id", "response_contains", "audit_log", "variants", "transport",
})
_REQUEST_FIELDS = frozenset({"method", "path", "headers", "body", "multipart"})
_RESPONSE_FIELDS = frozenset({"body", "content_type", "headers", "omit_headers"})


class InventoryError(ValueError):
    """The selected source corpus cannot be classified without dropping data."""


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError("duplicate JSON mapping field")
        result[key] = value
    return result


def _source_path(root: Path, relative: str) -> Path:
    name = PurePosixPath(relative)
    if (not relative or name.is_absolute() or ".." in name.parts
            or str(name) != relative or "\\" in relative):
        raise InventoryError("invalid Framework-relative source path")
    path = root
    for part in name.parts:
        path /= part
        if path.is_symlink():
            raise InventoryError("symlinked Framework source is not admitted")
    return path


def _read_text(root: Path, relative: str) -> str:
    path = _source_path(root, relative)
    try:
        metadata = path.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _MAX_SOURCE_BYTES:
            raise InventoryError("Framework source must be a bounded regular file")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise InventoryError("Framework inventory source is unavailable") from error


def _read_json(root: Path, relative: str) -> Any:
    try:
        return json.loads(_read_text(root, relative), object_pairs_hook=_unique_json_pairs)
    except json.JSONDecodeError as error:
        raise InventoryError("invalid Framework JSON source") from error


def _read_yaml(root: Path, relative: str, *, native_fixture: bool = False) -> Mapping[str, Any]:
    # Admit the file before invoking the existing shared YAML reader. That
    # reader retains the Framework's optional-PyYAML/minimal-parser contract.
    _read_text(root, relative)
    path = _source_path(root, relative)
    try:
        document = (runner_core.MinimalYamlParser(path).parse() if native_fixture
                    else runner_core.load_case(path))
    except (ValueError, TypeError, KeyError, OSError) as error:
        raise InventoryError("YAML case does not satisfy the shared case schema") from error
    if not isinstance(document, Mapping) or not isinstance(document.get("name"), str):
        raise InventoryError("YAML case requires a mapping and a name")
    # A registered native-operation fixture is an intentionally deferred
    # descriptor, not a generic runtime YAML case. Its association stays visible
    # without passing it through a validator for a different executable shape.
    return document


def _no_crs_cases(root: Path) -> dict[str, Mapping[str, Any]]:
    document = _read_json(root, NO_CRS_CATALOG)
    if not isinstance(document, Mapping) or not isinstance(document.get("cases"), list):
        raise InventoryError("No-CRS inventory requires cases")
    records: dict[str, Mapping[str, Any]] = {}
    for case in document["cases"]:
        if not isinstance(case, Mapping) or not isinstance(case.get("case_id"), str):
            raise InventoryError("invalid No-CRS case record")
        identifier = "no-crs-baseline:" + case["case_id"]
        if identifier in records:
            raise InventoryError("duplicate No-CRS case identifier")
        records[identifier] = case
    return records


def _configuration(case: Mapping[str, Any]) -> dict[str, Any] | None:
    invocations = case.get("config_invocations", {})
    if not isinstance(invocations, Mapping) or "nginx" not in invocations:
        return None
    value = invocations["nginx"]
    required = {"operation", "directive", "value", "expected_exit_code", "expected_outcome",
                "error_class", "diagnostic_fragments"}
    if not isinstance(value, Mapping) or set(value) != required:
        raise InventoryError("invalid NGINX configuration descriptor")
    if (value["operation"] not in {"configtest", "startup"}
            or value["expected_outcome"] not in {"config_accepted", "config_rejected"}
            or type(value["expected_exit_code"]) is not int
            or not 0 <= value["expected_exit_code"] <= 255
            or not isinstance(value["directive"], str)
            or re.fullmatch(r"[a-z][a-z0-9_]*", value["directive"]) is None
            or not isinstance(value["value"], str)
            or not isinstance(value["error_class"], str)
            or not isinstance(value["diagnostic_fragments"], list)
            or not all(isinstance(item, str) and item for item in value["diagnostic_fragments"])):
        raise InventoryError("invalid NGINX configuration descriptor fields")
    return dict(value)


def load_configuration(framework_root: Path, case_id: str) -> dict[str, Any]:
    """Read an explicit NGINX configuration operation from its canonical data.

    Values and expected diagnostic fragments are execution inputs. They are
    deliberately absent from the payload-free inventory and result summaries.
    """
    case = _no_crs_cases(Path(framework_root).resolve()).get(case_id)
    descriptor = _configuration(case) if case is not None else None
    if descriptor is None:
        raise InventoryError("case has no NGINX configuration descriptor")
    return descriptor


def _expectations(expectation: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    if expectation["kind"] != "compound":
        return [expectation]
    return [leaf for item in expectation["conditions"] for leaf in _expectations(item)]


def _capabilities(record: Mapping[str, Any], document: Mapping[str, Any] | None) -> list[str]:
    names = set(record.get("required_capabilities", []))
    if document is not None:
        names.update(document.get("required_capabilities", []))
        declared = document.get("capabilities", [])
        if isinstance(declared, list):
            names.update(declared)
        elif isinstance(declared, Mapping):
            names.update(key for key, value in declared.items() if value is True and key != "runtime_verified")
    if any(not isinstance(name, str) for name in names):
        raise InventoryError("capability identifiers must be strings")
    return sorted(names)


def _outcome(status: str, code: str, reason: str, required: bool) -> dict[str, Any]:
    return {"status": status, "reason_code": code, "reason": reason, "required": required}


def _foreign_connector(raw: Mapping[str, Any], document: Mapping[str, Any] | None) -> bool:
    declared = raw.get("connectors", [])
    if declared and "nginx" not in declared and "common" not in declared:
        return True
    if document is None:
        return False
    if document.get("connector") not in (None, "", "common", "nginx"):
        return True
    scopes = document.get("metadata", {})
    scopes = scopes.get("connector_scope", []) if isinstance(scopes, Mapping) else []
    scopes = [scopes] if isinstance(scopes, str) else scopes
    return bool(scopes and "nginx" not in scopes and "common" not in scopes)


def _configuration_supported(descriptor: Mapping[str, Any]) -> bool:
    if descriptor["directive"] in _UPSTREAM_DIRECTIVES:
        return True
    # Rejection of an unknown directive is itself a valid upstream contract.
    # A positive test of a fork-only directive is a different contract.
    expected = 'unknown directive "' + descriptor["directive"] + '"'
    return (descriptor["expected_outcome"] == "config_rejected"
            and any(expected in item for item in descriptor["diagnostic_fragments"]))


def _classify(row: dict[str, Any], raw: Mapping[str, Any], document: Mapping[str, Any] | None,
              descriptor: Mapping[str, Any] | None, *, with_crs: bool) -> dict[str, Any]:
    if raw.get("deprecated_alias_for"):
        row["alias_of"] = "no-crs-baseline:" + raw["deprecated_alias_for"]
        return _outcome("not_applicable", "deprecated_alias", "A declared alias retains its canonical target.", False)
    if _foreign_connector(raw, document):
        return _outcome("not_applicable", "other_connector", "The source explicitly selects another connector.", False)
    if row["requires_crs"] and not with_crs:
        return _outcome("not_applicable", "crs_not_selected", "This case requires the optional With-CRS variant.", False)
    if any(source["kind"] == "native_operation_fixture" for source in row["sources"]):
        return _outcome("not_executable", "native_fixture_is_not_executor",
                        "The native fixture is a source association, not an executor for the generic catalog expectation.", True)
    if descriptor is not None and not _configuration_supported(descriptor):
        return _outcome("not_executable", "fork_configuration_contract",
                        "This configuration expectation requires a directive implemented by the separate connector project.", False)
    if descriptor is not None and descriptor["operation"] == "configtest":
        return _outcome("ready", "configuration_contract", "The explicit configuration rejection or acceptance can be observed with nginx -t.", True)
    if document is None:
        code = "native_host_driver_required" if raw.get("native_invocations") else "catalog_executor_missing"
        return _outcome("not_executable", code, "This catalog contract has no standalone upstream executor.", True)
    if not runner_core.is_runtime_materializable(document):
        return _outcome("not_executable", "nonmaterializable_descriptor",
                        "The source explicitly declares that it has no executable runtime realization.", True)
    nginx = document.get("nginx", {})
    directives = re.findall(r"\bmodsecurity(?:_[a-z0-9_]+)?\b", str(nginx.get("location_directives", "")))
    if "phase4_mode" in nginx or any(item not in _UPSTREAM_DIRECTIVES for item in directives):
        return _outcome("not_executable", "fork_nginx_directive",
                        "The YAML requires a custom NGINX directive outside the upstream module interface.", False)
    if nginx:
        return _outcome("not_executable", "custom_nginx_configuration",
                        "The YAML requires a host configuration extension not implemented by this adapter.", True)
    if document.get("full_lifecycle"):
        return _outcome("not_executable", "native_lifecycle_driver_required",
                        "Chunk, lifecycle, timing or event observations require their declared specialized host driver.", True)
    # The shared minimal YAML reader preserves an inline empty sequence as
    # the literal "[]"; it has the same metadata meaning as PyYAML's [].
    event_fields = document.get("expected_event_fields")
    if event_fields and event_fields != "[]":
        return _outcome("not_executable", "native_event_collector_required",
                        "The required native event fields cannot be inferred from an HTTP status or rule match.", True)
    expect = document.get("expect", {})
    if expect.get("phase4_log"):
        return _outcome("not_executable", "custom_phase4_event_log",
                        "The case requires the separate connector's Phase-4 event log.", False)
    variants = expect.get("variants", {})
    effective = dict(expect)
    effective.pop("variants", None)
    if isinstance(variants, Mapping):
        effective.update(variants.get("with-crs" if with_crs else "no-crs", {}))
    if effective.get("transport", "http_status") != "http_status":
        return _outcome("not_executable", "transport_observer_required",
                        "The expected transport outcome needs a dedicated transport observer.", True)
    if set(expect) - _HTTP_EXPECTATIONS or set(effective) - _HTTP_EXPECTATIONS:
        return _outcome("not_executable", "unsupported_assertion",
                        "The source contains an assertion outside the HTTP adapter contract.", True)
    if (set(document.get("request", {})) - _REQUEST_FIELDS
            or set(document.get("response", {})) - _RESPONSE_FIELDS):
        return _outcome("not_executable", "unsupported_fixture",
                        "The source requires a request or response fixture not implemented by the HTTP adapter.", True)
    for leaf in _expectations(row["_expectation"]):
        if leaf["kind"] == "event" and set(leaf.get("fields", [])) <= {"audit_log"} and not leaf.get("event_type"):
            continue
        if leaf["kind"] not in {"http_status", "intervention", "rule_match", "response_body", "event"}:
            return _outcome("not_executable", "canonical_observer_required",
                            "The canonical expectation requires an observer beyond HTTP, body and audit assertions.", True)
        if leaf["kind"] == "event":
            return _outcome("not_executable", "canonical_event_observer_required",
                            "The canonical event assertion has no upstream event collector.", True)
    return _outcome("ready", "http_contract", "The materializable HTTP, response and audit assertions can be executed against the supplied upstream build.", True)


def _yaml_sources(root: Path) -> set[str]:
    base = _source_path(root, "tests/cases")
    if not base.is_dir():
        raise InventoryError("Framework YAML case root is missing")
    result: set[str] = set()
    for current, directories, filenames in os.walk(base, followlinks=False):
        if any((Path(current) / name).is_symlink() for name in directories):
            raise InventoryError("symlinked YAML case directory is not admitted")
        for name in filenames:
            if name.endswith((".yaml", ".yml")):
                relative = (Path(current) / name).relative_to(root).as_posix()
                _source_path(root, relative)
                result.add(relative)
    return result


def build_inventory(framework_root: Path, *, with_crs: bool = False) -> dict[str, Any]:
    """Classify every canonical case and account for every checked-in YAML.

    No case is selected by filename, historical status, or a broad capability
    flag. Required but unimplemented contracts remain visible blockers for a
    complete run. The caller may explicitly run a narrower supported suite,
    but must retain that scope in its outcome.
    """
    if type(with_crs) is not bool:
        raise InventoryError("with_crs must be a Boolean")
    root = Path(framework_root).resolve()
    catalog = _read_json(root, CONTRACT_CATALOG)
    if (not isinstance(catalog, Mapping) or catalog.get("schema_version") != 1
            or not isinstance(catalog.get("tests"), list) or not catalog["tests"]):
        raise InventoryError("invalid public contract catalog")
    no_crs = _no_crs_cases(root)
    rows: list[dict[str, Any]] = []
    identifiers: set[str] = set()
    source_owners: dict[str, str] = {}
    for record in catalog["tests"]:
        identifier = record.get("framework_test_id") if isinstance(record, Mapping) else None
        if not isinstance(identifier, str) or identifier in identifiers:
            raise InventoryError("missing or duplicate canonical case identifier")
        identifiers.add(identifier)
        sources = record.get("sources")
        if not isinstance(sources, list) or not sources:
            raise InventoryError("canonical case requires source associations")
        documents: list[tuple[str, Mapping[str, Any]]] = []
        for source in sources:
            if (not isinstance(source, Mapping) or set(source) != {"kind", "path"}
                    or source["kind"] not in _SOURCE_KINDS or not isinstance(source["path"], str)):
                raise InventoryError("invalid canonical source association")
            _source_path(root, source["path"])
            if source["kind"] in _YAML_KINDS:
                path = source["path"]
                if not path.startswith("tests/cases/") or not path.endswith(".yaml") or path in source_owners:
                    raise InventoryError("ambiguous or out-of-scope YAML source association")
                source_owners[path] = identifier
                documents.append((path, _read_yaml(root, path, native_fixture=source["kind"] == "native_operation_fixture")))
            elif source["path"] != NO_CRS_CATALOG or identifier not in no_crs:
                raise InventoryError("invalid No-CRS source association")
        if len(documents) > 1:
            raise InventoryError("multiple YAML realizations need an explicit execution contract")
        document = documents[0][1] if documents else None
        raw = no_crs.get(identifier, {})
        descriptor = _configuration(raw)
        try:
            expectation = normalize_expectation(record["expectation"])
        except (ValueError, KeyError, TypeError) as error:
            raise InventoryError("invalid canonical expectation") from error
        kind = ("configuration" if descriptor is not None else
                "native_operation" if any(s["kind"] == "native_operation_fixture" for s in sources) or raw.get("native_invocations") and document is None else
                "http" if document is not None else "contract_only")
        row: dict[str, Any] = {
            "id": identifier, "name": document["name"] if document else raw.get("case_id", record.get("display_name", identifier)),
            "source": documents[0][0] if documents else None, "sources": sources,
            "kind": kind, "declared_status": document.get("status") if document else None,
            "capabilities": _capabilities(record, document),
            "expectation_kinds": sorted({leaf["kind"] for leaf in _expectations(expectation)}),
            "requires_crs": bool(document.get("requires_crs", False) if document else record.get("applicability", {}).get("requires_crs", False)),
            "_expectation": expectation,
        }
        if descriptor is not None:
            row["descriptor"] = {"source": NO_CRS_CATALOG, "case_id": raw["case_id"], "connector": "nginx"}
        row.update(_classify(row, raw, document, descriptor, with_crs=with_crs))
        row.pop("_expectation")
        rows.append(row)
    if source_owners.keys() != _yaml_sources(root):
        raise InventoryError("canonical source associations do not cover the complete YAML corpus")
    if set(no_crs) != {identifier for identifier in identifiers if identifier.startswith("no-crs-baseline:")}:
        raise InventoryError("canonical inventory does not cover the complete No-CRS catalog")
    rows.sort(key=lambda row: row["id"])
    counts = Counter(row["status"] for row in rows)
    return {
        "schema_version": 1, "profile": PROFILE, "variant": "with-crs" if with_crs else "no-crs",
        "corpus": {"canonical_cases": len(rows), "yaml_sources": len(source_owners), "no_crs_cases": len(no_crs)},
        "cases": rows, "selected_count": counts["ready"],
        "selected_ids": [row["id"] for row in rows if row["status"] == "ready"],
        "required_count": sum(row["required"] for row in rows),
        "required_not_executable_count": sum(row["required"] and row["status"] == "not_executable" for row in rows),
        "status_counts": {status: counts[status] for status in ("ready", "not_applicable", "not_executable")},
    }
