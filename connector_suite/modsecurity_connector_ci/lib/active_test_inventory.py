"""Admit the complete, expanded Parent test inventory before starting a child.

An execution is a selector, not a case. Its explicit cases include independently
exercised parameters and native fixture scenarios, even when a collector runs
them together. Source digests make changed collectors require reviewed expansion.
"""
from __future__ import annotations
import argparse
import ast
from dataclasses import dataclass
import hashlib
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Any
import unittest

from modsecurity_test_framework.connector_context import (
    ConnectorContext, ContextError, connector_root, source_path, test_root, validate_checkout,
    validate_framework_checkout,
)
from modsecurity_test_framework import product_contracts as products


HARD_CASE_LIMIT = 100
PYTHON_STAGING_TARGET = (
    "modsecurity_connector_tests.test_ci_security_workflows.CiSecurityWorkflowTest."
    "test_python_patch_updater_separates_trusted_stages_and_writer_scope"
)
PYTHON_STAGING_AWK_SHA256 = "5138495217aca091cb7c6af66c98d01c487374add706feb5190c232a192a5c17"
PYTHON_STAGING_CASES = {
    "exact two primary files": "offline.maintenance-integrity.python-staging.case",
    "retired archive companion": "offline.maintenance-integrity.python-staging.retired-companion",
    "executable primary": "offline.maintenance-integrity.python-staging.executable-primary",
    "missing primary": "offline.maintenance-integrity.python-staging.missing-primary",
}
INVENTORY_PATH = Path("config/testing/active-cases.json")
MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
INVENTORY_DIRECTORY_ERROR = "inventory directory authority is invalid"
IDENTIFIER = re.compile(r"[a-z][a-z0-9_.-]{0,127}", re.ASCII)
PYTHON_TARGET = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){2,}", re.ASCII)
GO_TEST = re.compile(r"Test\w+(?:/[A-Za-z0-9_.:=+-]+)*", re.ASCII)
GO_ALL_PACKAGES = "./..."
TRAEFIK_NATIVE_MODULE = "connectors/traefik/native_middleware"
GO_MODULES = frozenset({
    "connectors/envoy/ext_proc", TRAEFIK_NATIVE_MODULE,
    "connectors/traefik/response_observer", "connectors/traefik/composite_middleware",
})
RUNTIME_CONNECTORS = ("apache", "haproxy", "envoy", "traefik", "lighttpd")
NATIVE_ARGUMENTS = {
    "connectors/traefik/scripts/runtime-native-informational.sh": frozenset({()}),
    "ci/checks/common/run-active-authorization-timeout.sh": frozenset(
        (scenario,) for scenario in ("incomplete-headers", "incomplete-body")),
    "ci/runtime/lifecycle/run-active-no-crs-case.sh": frozenset(
        (connector,) for connector in (*RUNTIME_CONNECTORS, "nginx")),
    "ci/runtime/lifecycle/run-active-crs-case.sh": frozenset(
        (connector,) for connector in RUNTIME_CONNECTORS),
    "ci/runtime/lifecycle/run-connector-stage.sh": frozenset(
        (connector, stage) for connector in RUNTIME_CONNECTORS
        for stage in ("config_load", "start_smoke")),
    "ci/checks/security/check-workflow-fixture.sh": frozenset(
        (scenario,) for scenario in ("insecure", "safe", "permission-unsafe", "permission-safe")),
    "ci/checks/common/run-active-header-case.sh": frozenset(
        (scenario,) for scenario in ("valid-length", "duplicate-length", "overflow-length")),
    "connectors/nginx/harness/run-active-functional-a.sh": frozenset({()}),
    "ci/checks/common/run-active-targeted-evaluator.sh": frozenset({()}),
    "ci/checks/common/check-common-memory-safety.sh": frozenset({()}),
    "ci/checks/security/run-active-runtime-path-policy.sh": frozenset(
        (scenario,) for scenario in ("python-allowed", "python-blocked", "shell-allowed", "shell-blocked")),
}

# Explicit specialist selectors remain outside the automatic 100-case suite.
# This closed list does not admit arbitrary Go/native exceptions or relax source,
# expansion, provenance, output-path, or runtime identity validation.
INFORMATIONAL_SPECIALISTS = {
    "specialist.sec-traefik-native-001." + suffix: {
        "kind": "go", "module": TRAEFIK_NATIVE_MODULE,
        "package": ".", "test": test,
    }
    for suffix, test in (
        ("final-decision", "TestInformationalResponseFinalDecision"),
        ("request-eos", "TestInformationalResponseDoesNotDrainRequest"),
        ("implicit-final", "TestInformationalResponseImplicitFinal"),
        ("streaming", "TestInformationalResponseStreamsBeforeEOS"),
        ("upgrade", "TestInformationalResponseSwitchingProtocolsRemainsTerminal"),
        ("header-bounds", "TestInformationalResponseRejectsInvalidHeaders"),
    )
}
INFORMATIONAL_SPECIALISTS["specialist.sec-traefik-native-001.host"] = {
    "kind": "native", "script": "connectors/traefik/scripts/runtime-native-informational.sh",
    "args": [],
}


TRAEFIK_REQUEST_HOLD_SPECIALIST_ID = "specialist.traefik-native-request-hold.gates-p2-and-p3"
TRAEFIK_REQUEST_HOLD_SPECIALIST = {
    "kind": "go",
    "module": TRAEFIK_NATIVE_MODULE,
    "package": ".",
    "test": "TestRequestHoldGatesP2AndP3WithoutWaitingForP4"
}


class InventoryError(ValueError):
    """The complete active selection cannot be admitted safely."""


class ExecutionFailure(InventoryError):
    """A failed child attempt with a result suitable for the run summary."""

    def __init__(self, message: str, result: dict[str, Any]):
        super().__init__(message)
        self.result = result


def _rust_tool_identity(path: Path) -> str:
    if not isinstance(path, Path) or not path.is_absolute() or path.resolve(strict=True) != path:
        raise InventoryError("Rust tools require explicit physical absolute executables")
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid not in {0, os.geteuid()} or
            metadata.st_mode & 0o022 or not os.access(path, os.X_OK)):
        raise InventoryError("Rust tools must be protected owned executables")
    with path.open("rb") as source:
        if source.read(4) != b"\x7fELF":
            raise InventoryError("Rust controller requires native ELF tools, not installers or shims")
        source.seek(0)
        return hashlib.file_digest(source, "sha256").hexdigest()


@dataclass(frozen=True)
class RustCommonExecutionTools:
    cargo: Path
    rustc: Path
    cargo_home: Path
    rust_version: str
    rust_host: str
    development_framework_revision: str | None = None
    cargo_sha256: str = ""
    rustc_sha256: str = ""

    @classmethod
    def capture(cls, cargo: Path, rustc: Path, cargo_home: Path, rust_version: str,
                rust_host: str, development_framework_revision: str | None = None):
        tools = cls(cargo, rustc, cargo_home, rust_version, rust_host, development_framework_revision,
                    _rust_tool_identity(cargo), _rust_tool_identity(rustc))
        tools.recheck()
        return tools

    def recheck(self, context: ConnectorContext | None = None) -> None:
        if (not isinstance(self.rust_version, str) or
                re.fullmatch(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", self.rust_version) is None or
                not isinstance(self.rust_host, str) or len(self.rust_host) > 128 or
                re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,}", self.rust_host) is None):
            raise InventoryError("Rust controller requires exact stable version and host identities")
        if (not isinstance(self.cargo_home, Path) or not self.cargo_home.is_absolute() or
                self.cargo_home.resolve(strict=True) != self.cargo_home):
            raise InventoryError("Cargo home must be an explicit physical absolute directory")
        metadata = self.cargo_home.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid not in {0, os.geteuid()} or metadata.st_mode & 0o022):
            raise InventoryError("Cargo home must be an owned protected directory")
        if context is not None and any(self.cargo_home == root or root in self.cargo_home.parents
                                       for root in (context.connector, context.tests)):
            raise InventoryError("Cargo home must remain external to both source checkouts")
        if self.cargo_sha256 != _rust_tool_identity(self.cargo) or self.rustc_sha256 != _rust_tool_identity(self.rustc):
            raise InventoryError("captured Rust tool bytes changed before execution")
        if self.development_framework_revision is not None and re.fullmatch(
                r"[a-f0-9]{40}", self.development_framework_revision) is None:
            raise InventoryError("Rust tools require the exact development Framework revision")


@dataclass(frozen=True)
class Inventory:
    root: Path
    digest: str
    executions: tuple[dict[str, Any], ...]
    case_ids: tuple[str, ...]
    path: Path | None = None
    offline_case_ids: tuple[str, ...] = ()
    source_map_sha256: str | None = None
    connector_source_paths: tuple[str, ...] = ()
    product_contract: products.ProductContract | None = None
    product_admission: products.ProductAdmission | None = None

    @property
    def core_case_ids(self) -> tuple[str, ...]:
        exceptions = frozenset(self.offline_case_ids)
        return tuple(identifier for identifier in self.case_ids if identifier not in exceptions)

    @property
    def default_executions(self) -> tuple[dict[str, Any], ...]:
        on_demand = frozenset(self.offline_case_ids)
        return tuple(item for item in self.executions
                     if not any(case["id"] in on_demand for case in item["cases"]))


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError("inventory contains a duplicate JSON key")
        result[key] = value
    return result


def _keys(value: Any, required: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != required:
        raise InventoryError(f"{label} must use the closed inventory schema")


def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise InventoryError(f"{label} must be a stable nonempty identifier")
    return value


def _identifiers(value: Any, label: str) -> None:
    if not isinstance(value, list) or not value:
        raise InventoryError(f"{label} must be a nonempty unique identifier list")
    for item in value:
        _identifier(item, label)
    if len(value) != len(set(value)):
        raise InventoryError(f"{label} must be a nonempty unique identifier list")


def _relative_path(value: Any) -> PurePosixPath:
    if (not isinstance(value, str) or not value or "\\" in value or
            any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise InventoryError("source path must be a canonical relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in value.split("/")):
        raise InventoryError("source path must not traverse outside the repository")
    return path


def _read_regular_source(root: Path, relative: str) -> bytes:
    """Read beneath one explicit trusted root without following source links."""
    path = _relative_path(relative)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            observed = os.fstat(stream.fileno())
            if not stat.S_ISREG(observed.st_mode) or observed.st_size > MAX_SOURCE_BYTES:
                raise InventoryError("source must be a bounded regular non-symlink file")
            data = stream.read(MAX_SOURCE_BYTES + 1)
        if len(data) > MAX_SOURCE_BYTES:
            raise InventoryError("source exceeds the size limit")
        return data
    except OSError as exc:
        raise InventoryError("source must use existing non-symlink regular paths") from exc
    finally:
        os.close(directory)


def _real_checkout(root: Path) -> bool:
    configured = os.environ.get("CONNECTOR_ROOT")
    return bool(configured and root.resolve() == Path(configured).resolve())


def read_source(root: Path, relative: str) -> bytes:
    """Read a logical binding from its explicit product or Framework owner.

    Unit callers may supply their own isolated fixture root. No real checkout
    or environment is needed for that low-level inventory admission API.
    """
    _relative_path(relative)
    if not _real_checkout(root):
        return _read_regular_source(root, relative)
    physical = source_path(relative, root=root)
    owners = (connector_root(), test_root())
    for owner in owners:
        try:
            local = physical.relative_to(owner)
        except ValueError:
            continue
        # Prefer the Framework root when it is nested below the product: the
        # complete Framework-relative path then receives the same nofollow walk.
        if owner == owners[0] and physical.is_relative_to(owners[1]):
            continue
        return _read_regular_source(owner, local.as_posix())
    raise InventoryError("mapped source escapes the explicitly selected checkouts")


def _python_source(target: str) -> str:
    parts = target.split(".")[:-2]
    if parts and parts[0] == "modsecurity_connector_tests":
        parts[0] = "tests"
    elif parts and parts[0] == "modsecurity_connector_ci":
        parts[0] = "ci"
    elif parts[:2] == ["connector_suite", "adapters"]:
        parts = ["connectors", *parts[2:]]
    elif parts[:2] == ["modsecurity_test_framework", "selftests"]:
        parts = ["modules", "ModSecurity-test-Framework", "tests", *parts[2:]]
    return "/".join(parts) + ".py"


def _bound_python_source(target: str, sources: dict[str, Any]) -> str:
    """Select one declared exact logical or Framework-native module binding."""
    candidates = [_python_source(target)]
    modules = target.split(".")[:-2]
    if modules and modules[0] == "modsecurity_connector_tests":
        candidates.append("modules/ModSecurity-test-Framework/connector_suite/" +
                          "/".join(modules) + ".py")
    selected = [relative for relative in candidates if relative in sources]
    if len(selected) != 1:
        raise InventoryError("Python selector requires exactly one exact test-module source binding")
    return selected[0]


def _validate_python_selector(selector: dict[str, Any], sources: dict[str, str]) -> None:
    _keys(selector, {"kind", "target"}, "Python selector")
    target = selector["target"]
    if not isinstance(target, str) or PYTHON_TARGET.fullmatch(target) is None:
        raise InventoryError("Python selector must name one exact module.Class.test_method")
    parts = target.split(".")
    if not parts[-1].startswith("test_"):
        raise InventoryError("Python selector requires its exact test-module source binding")
    _bound_python_source(target, sources)


def _go_package(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if value in {".", GO_ALL_PACKAGES}:
        return True
    return (value.startswith("./") and
            re.fullmatch(r"\./[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", value, re.ASCII) is not None)


def _validate_go_selector(selector: dict[str, Any], sources: dict[str, str]) -> None:
    _keys(selector, {"kind", "module", "package", "test"}, "Go selector")
    if (not isinstance(selector["module"], str) or selector["module"] not in GO_MODULES or
            not _go_package(selector["package"])):
        raise InventoryError("Go selector requires one fixed Parent module and safe package")
    target = selector["test"]
    if not isinstance(target, str) or GO_TEST.fullmatch(target) is None:
        raise InventoryError("Go selector must name one exact TestName/subcase path")
    prefix = selector["module"] + "/"
    if not any(name.startswith(prefix) and name.endswith("_test.go") for name in sources):
        raise InventoryError("Go selector requires its test-source binding")


def _validate_native_selector(selector: dict[str, Any], sources: dict[str, str]) -> None:
    _keys(selector, {"kind", "script", "args"}, "native selector")
    script = str(_relative_path(selector["script"]))
    if not script.startswith(("ci/", "connectors/")) or not script.endswith(".sh"):
        raise InventoryError("native selector must name a bound Parent shell collector")
    if script not in sources or not _native_arguments(script, selector["args"]):
        raise InventoryError("native selector requires its source binding and closed arguments")


def _native_arguments(script: str, arguments: Any) -> bool:
    if not isinstance(arguments, list) or not all(isinstance(value, str) for value in arguments):
        return False
    return tuple(arguments) in NATIVE_ARGUMENTS.get(script, frozenset())


def _validate_selector(selector: Any, sources: dict[str, str], product_contract_id: str = products.LEGACY_CONTRACT) -> None:
    if not isinstance(selector, dict):
        raise InventoryError("execution selector must be an object")
    kind = selector.get("kind")
    if not isinstance(kind, str):
        raise InventoryError("unknown execution selector kind")
    if kind == "rust-common":
        _keys(selector, {"kind", "scenario"}, "Rust Common selector")
        if (product_contract_id != products.RUST_CONTRACT or
                selector["scenario"] not in products.RUST_SCENARIOS or
                "modsecurity-core/src/headers.rs" not in sources):
            raise InventoryError("Rust Common requires its explicit product contract and one closed bound scenario")
        return
    validator = {"python": _validate_python_selector, "go": _validate_go_selector,
                 "native": _validate_native_selector}.get(kind)
    if validator is None:
        raise InventoryError("unknown execution selector kind")
    validator(selector, sources)


def _source_bindings(sources: list[Any]) -> dict[str, str]:
    bindings = {}
    for source in sources:
        _keys(source, {"path", "sha256"}, "source binding")
        path, digest = source["path"], source["sha256"]
        _relative_path(path)
        if path in bindings:
            raise InventoryError("duplicate reviewed source path")
        if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
            raise InventoryError("source SHA-256 must be an exact lowercase digest")
        bindings[path] = digest
    return bindings


def _shared_source_references(execution: Any, bindings: dict[str, str]) -> set[str]:
    references = execution.get("sources") if isinstance(execution, dict) else None
    if not isinstance(references, list) or not references:
        raise InventoryError("execution requires shared source references")
    local = set()
    for relative in references:
        _relative_path(relative)
        if relative not in bindings or relative in local:
            raise InventoryError("shared source references must be unique known paths")
        local.add(relative)
    return local


def _indexed_source_indices(execution: Any, count: int) -> list[int]:
    references = execution.get("sources") if isinstance(execution, dict) else None
    if not isinstance(references, list) or not references:
        raise InventoryError("indexed sources require a nonempty integer array")
    seen = set()
    for index in references:
        if type(index) is not int or not 0 <= index < count or index in seen:
            raise InventoryError("indexed sources require unique in-range integer references")
        seen.add(index)
    return references


def _check_indexed_source_budget(references: list[list[int]], costs: list[int]) -> None:
    remaining = MAX_INPUT_BYTES
    for indices in references:
        for index in indices:
            remaining -= costs[index]
            if remaining < 0:
                raise InventoryError("expanded indexed source paths exceed the 2 MiB size limit")


def _expand_indexed_sources(value: dict[str, Any], executions: list[Any]) -> None:
    """Expand schema-5 ordinals without I/O; older schemas remain untouched."""
    if value.get("schema_version") != 5:
        return
    pool = value["source_bindings"]
    if not isinstance(pool, list) or not pool:
        raise InventoryError("shared source bindings must be a nonempty array")
    bindings = _source_bindings(pool)
    products = value["connector_source_paths"]
    if not isinstance(products, list) or not products:
        raise InventoryError("connector source paths must be an explicit nonempty array")
    paths = list(bindings)
    seen = set(paths)
    for relative in products:
        _relative_path(relative)
        if relative in seen:
            raise InventoryError("source ownership must be unique")
        seen.add(relative)
        paths.append(relative)
    references = [_indexed_source_indices(execution, len(paths)) for execution in executions]
    costs = [len(path.encode("utf-8")) for path in paths]
    _check_indexed_source_budget(references, costs)
    for execution, indices in zip(executions, references):
        execution["sources"] = [paths[index] for index in indices]


def _snapshot_connector_sources(value: dict[str, Any], bindings: dict[str, str], root: Path | None) -> None:
    """Validate explicit Product ownership and snapshot its current source bytes."""
    product_paths = value["connector_source_paths"]
    if not isinstance(product_paths, list) or not product_paths or root is None:
        raise InventoryError("connector source paths must be an explicit nonempty array")
    product_seen = set()
    for relative in product_paths:
        _relative_path(relative)
        if relative in bindings or relative in product_seen:
            raise InventoryError("source ownership must be unique")
        if _real_checkout(root) and source_path(relative, root=root).is_relative_to(test_root()):
            raise InventoryError("Framework test sources require reviewed fixed SHA-256 bindings")
        product_seen.add(relative)
        bindings[relative] = hashlib.sha256(read_source(root, relative)).hexdigest()


def _verify_framework_source_owners(pool: list[Any], root: Path | None) -> None:
    """Require every fixed test digest to resolve to its selected Framework owner."""
    if _real_checkout(root):
        for source in pool:
            if not source_path(source["path"], root=root).is_relative_to(test_root()):
                raise InventoryError("fixed test bindings must identify Framework-owned sources")


def _expand_shared_sources(value: dict[str, Any], executions: list[Any], root: Path | None = None) -> None:
    """Admit reviewed test sources and explicitly selected product snapshots."""
    pool = value["source_bindings"]
    if not isinstance(pool, list) or not pool:
        raise InventoryError("shared source bindings must be a nonempty array")
    bindings = _source_bindings(pool)
    if value["schema_version"] >= 4:
        _snapshot_connector_sources(value, bindings, root)
        _verify_framework_source_owners(pool, root)
    used = set()
    for execution in executions:
        used.update(_shared_source_references(execution, bindings))
    if used != set(bindings):
        raise InventoryError("shared source bindings must not contain unused paths")
    for execution in executions:
        execution["sources"] = [{"path": relative, "sha256": bindings[relative]}
                                for relative in execution["sources"]]


def _validate_execution(execution: Any, product_contract_id: str = products.LEGACY_CONTRACT) -> None:
    required = {"id", "groups", "sources", "selector", "cases"}
    if isinstance(execution, dict) and "expected_subtests" in execution:
        required.add("expected_subtests")
    _keys(execution, required, "execution")
    _identifier(execution["id"], "execution ID")
    _identifiers(execution["groups"], "execution groups")
    sources = execution["sources"]
    if not isinstance(sources, list) or not sources:
        raise InventoryError("execution requires reviewed source SHA-256 bindings")
    bindings = _source_bindings(sources)
    # Keep a lookup map internally; the serialized contract explicitly names
    # the path and digest instead of treating source filenames as field names.
    execution["sources"] = bindings
    _validate_selector(execution["selector"], bindings, product_contract_id)
    if not isinstance(execution["cases"], list) or not execution["cases"]:
        raise InventoryError("execution must explicitly enumerate its expanded cases")
    for case in execution["cases"]:
        _keys(case, {"id", "requirement", "profiles"}, "expanded case")
        _identifier(case["id"], "case ID")
        if not isinstance(case["requirement"], str) or not case["requirement"].strip():
            raise InventoryError("expanded case requires an observable requirement")
        _identifiers(case["profiles"], "case profiles")
    if "expected_subtests" in execution:
        expected = execution["expected_subtests"]
        if (execution["selector"]["kind"] != "python" or type(expected) is not int
                or not 0 <= expected <= len(execution["cases"])):
            raise InventoryError("expected subtests must match a bounded Python expansion")


def _lexical_absolute_path(path: Path) -> Path:
    """Use the same single-root anchor as the POSIX descriptor walk, without resolving links."""
    absolute = path.absolute()
    return Path("/", *absolute.parts[1:])


def _canonical_inventory_path(root: Path) -> Path:
    return _lexical_absolute_path(source_path(INVENTORY_PATH, root=root) if _real_checkout(root)
                                  else root / INVENTORY_PATH)


def _inventory_external_authority(authority: Path, root: Path) -> bool:
    authority, root = _lexical_absolute_path(authority), _lexical_absolute_path(root)
    if authority == root or root in authority.parents:
        return False
    if _real_checkout(root):
        framework = _lexical_absolute_path(test_root())
        if authority == framework or framework in authority.parents:
            return False
    return True


def _inventory_authorities(path: Path, root: Path) -> tuple[Path, ...]:
    canonical = _canonical_inventory_path(root)
    if path == canonical:
        return (canonical.parent,)
    if _real_checkout(root) and not _inventory_external_authority(path, root):
        raise InventoryError("alternate inventory requires a predeclared external input outside Product and Framework checkouts")
    candidates = []
    for name in ("RUNNER_TEMP", "TMP_ROOT", "CONNECTOR_TEST_OUTPUT_ROOT"):
        value = os.environ.get(name)
        if not value:
            continue
        authority = Path(value)
        if (not authority.is_absolute() or ".." in authority.parts
                or not _inventory_external_authority(authority, root)):
            continue
        authority = _lexical_absolute_path(authority)
        if authority in path.parents and authority not in candidates:
            candidates.append(authority)
    if not candidates:
        raise InventoryError("alternate inventory requires a predeclared external RUNNER_TEMP/TMP_ROOT/CONNECTOR_TEST_OUTPUT_ROOT")
    return tuple(candidates)


def _canonical_inventory_owners(root: Path) -> frozenset[int]:
    selected = _lexical_absolute_path(test_root() if _real_checkout(root) else root)
    observed = selected.lstat()
    if not stat.S_ISDIR(observed.st_mode) or observed.st_mode & 0o022:
        raise InventoryError("canonical inventory checkout must be a real directory without group/other write permission")
    return frozenset({0, os.geteuid(), observed.st_uid})


def _open_inventory_directory(path: Path, owners: frozenset[int]) -> int:
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            observed = os.fstat(descriptor)
            sticky = (observed.st_uid == 0 and observed.st_mode & stat.S_ISVTX
                     )
            if (observed.st_uid not in owners | {0, os.geteuid()}
                    or observed.st_mode & 0o022 and not sticky):
                raise InventoryError(INVENTORY_DIRECTORY_ERROR)
        observed = os.fstat(descriptor)
        if observed.st_uid not in owners or observed.st_mode & 0o022:
            raise InventoryError(INVENTORY_DIRECTORY_ERROR)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_inventory_authorized(path: Path, authority: Path, *, owners: frozenset[int]) -> bytes:
    directory = _open_inventory_directory(authority, owners)
    try:
        relative = path.relative_to(authority)
        for component in relative.parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
            observed = os.fstat(directory)
            if observed.st_uid not in owners or observed.st_mode & 0o022:
                raise InventoryError(INVENTORY_DIRECTORY_ERROR)
        descriptor = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory)
        try:
            observed = os.fstat(descriptor)
            if (not stat.S_ISREG(observed.st_mode) or observed.st_uid not in owners
                    or observed.st_mode & 0o022 or observed.st_size > MAX_INPUT_BYTES):
                raise InventoryError("inventory must be an owned bounded regular non-writable file")
            with os.fdopen(descriptor, "rb", closefd=False) as source:
                data = source.read(MAX_INPUT_BYTES + 1)
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)
    if len(data) > MAX_INPUT_BYTES:
        raise InventoryError("inventory exceeds the size limit")
    return data


def _read_inventory(path: Path, *, root: Path) -> tuple[dict[str, Any], str]:
    if ".." in path.parts:
        raise InventoryError("inventory input must not traverse parent directories")
    path = _lexical_absolute_path(path)
    authorities = _inventory_authorities(path, root)
    owners = (_canonical_inventory_owners(root) if path == _canonical_inventory_path(root)
              else frozenset({os.geteuid()}))
    data = None
    for authority in authorities:
        try:
            data = _read_inventory_authorized(path, authority, owners=owners)
            break
        except (OSError, InventoryError):
            continue
    if data is None:
        raise InventoryError("inventory input authority or bounded regular non-symlink file is invalid")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InventoryError("inventory must be strict UTF-8 JSON") from exc
    return value, hashlib.sha256(data).hexdigest()


def _python_definitions(relative: str, data: bytes) -> dict[tuple[str, str], int]:
    try:
        module = ast.parse(data, filename=relative)
    except (SyntaxError, UnicodeError) as exc:
        raise InventoryError("selected Python test source cannot be parsed") from exc
    definitions: dict[tuple[str, str], int] = {}
    for owner in module.body:
        if not isinstance(owner, ast.ClassDef):
            continue
        for method in owner.body:
            if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                key = (owner.name, method.name)
                definitions[key] = definitions.get(key, 0) + 1
    return definitions


def _python_test_definition(selector: dict[str, Any], source_bytes: dict[str, bytes],
                            definitions_cache: dict[str, dict[tuple[str, str], int]]) -> None:
    parts = selector["target"].split(".")
    relative = _bound_python_source(selector["target"], source_bytes)
    if relative not in definitions_cache:
        definitions_cache[relative] = _python_definitions(relative, source_bytes[relative])
    if definitions_cache[relative].get((parts[-2], parts[-1]), 0) != 1:
        raise InventoryError("Python selector must resolve to one source-defined test method")


def _source_map_bytes(root: Path) -> bytes | None:
    if not _real_checkout(root):
        return None
    return _read_regular_source(test_root(), "connector_suite/source-map.json")


def _go_test_paths(root: Path, selector: dict[str, Any]) -> tuple[str, ...]:
    """Resolve package membership across the product and migrated test sources."""
    prefix = selector["module"] + "/"
    package = selector["package"]
    package_root = root / selector["module"]
    if package not in {".", GO_ALL_PACKAGES}:
        package_root /= package.removeprefix("./")
    candidates = (package_root.rglob("*_test.go") if package == GO_ALL_PACKAGES
                  else package_root.glob("*_test.go"))
    names = {path.relative_to(root).as_posix() for path in candidates}
    mapping = _source_map_bytes(root)
    if mapping is not None:
        value = json.loads(mapping.decode("utf-8"), object_pairs_hook=_unique_object)
        for relative in value["paths"]:
            _relative_path(relative)
            if not relative.startswith(prefix) or not relative.endswith("_test.go"):
                continue
            if package == GO_ALL_PACKAGES or str(PurePosixPath(relative).parent) == package_root.relative_to(root).as_posix():
                names.add(relative)
    return tuple(sorted(names))


def _go_test_definition(root: Path, selector: dict[str, Any], source_bytes: dict[str, bytes]) -> None:
    name = selector["test"].split("/")[0]
    pattern = re.compile(rb"(?m)^func\s+" + name.encode("ascii") + rb"\s*\(")
    candidates = _go_test_paths(root, selector)
    matches = [relative for relative in candidates if pattern.search(read_source(root, relative))]
    if len(matches) != 1 or matches[0] not in source_bytes:
        raise InventoryError("Go selector must resolve to one bound test definition")
    if _real_checkout(root) and not set(candidates) <= set(source_bytes):
        raise InventoryError("Go overlay requires every package test-source binding")
    prefix, package = selector["module"] + "/", selector["package"]
    if package != GO_ALL_PACKAGES:
        relative_package = "" if package == "." else package.removeprefix("./") + "/"
        if str(PurePosixPath(matches[0]).parent) + "/" != prefix + relative_package:
            raise InventoryError("Go selector package differs from its bound test definition")


def _validate_test_definition(root: Path, execution: dict[str, Any], source_bytes: dict[str, bytes],
                              definitions_cache: dict[str, dict[tuple[str, str], int]]) -> None:
    selector = execution["selector"]
    if selector["kind"] == "python":
        _python_test_definition(selector, source_bytes, definitions_cache)
    if selector["kind"] == "go":
        _go_test_definition(root, selector, source_bytes)


def _validate_source_definitions(root: Path, executions: list[dict[str, Any]], *, reader=None) -> None:
    # These caches live for this admission only. Every declared expected hash
    # is compared, even when another selector already used the same file.
    sources: dict[str, tuple[str, bytes]] = {}
    definitions_cache: dict[str, dict[tuple[str, str], int]] = {}
    reader = read_source if reader is None else reader
    for execution in executions:
        source_bytes = {}
        for relative, expected in execution["sources"].items():
            if relative not in sources:
                data = reader(root, relative)
                sources[relative] = (hashlib.sha256(data).hexdigest(), data)
            actual, data = sources[relative]
            if actual != expected:
                raise InventoryError(f"reviewed source digest mismatch: {relative}")
            source_bytes[relative] = data
        _validate_test_definition(root, execution, source_bytes, definitions_cache)


MIGRATION_INTEGRATION_MODULES = frozenset({
    "modsecurity_connector_tests.test_private_event_fixture_admission",
    "modsecurity_connector_tests.test_framework_workflow_pin_projection",
    "modsecurity_connector_tests.test_mrts_native_package_handoff",
    "modsecurity_connector_tests.test_python_source_isolation",
    "modsecurity_connector_tests.test_python_version_contract",
    "modsecurity_connector_tests.test_result_identity_contract",
    "modsecurity_connector_tests.test_result_migration_regressions",
    "modsecurity_connector_tests.test_trusted_framework_bridge",
    "modsecurity_test_framework.selftests.connector_adapter.test_connector_cli",
    "modsecurity_test_framework.selftests.connector_adapter.test_connector_integration",
    "modsecurity_test_framework.selftests.connector_adapter.test_inventory_sources",
    "modsecurity_test_framework.selftests.security_regression.test_mrts_definition_guard",
    "modsecurity_test_framework.selftests.security_regression.test_mrts_package",
})


def _migration_integration(execution: dict[str, Any]) -> bool:
    """Recognize reviewed process-capable fixtures; never reclassify offline cases."""
    if set(execution["groups"]) != {"migration", "migration-integration"}:
        return False
    target = execution["selector"].get("target", "")
    parts = target.split(".")
    if ".".join(parts[:-2]) not in MIGRATION_INTEGRATION_MODULES:
        return False
    slug = parts[-1].removeprefix("test_").replace("_", "-")
    expected = "offline.migration." + slug + "." + hashlib.sha256(target.encode()).hexdigest()[:8]
    return execution["id"] == expected


def _validate_offline_exceptions(exceptions: list[dict[str, Any]], product_contract_id: str = products.LEGACY_CONTRACT) -> None:
    for execution in exceptions:
        if (product_contract_id == products.RUST_CONTRACT and
                execution["id"] == "rust.common.header-overflow-length" and
                execution["selector"] == {"kind": "rust-common", "scenario": "overflow-length"} and
                execution["groups"] == ["rust-common-specialist"] and
                "expected_subtests" not in execution):
            continue
        if (execution["id"] == TRAEFIK_REQUEST_HOLD_SPECIALIST_ID and
                execution["selector"] == TRAEFIK_REQUEST_HOLD_SPECIALIST and
                set(execution["groups"]) == {"traefik-native-request-hold"} and
                "expected_subtests" not in execution):
            continue
        if (execution["id"] in INFORMATIONAL_SPECIALISTS and
                execution["selector"] == INFORMATIONAL_SPECIALISTS[execution["id"]] and
                set(execution["groups"]) == {"security-regression", "traefik-native-informational"} and
                "expected_subtests" not in execution):
            continue
        if (execution["selector"]["kind"] != "python" or
                ("offline-unit" not in execution["groups"] and not _migration_integration(execution)) or
                not execution["id"].startswith("offline.") or
                "expected_subtests" not in execution):
            raise InventoryError("on-demand exceptions require offline units or reviewed source-bound migration integrations")


def _inventory_sections(value: Any) -> tuple[int, list[Any], list[Any]]:
    """Admit the exact supported root shape before expanding either partition."""
    version = value.get("schema_version") if isinstance(value, dict) else None
    if type(version) is not int or version not in {1, 2, 3, 4, 5}:
        raise InventoryError("unsupported active-inventory schema version")
    keys = {"schema_version", "executions"}
    if version >= 2:
        keys.add("offline_unit_exceptions")
    if version >= 3:
        keys.add("source_bindings")
    if version >= 4:
        keys.add("connector_source_paths")
    _keys(value, keys, "inventory")
    core = value["executions"]
    exceptions = value.get("offline_unit_exceptions", [])
    if not isinstance(core, list) or not core or not isinstance(exceptions, list):
        raise InventoryError("inventory must contain active executions")
    return version, core, exceptions


def _inventory_case_ids(executions: list[dict[str, Any]]) -> tuple[str, ...]:
    """Reject duplicate cases, execution identities and selectors across all rows."""
    case_ids = tuple(case["id"] for item in executions for case in item["cases"])
    if len(case_ids) != len(set(case_ids)):
        raise InventoryError("duplicate expanded case ID")
    execution_ids = [item["id"] for item in executions]
    selectors = [json.dumps(item["selector"], sort_keys=True) for item in executions]
    if len(execution_ids) != len(set(execution_ids)) or len(selectors) != len(set(selectors)):
        raise InventoryError("duplicate execution ID or selector; enumerate variants together")
    return case_ids


def _validate_rust_contract_executions(
    core: list[dict], exceptions: list[dict]
) -> None:
    expected = {
        "common.header-valid-length": (
            {"kind": "rust-common", "scenario": "valid-length"},
            ["common", "protocol"],
        ),
        "common.header-duplicate-length": (
            {"kind": "rust-common", "scenario": "duplicate-length"},
            ["common", "protocol"],
        ),
        "rust.common.header-overflow-length": (
            {"kind": "rust-common", "scenario": "overflow-length"},
            ["rust-common-specialist"],
        ),
    }
    for token in ("insecure", "safe", "permission-unsafe", "permission-safe"):
        expected["workflow-fixture." + token] = (
            {
                "kind": "native",
                "script": "ci/checks/security/check-workflow-fixture.sh",
                "args": [token],
            },
            ["workflow-fixtures"],
        )
    for name in (
        "source_hash_failure_prevents_backend_or_target_installation",
        "archive_parent_traversal_is_rejected_before_extraction",
        "writable_ancestor_cannot_hide_behind_private_build_root",
    ):
        expected["supply." + name] = (
            {
                "kind": "python",
                "target": "modsecurity_connector_tests.test_install_ci_dependencies.CiDependencyInstallTests.test_"
                + name,
            },
            ["supply-chain"],
        )
    for name in ("python-allowed", "python-blocked", "shell-allowed", "shell-blocked"):
        expected["runtime-path." + name] = (
            {
                "kind": "native",
                "script": "ci/checks/security/run-active-runtime-path-policy.sh",
                "args": [name],
            },
            ["runtime-path-policy"],
        )
    if {execution["id"] for execution in core + exceptions} != set(expected):
        raise InventoryError(
            "Rust product catalogue differs from its closed execution registry"
        )
    for execution in core + exceptions:
        selector, groups = expected[execution["id"]]
        if (
            execution["selector"] != selector
            or execution["groups"] != groups
            or len(execution["cases"]) != 1
            or execution["cases"][0]["id"] != execution["id"] + ".case"
        ):
            raise InventoryError(
                "Rust catalogue changed a closed selector, group or original case identity"
            )


def load_product_inventory(context: ConnectorContext, *,
                           expected_product_contract_id: str = products.RUST_CONTRACT,
                           development_framework_revision: str | None = None) -> Inventory:
    """Public canonical admission used independently by every trusted consumer."""
    contract = products.resolve_product_contract(context, expected_product_contract_id)
    contract = products.authenticate_product_combination(contract, development_framework_revision)
    return load_inventory(context.connector, product_contract=contract)


def require_product_receipt(inventory: Inventory, value: dict, *, expected_product_contract_id: str) -> None:
    """Re-derive authority; a producer digest or family label alone is insufficient."""
    _recheck_bindings(inventory)
    if inventory.product_admission is None:
        raise InventoryError("legacy inventory cannot satisfy a Rust product-receipt gate")
    products.require_product_contract(inventory.product_admission, expected_product_contract_id)
    if not isinstance(value, dict) or value != inventory.product_admission.receipt_binding():
        raise InventoryError("product receipt differs from independently admitted source and catalogue identity")


def _expand_rust_sources(value: dict, executions: list[dict], contract: products.ProductContract,
                         product_sources: tuple[products.ProductSource, ...]) -> None:
    bindings = _source_bindings(value["source_bindings"])
    for logical in bindings:
        if products.owned_source_path(contract, logical)[0] != "framework":
            raise InventoryError("Rust fixed source bindings require explicit Framework ownership")
    for row in product_sources:
        if row.path in bindings:
            raise InventoryError("Rust source ownership must be unique")
        bindings[row.path] = row.sha256
    used = set()
    for execution in executions:
        used.update(_shared_source_references(execution, bindings))
    if used != set(bindings):
        raise InventoryError("Rust source closure contains an unused or omitted binding")
    for execution in executions:
        execution["sources"] = [{"path": relative, "sha256": bindings[relative]}
                                for relative in execution["sources"]]


def load_inventory(root: Path, inventory_path: Path | None = None, *,
                   product_contract: products.ProductContract | None = None) -> Inventory:
    """Admit the entire expanded inventory, including unrequested groups."""
    root = root.resolve(strict=True)
    if product_contract is not None and not isinstance(product_contract, products.ProductContract):
        raise InventoryError("product contract must come from the closed authenticated registry")
    rust = product_contract is not None and product_contract.id == products.RUST_CONTRACT
    product_sources = ()
    if rust:
        if root != product_contract.context.connector or (inventory_path is not None and
                inventory_path.absolute() != product_contract.inventory_path):
            raise InventoryError("Rust product admission requires its authenticated root and fixed canonical inventory")
        product_sources = products.snapshot_product_sources(product_contract)
        value = products._json(product_contract.inventory_bytes)
        digest = hashlib.sha256(product_contract.inventory_bytes).hexdigest()
        path = product_contract.inventory_path
        if not isinstance(value, dict) or value.get("connector_source_paths") != list(product_contract.source_paths):
            raise InventoryError("Rust catalogue must bind the complete exact product-source membership")
    elif product_contract is not None and product_contract.id != products.LEGACY_CONTRACT:
        raise InventoryError("unknown product contract")
    else:
        path = inventory_path or (source_path(INVENTORY_PATH, root=root)
                                  if _real_checkout(root) else root / INVENTORY_PATH)
        value, digest = _read_inventory(path, root=root)
    version, core, exceptions = _inventory_sections(value)
    executions = core + exceptions
    _expand_indexed_sources(value, executions)
    if rust:
        if version != 5:
            raise InventoryError("Rust product requires its exact source-indexed schema-5 inventory")
        _expand_rust_sources(value, executions, product_contract, product_sources)
    elif version >= 3:
        _expand_shared_sources(value, executions, root)
    for execution in executions:
        _validate_execution(execution, products.RUST_CONTRACT if rust else products.LEGACY_CONTRACT)
    core_count = sum(len(item["cases"]) for item in core)
    if core_count > HARD_CASE_LIMIT:
        raise InventoryError(f"expanded default active inventory has {core_count} cases; hard limit is 100")
    _validate_offline_exceptions(exceptions, products.RUST_CONTRACT if rust else products.LEGACY_CONTRACT)
    case_ids = _inventory_case_ids(executions)
    _validate_source_definitions(root, executions,
                                 reader=(lambda _root, relative: products.read_owned_source(product_contract, relative))
                                 if rust else read_source)
    if _real_checkout(root) and any(
            execution["selector"]["kind"] == "python" and not
            execution["selector"]["target"].startswith((
                "modsecurity_connector_tests.", "modsecurity_connector_ci.", "connector_suite.adapters.",
                "modsecurity_test_framework.selftests."))
            for execution in executions):
        raise InventoryError("connector Python selectors require a unique Framework test namespace")
    offline_ids = tuple(case["id"] for item in exceptions for case in item["cases"])
    mapping = product_contract.source_map_bytes if rust else _source_map_bytes(root)
    admission = None
    if rust:
        _validate_rust_contract_executions(core, exceptions)
        framework_sources = []
        for binding in value["source_bindings"]:
            owner, physical = products.owned_source_path(product_contract, binding["path"])
            if owner != "framework" or not physical.is_relative_to(product_contract.context.tests):
                raise InventoryError("Rust fixed source bindings require explicit Framework ownership")
            relative = physical.relative_to(product_contract.context.tests).as_posix()
            framework_sources.append(products.framework_source_record(product_contract, relative, binding["sha256"]))
        admission = products.build_product_admission(
            product_contract, product_sources, tuple(framework_sources), digest, tuple(executions),
            tuple(case["id"] for execution in core for case in execution["cases"]), offline_ids)
    return Inventory(root, digest, tuple(executions), case_ids, path, offline_ids,
                     hashlib.sha256(mapping).hexdigest() if mapping is not None else None,
                     tuple(value.get("connector_source_paths", ())), product_contract if rust else None, admission)


def _recheck_execution_sources(inventory: Inventory, execution: dict[str, Any],
                               checked: dict[tuple[str, str], bytes]) -> None:
    """Re-read each distinct bound path/digest once during this recheck only."""
    for relative, expected in execution["sources"].items():
        binding = (relative, expected)
        if binding in checked:
            continue
        data = read_source(inventory.root, relative)
        if hashlib.sha256(data).hexdigest() != expected:
            raise InventoryError(f"reviewed source digest mismatch before execution: {relative}")
        checked[binding] = data


def _recheck_bindings(inventory: Inventory) -> None:
    if inventory.product_contract is not None:
        if inventory.product_admission is None:
            raise InventoryError("Rust inventory lacks its immutable complete admission")
        receipt = inventory.product_admission
        receipt.recheck()
        if (inventory.product_contract != receipt.contract or inventory.root != receipt.contract.context.connector or
                inventory.path != receipt.contract.inventory_path or inventory.digest != receipt.inventory_sha256 or
                inventory.case_ids != receipt.core_case_ids + receipt.offline_case_ids or
                inventory.offline_case_ids != receipt.offline_case_ids or
                tuple((execution["id"], products._canonical(execution)) for execution in inventory.executions)
                != receipt.execution_bindings):
            raise InventoryError("mutable inventory differs from its immutable product admission")
        return
    if _real_checkout(inventory.root):
        validate_checkout()
        mapping = _source_map_bytes(inventory.root)
        if (mapping is None or hashlib.sha256(mapping).hexdigest() != inventory.source_map_sha256):
            raise InventoryError("connector source map changed after admission")
    if inventory.path is None or _read_inventory(inventory.path, root=inventory.root)[1] != inventory.digest:
        raise InventoryError("active inventory changed after admission")
    checked: dict[tuple[str, str], bytes] = {}
    for execution in inventory.executions:
        _recheck_execution_sources(inventory, execution, checked)
        if execution["selector"]["kind"] == "go":
            # Go's uniqueness proof also includes current package membership:
            # a newly added, unbound *_test.go can introduce another definition.
            source_bytes = {relative: checked[(relative, expected)]
                            for relative, expected in execution["sources"].items()}
            _go_test_definition(inventory.root, execution["selector"], source_bytes)
    # Initial admission already resolved every definition. Exact unchanged
    # source bytes preserve that proof; repeated AST parsing adds no evidence.


def select_executions(inventory: Inventory, groups: tuple[str, ...] = (),
                      case_ids: tuple[str, ...] = (), module: str | None = None,
                      execution_ids: tuple[str, ...] = (), *, on_demand: bool = False
                      ) -> tuple[dict[str, Any], ...]:
    """Select executions with closure over every explicitly expanded variant."""
    if inventory.product_contract is not None:
        _recheck_bindings(inventory)
    if on_demand and not (groups or case_ids or execution_ids):
        raise InventoryError("on-demand execution requires an explicit group, case or execution selector")
    candidates = inventory.executions if on_demand else inventory.default_executions
    available = {group for item in candidates for group in item["groups"]}
    if any(group not in available for group in groups):
        raise InventoryError("unknown or empty requested group")
    available_cases = {case["id"] for item in candidates for case in item["cases"]}
    if any(case not in available_cases for case in case_ids):
        raise InventoryError("unknown requested case ID")
    if module is not None and module not in GO_MODULES:
        raise InventoryError("module filter must name a fixed Parent Go module")
    available_executions = {item["id"] for item in candidates}
    if any(identifier not in available_executions for identifier in execution_ids):
        raise InventoryError("unknown requested execution ID")
    selected = tuple(item for item in candidates if (
        (not groups and not case_ids and not execution_ids or
         set(groups).intersection(item["groups"]) or item["id"] in execution_ids or
         set(case_ids).intersection(case["id"] for case in item["cases"])) and
        (module is None or item["selector"].get("module") == module)))
    if not selected:
        raise InventoryError("requested selection has no active execution")
    return selected


def selection_summary(inventory: Inventory, selected: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    if inventory.product_contract is not None:
        _recheck_bindings(inventory)
    exceptions = frozenset(inventory.offline_case_ids)
    selected_ids = [case["id"] for item in selected for case in item["cases"]]
    summary = {"schema_version": 1, "inventory_sha256": inventory.digest,
            "active_case_count": len(inventory.core_case_ids), "hard_limit": HARD_CASE_LIMIT,
            "budget_scope": "all automatic default paths; extra cases require explicit on-demand selection",
            "catalog_case_count": len(inventory.case_ids),
            "on_demand_case_count": len(exceptions),
            "core_case_count": len(inventory.core_case_ids),
            "offline_exception_case_count": len(exceptions),
            "selected_core_case_ids": [case for case in selected_ids if case not in exceptions],
            "selected_offline_exception_case_ids": [case for case in selected_ids if case in exceptions],
            "selected_case_ids": selected_ids,
            "selected_execution_ids": [item["id"] for item in selected]}
    if _real_checkout(inventory.root):
        bindings = {name: digest for execution in inventory.executions
                    for name, digest in execution["sources"].items()
                    if name in inventory.connector_source_paths}
        summary.update(connector_root=str(inventory.root),
                       connector_revision=os.environ.get("CONNECTOR_REVISION"),
                       test_root=str(test_root()), profile=os.environ.get("CONNECTOR_TEST_PROFILE"),
                       framework_revision=os.environ.get("FRAMEWORK_REVISION"),
                       source_map_sha256=inventory.source_map_sha256,
                       connector_source_bindings=bindings,
                       connector_source_bindings_sha256=hashlib.sha256(
                           json.dumps(bindings, sort_keys=True).encode()).hexdigest(),
                       connector_worktree_dirty=subprocess.run(
                           ["git", "-C", str(inventory.root), "diff", "--quiet",
                            "--ignore-submodules=all", "HEAD"], check=False).returncode != 0)
    if inventory.product_admission is not None:
        receipt = inventory.product_admission
        context = receipt.contract.context
        summary.update(product_contract_id=receipt.contract.id,
                       product_admission=receipt.receipt_binding(),
                       connector_root=str(context.connector), connector_revision=context.revision,
                       test_root=str(context.tests), framework_revision=receipt.contract.framework_revision,
                       profile=context.profile)
    return summary


def _discover_python_case(target: str) -> tuple[unittest.TestSuite | None, list[str]]:
    loader = unittest.TestLoader()
    try:
        suite = loader.loadTestsFromName(target)
        discovered_ids = [case.id() for case in _suite_cases(suite)] if not loader.errors else []
    except Exception:
        traceback.print_exc()
        return None, []
    if discovered_ids == [target]:
        return suite, discovered_ids
    for diagnostic in loader.errors:
        print(diagnostic, file=sys.stderr)
    return None, discovered_ids


def python_child(target: str) -> int:
    """Run one exact Python selector and report its observed result."""
    summary = {"discovered_ids": [], "started_ids": [], "method_started": False,
               "tests_run": 0, "subcases": 0, "skips": 0, "expected_failures": 0}
    if os.environ.get("ACTIVE_TEST_OFFLINE_I12") == "1":
        # Resolve trusted provenance before installing the reviewed child's
        # process/network guard. Later fixture imports use that pinned context.
        if os.environ.get("CONNECTOR_ROOT"):
            connector_root()
            validate_framework_checkout()
        try:
            _guard_offline_test_effects(target)
        except InventoryError as error:
            print(str(error), file=sys.stderr)
            print("ACTIVE_TEST_RESULT=" + json.dumps(summary, sort_keys=True))
            return 1

    class Result(unittest.TextTestResult):
        subcases = 0

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.started_ids = []
            self.subcase_ids = []

        def startTest(self, test):
            self.started_ids.append(test.id())
            super().startTest(test)

        def addSubTest(self, test, subtest, error):
            self.subcases += 1
            if target == PYTHON_STAGING_TARGET:
                label = subtest.params.get("python_primary_scope")
                self.subcase_ids.append(PYTHON_STAGING_CASES.get(label, "unknown"))
            elif "inventory_case_id" in subtest.params:
                self.subcase_ids.append(subtest.params["inventory_case_id"])
            super().addSubTest(test, subtest, error)

    suite, summary["discovered_ids"] = _discover_python_case(target)
    if suite is None:
        print("ACTIVE_TEST_RESULT=" + json.dumps(summary, sort_keys=True))
        return 1
    case = next(_suite_cases(suite))
    call_method = case._callTestMethod

    def run_method(method):
        summary["method_started"] = True
        return call_method(method)

    # unittest starts counting before setUp. Keep method entry separate so
    # an error in setUp, setUpClass or setUpModule cannot attest execution.
    case._callTestMethod = run_method
    try:
        result = unittest.TextTestRunner(verbosity=2, resultclass=Result).run(suite)
    finally:
        case._callTestMethod = call_method
    summary.update(started_ids=result.started_ids, tests_run=result.testsRun,
                   subcases=result.subcases, skips=len(result.skipped),
                   expected_failures=len(result.expectedFailures))
    if target == PYTHON_STAGING_TARGET or result.subcase_ids:
        summary["subcase_ids"] = result.subcase_ids
    print("ACTIVE_TEST_RESULT=" + json.dumps(summary, sort_keys=True))
    return 0 if result.wasSuccessful() and result.testsRun == 1 and not result.expectedFailures else 1


def _trusted_maintenance_awk() -> str:
    try:
        executable = Path("/usr/bin/awk").resolve(strict=True)
        metadata = executable.stat()
    except OSError as error:
        raise InventoryError("publisher staging requires executable /usr/bin/awk") from error
    if (str(executable.parent) != "/usr/bin" or
            not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or
            metadata.st_mode & 0o022 or not os.access(executable, os.X_OK)):
        raise InventoryError("publisher staging requires a trusted executable /usr/bin/awk")
    return str(executable)


def maintenance_staging_awk_command(program: str) -> list[str]:
    """Bind the publisher's reviewed read-only AWK program to the system tool."""
    if hashlib.sha256(program.encode()).hexdigest() != PYTHON_STAGING_AWK_SHA256:
        raise InventoryError("publisher staging AWK program differs from the reviewed fixture")
    return [_trusted_maintenance_awk(), program]


def _guard_offline_test_effects(target: str | None = None) -> None:
    """Reject process and host-network effects in the reviewed offline child."""
    denied = frozenset({
        "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
        "os.fork", "os.forkpty", "os.kill", "os.killpg",
        "socket.connect", "socket.bind", "socket.getaddrinfo",
        "socket.gethostbyname", "socket.gethostbyaddr", "socket.sendto",
    })

    staging_awk = (_trusted_maintenance_awk()
                   if target == PYTHON_STAGING_TARGET else None)
    starts = 0

    def check(event: str, arguments: tuple) -> None:
        nonlocal starts
        if event == "subprocess.Popen" and staging_awk is not None:
            executable, argv, cwd, environment = arguments
            if (executable == staging_awk and isinstance(argv, (list, tuple)) and
                    len(argv) == 2 and argv[0] == staging_awk and isinstance(argv[1], str) and
                    hashlib.sha256(argv[1].encode()).hexdigest() == PYTHON_STAGING_AWK_SHA256 and
                    cwd == "/" and environment == {"LC_ALL": "C"} and
                    starts < len(PYTHON_STAGING_CASES)):
                starts += 1
                return
        if event in denied:
            raise InventoryError("offline I12 unit cases prohibit this external effect: " + event)

    sys.addaudithook(check)


PYTHON_CHILD = ("import sys; from modsecurity_connector_ci.lib.active_test_inventory import python_child; "
                "raise SystemExit(python_child(sys.argv[1]))")


def execution_command(root: Path, execution: dict[str, Any], race: bool = False, *,
                      overlay: Path | None = None, rust_tools: RustCommonExecutionTools | None = None
                      ) -> tuple[list[str], Path]:
    """Produce the exact admitted argv without a shell."""
    selector = execution["selector"]
    kind = selector["kind"]
    if kind == "python":
        return [sys.executable, "-P", "-c", PYTHON_CHILD, selector["target"]], root
    if kind == "native":
        script = source_path(selector["script"], root=root) if _real_checkout(root) else root / selector["script"]
        return ["sh", str(script), *selector["args"]], root
    if kind == "rust-common":
        if not isinstance(rust_tools, RustCommonExecutionTools):
            raise InventoryError("Rust Common execution requires captured explicit Rust tools")
        rust_tools.recheck()
        scenario = selector.get("scenario")
        if set(selector) != {"kind", "scenario"} or scenario not in products.RUST_SCENARIOS:
            raise InventoryError("Rust Common execution requires one closed scenario")
        command = [sys.executable, "-P", "-m", "connector_native_tests.common_rust", "--scenario", scenario,
                   "--cargo", str(rust_tools.cargo), "--rustc", str(rust_tools.rustc),
                   "--cargo-home", str(rust_tools.cargo_home), "--rust-version", rust_tools.rust_version,
                   "--rust-host", rust_tools.rust_host]
        if rust_tools.development_framework_revision is not None:
            command.extend(("--development-framework-revision", rust_tools.development_framework_revision))
        return command, root
    pattern = "/".join("^" + re.escape(part) + "$" for part in selector["test"].split("/"))
    command = ["go", "test", "-json", "-mod=readonly", "-count=1", "-run", pattern]
    if overlay is not None:
        command.extend(("-overlay", str(overlay)))
    if race:
        command.append("-race")
    command.append(selector["package"])
    return command, root / selector["module"]


def _write_go_overlay(inventory: Inventory, execution: dict[str, Any], output: Path) -> Path:
    """Supply same-package tests through Go's supported read-only source overlay."""
    selector = execution["selector"]
    replacements = {}
    for relative in _go_test_paths(inventory.root, selector):
        # Admission and the fresh recheck bind all compiled package test bytes.
        if relative not in execution["sources"]:
            raise InventoryError("Go overlay contains an unbound package test source")
        expected = execution["sources"][relative]
        if hashlib.sha256(read_source(inventory.root, relative)).hexdigest() != expected:
            raise InventoryError("Go overlay source changed before execution")
        physical = (source_path(relative, root=inventory.root) if _real_checkout(inventory.root)
                    else inventory.root / relative)
        replacements[str(inventory.root / relative)] = str(physical)
    destination = output / (execution["id"] + ".go-overlay.json")
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump({"Replace": replacements}, stream, sort_keys=True)
        stream.write("\n")
    return destination


def create_module_go_overlay(root: Path, module: str, output_root: Path, *, on_demand: bool) -> Path:
    """Prepare all preserved module tests only for an explicit specialist caller.

    This function does not run Go or admit an automatic test selection. Its
    receipt retains source digests so the specialist runner can bind evidence
    to the exact overlay it requested. Normal runs use the inventory instead.
    """
    if not on_demand or os.environ.get("ON_DEMAND_TESTS") != "1":
        raise InventoryError("complete Go overlays require explicit --on-demand and ON_DEMAND_TESTS=1")
    if module not in GO_MODULES or not _real_checkout(root):
        raise InventoryError("complete Go overlay requires an explicit checkout and fixed module")
    validate_checkout()
    selector = {"module": module, "package": GO_ALL_PACKAGES}
    paths = _go_test_paths(root, selector)
    if not paths:
        raise InventoryError("selected module has no preserved Go test sources")
    output = _output_directory(root, output_root)
    replacements, sources = {}, {}
    for relative in paths:
        sources[relative] = hashlib.sha256(read_source(root, relative)).hexdigest()
        replacements[str(root / relative)] = str(source_path(relative, root=root))
    destination = output / "go-overlay.json"
    receipt = {"connector_revision": os.environ.get("CONNECTOR_REVISION"), "module": module,
               "profile": os.environ.get("CONNECTOR_TEST_PROFILE"), "sources_sha256": sources,
               "execution": "not_started", "selection": "explicit_on_demand"}
    for path, value in ((destination, {"Replace": replacements}), (output / "go-overlay-sources.json", receipt)):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
    return destination


def _python_record(text: str) -> dict[str, Any]:
    records = [line.partition("=")[2] for line in text.splitlines()
               if line.startswith("ACTIVE_TEST_RESULT=")]
    if len(records) != 1:
        raise InventoryError("Python child must emit exactly one result record")
    try:
        result = json.loads(records[0])
    except ValueError as exc:
        raise InventoryError("invalid Python child result record") from exc
    if (not isinstance(result, dict) or
            any(type(result.get(key)) is not int or result[key] < 0
                for key in ("tests_run", "subcases", "skips", "expected_failures")) or
            any(not isinstance(result.get(key), list) or
                any(not isinstance(value, str) for value in result[key])
                for key in ("discovered_ids", "started_ids")) or
            type(result.get("method_started")) is not bool):
        raise InventoryError("invalid Python child result record")
    return result


def _validate_python_result(execution: dict[str, Any], result: dict[str, Any], strict_skips: bool) -> None:
    target = execution["selector"]["target"]
    if result["discovered_ids"] != [target] or result["started_ids"] != [target] or result["tests_run"] != 1:
        raise InventoryError("observed Python test identity differs from the selected target")
    if result["skips"] and strict_skips:
        raise InventoryError("selected Python execution skipped a required case")
    if result["expected_failures"]:
        raise InventoryError("selected Python execution reported an expected failure")
    if not result["method_started"] and not result["skips"]:
        raise InventoryError("selected Python test method did not start")
    _validate_python_subcases(execution, result)


def _validate_python_subcases(execution: dict[str, Any], result: dict[str, Any]) -> None:
    target = execution["selector"]["target"]
    expected = execution.get("expected_subtests", len(execution["cases"]))
    if (("expected_subtests" in execution or result["subcases"]) and
            result["subcases"] != expected):
        raise InventoryError("observed Python subcases differ from the expanded inventory")
    if target == PYTHON_STAGING_TARGET:
        expected_ids = [case["id"] for case in execution["cases"]]
        if result.get("subcase_ids") != expected_ids or expected_ids != list(PYTHON_STAGING_CASES.values()):
            raise InventoryError("publisher staging subcase identities differ from the expanded inventory")
    elif "subcase_ids" in result or target.startswith(
            "modsecurity_connector_tests.test_active_test_inventory.MaintenanceStagingGuardTests."):
        if result.get("subcase_ids") != [case["id"] for case in execution["cases"]]:
            raise InventoryError("observed Python subcase identities differ from the expanded inventory")


def _go_events(text: str) -> list[dict[str, Any]]:
    try:
        return [json.loads(line) for line in text.splitlines() if line.startswith("{")]
    except ValueError as exc:
        raise InventoryError("invalid Go child result record") from exc


def _go_setup_failure(text: str) -> dict[str, Any]:
    events = _go_events(text)
    if any("Test" in event for event in events):
        return {}
    failed_imports = set()
    for event in events:
        if event.get("Action") == "build-fail":
            path = event.get("ImportPath")
        elif event.get("Action") == "fail":
            path = event.get("FailedBuild")
        else:
            continue
        if isinstance(path, str) and path:
            failed_imports.add(path)
    if not failed_imports:
        return {}
    return {"leaf_tests": [], "skips": 0, "setup_failed_import_paths": sorted(failed_imports)}


def _go_result(execution: dict[str, Any], text: str, strict_skips: bool) -> dict[str, Any]:
    events = _go_events(text)
    starts = [(event.get("Package"), event["Test"]) for event in events
              if event.get("Action") == "run" and "Test" in event]
    names = set(starts)
    leaves = {(package, name) for package, name in names if not any(
        other_package == package and other_name.startswith(name + "/")
        for other_package, other_name in names)}
    terminal = [(event.get("Package"), event["Test"]) for event in events
                if event.get("Action") in {"pass", "fail", "skip"} and "Test" in event]
    if len(starts) != len(names) or len(terminal) != len(names) or set(terminal) != names:
        raise InventoryError("Go child test identity is duplicated, unknown, or lacks a terminal result")
    skipped = sum(event.get("Action") == "skip" and "Test" in event for event in events)
    target = execution["selector"]["test"]
    if (len(leaves) != len(execution["cases"]) or
            any(not (name == target or name.startswith(target + "/") or target.startswith(name + "/"))
                for _, name in names)):
        raise InventoryError("observed Go leaf cases differ from the expanded inventory")
    if strict_skips and skipped:
        raise InventoryError("selected Go execution skipped a required case")
    return {"leaf_tests": [{"package": package, "test": name} for package, name in sorted(leaves)],
            "skips": skipped}


def _validate_output_ancestry(output_root: Path) -> None:
    """Check every existing ancestor, retaining the root-owned sticky exception."""
    for component in [*reversed(output_root.parents), output_root]:
        observed = component.lstat()
        if not stat.S_ISDIR(observed.st_mode) or observed.st_uid not in {0, os.geteuid()}:
            raise InventoryError("test output ancestry must contain trusted non-symlink directories")
        public = component != output_root and observed.st_uid == 0 and observed.st_mode & stat.S_ISVTX
        if observed.st_mode & 0o022 and not public:
            raise InventoryError("test output ancestry must not be adversary-writable")


def validate_output_root(root: Path, output_root: Path) -> Path:
    """Validate an existing invocation-owned external parent before allocating."""
    if not output_root.is_absolute() or ".." in output_root.parts:
        raise InventoryError("test output root must be an existing absolute external directory")
    root, output_root = _lexical_absolute_path(root), _lexical_absolute_path(output_root)
    if output_root == root or root in output_root.parents:
        raise InventoryError("test output root must be external and invocation-owned")
    if _real_checkout(root):
        framework = _lexical_absolute_path(test_root())
        if output_root == framework or framework in output_root.parents:
            raise InventoryError("test output root must also be external to the Framework checkout")
    _validate_output_ancestry(output_root)
    if output_root.stat().st_uid != os.geteuid():
        raise InventoryError("test output root must be external and invocation-owned")
    return output_root


def _output_directory(root: Path, output_root: Path) -> Path:
    return Path(tempfile.mkdtemp(prefix="active-tests-", dir=validate_output_root(root, output_root)))


def _process_group_exists(identifier: int) -> bool:
    try:
        os.killpg(identifier, 0)
    except ProcessLookupError:
        return False
    return True


def _signal_process_group(identifier: int, selected_signal: int) -> None:
    try:
        os.killpg(identifier, selected_signal)
    except ProcessLookupError:
        pass


def _terminate_process_group(process: subprocess.Popen) -> None:
    _signal_process_group(process.pid, signal.SIGTERM)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        process.poll()
        if not _process_group_exists(process.pid):
            break
        time.sleep(0.05)
    if _process_group_exists(process.pid):
        _signal_process_group(process.pid, signal.SIGKILL)
    process.wait(timeout=5)


def _termination_requested(selected_signal: int, _frame: Any) -> None:
    raise SystemExit(128 + selected_signal)


def _run_child(command: list[str], working_directory: Path, environment: dict[str, str],
               stream: Any, timeout: float = 600, *, stderr: Any = None) -> int:
    """Own one process group; optionally keep machine stdout apart from stderr."""
    previous_termination = signal.signal(signal.SIGTERM, _termination_requested)
    try:
        process = subprocess.Popen(command, cwd=working_directory, env=environment,
                                   stdout=stream,
                                   stderr=subprocess.STDOUT if stderr is None else stderr,
                                   start_new_session=True)
        try:
            returncode = process.wait(timeout=timeout)
        except BaseException as failure:
            try:
                _terminate_process_group(process)
            except (OSError, subprocess.SubprocessError) as cleanup_failure:
                failure.add_note("owned process-group cleanup failed: " + type(cleanup_failure).__name__)
            raise
        if returncode:
            _terminate_process_group(process)
        return returncode
    finally:
        signal.signal(signal.SIGTERM, previous_termination)


def execution_timeout(execution: dict[str, Any]) -> int:
    """Leave bounded provisioning time inside the existing 120-minute host jobs."""
    selector = execution["selector"]
    if selector["kind"] == "native" and selector["script"] in {
            "ci/runtime/lifecycle/run-active-crs-case.sh",
            "ci/runtime/lifecycle/run-active-no-crs-case.sh",
            "ci/runtime/lifecycle/run-connector-stage.sh"}:
        return 6000
    return 600


def run_execution(inventory: Inventory, execution: dict[str, Any], output: Path,
                  race: bool, strict_skips: bool, *, rust_tools: RustCommonExecutionTools | None = None) -> dict[str, Any]:
    """Run one admitted selector and retain its actual terminal result."""
    _recheck_bindings(inventory)
    if inventory.product_admission is not None and execution not in inventory.executions:
        raise InventoryError("Rust execution is not a member of its immutable admitted catalogue")
    log = output / (execution["id"] + ".log")
    overlay = (_write_go_overlay(inventory, execution, output)
               if execution["selector"]["kind"] == "go" else None)
    if inventory.product_admission is not None and execution["selector"]["kind"] == "native":
        owner, script = products.owned_source_path(inventory.product_admission.contract, execution["selector"]["script"])
        if owner != "framework":
            raise InventoryError("Rust infrastructure collector must retain its Framework owner")
        command, working_directory = ["sh", str(script), *execution["selector"]["args"]], inventory.root
        if (
            execution["selector"]["script"]
            == "ci/checks/security/run-active-runtime-path-policy.sh"
        ):
            contract = inventory.product_admission.contract
            command.extend(
                (
                    "--product-contract",
                    products.RUST_CONTRACT,
                    "--expected-product-contract",
                    products.RUST_CONTRACT,
                )
            )
            if contract.development_framework_revision is not None:
                command.extend(
                    (
                        "--development-framework-revision",
                        contract.development_framework_revision,
                    )
                )
    else:
        options = {"overlay": overlay}
        if execution["selector"]["kind"] == "rust-common":
            options["rust_tools"] = rust_tools
        command, working_directory = execution_command(inventory.root, execution, race, **options)
    environment = dict(os.environ, GOTOOLCHAIN="local", PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")
    if inventory.product_admission is not None:
        contract = inventory.product_admission.contract
        context = contract.context
        environment.update(CONNECTOR_ROOT=str(context.connector), CONNECTOR_REVISION=context.revision,
                           TEST_ROOT=str(context.tests), FRAMEWORK_ROOT=str(context.tests),
                           FRAMEWORK_REVISION=contract.framework_revision, CONNECTOR_TEST_PROFILE=context.profile,
                           CONNECTOR_TEST_OUTPUT_ROOT=str(context.output),
                           PYTHONPATH=os.pathsep.join((str(context.tests), str(context.tests / "connector_suite"))))
    elif _real_checkout(inventory.root):
        framework = test_root()
        environment["PYTHONPATH"] = os.pathsep.join((str(framework), str(framework / "connector_suite")))
    if (
        inventory.product_admission is not None
        and execution["selector"]["kind"] == "native"
        and execution["selector"]["script"]
        == "ci/checks/security/run-active-runtime-path-policy.sh"
    ):
        environment["PYTHON"] = sys.executable
    environment["ACTIVE_TEST_EXECUTION"] = execution["id"]
    environment["ACTIVE_TEST_INVENTORY_SHA256"] = inventory.digest
    environment.pop("ACTIVE_TEST_OFFLINE_I12", None)
    offline = bool({"offline-i12", "offline-unit"}.intersection(execution["groups"]))
    if offline or _migration_integration(execution):
        fixture = _output_directory(inventory.root, output)
        environment.update(I12_TEST_ROOT=str(fixture), CODEX_PROJECT_STATE=str(fixture),
                           I12_NGINX_LEDGER_TEST_ROOT=str(fixture),
                           CODEX_TEST_TMP_ROOT=str(fixture), CODEX_TEMP_ROOT=str(fixture),
                           TMPDIR=str(fixture), RUNNER_TEMP=str(fixture))
    if offline:
        environment["ACTIVE_TEST_OFFLINE_I12"] = "1"
    kind = execution["selector"]["kind"]
    receipt = {"execution_id": execution["id"], "case_ids": [case["id"] for case in execution["cases"]],
               "log": log.name, "go_race": race and kind == "go"}
    with log.open("x", encoding="utf-8") as stream:
        try:
            if kind == "rust-common":
                diagnostic = output / (execution["id"] + ".stderr.log")
                receipt["stderr_log"] = diagnostic.name
                with diagnostic.open("x", encoding="utf-8") as errors:
                    returncode = _run_child(command, working_directory, environment, stream,
                                            timeout=execution_timeout(execution), stderr=errors)
            else:
                returncode = _run_child(command, working_directory, environment, stream,
                                        timeout=execution_timeout(execution))
        except subprocess.TimeoutExpired as exc:
            if getattr(exc, "__notes__", ()):
                raise
            reason = "child timed out"
            raise ExecutionFailure(reason, dict(receipt, status="timed_out", observed={},
                                                exit_code=None, reason=reason)) from exc
    if kind == "rust-common":
        with log.open("rb") as source:
            raw_notice = source.read(16385)
        text = raw_notice.decode("utf-8", errors="replace")
    else:
        text = log.read_text(encoding="utf-8", errors="replace")
    print(text, end="", flush=True)
    _recheck_bindings(inventory)
    observed = {}
    status = "blocked" if returncode == 77 else "failed"
    try:
        if kind == "python":
            observed = _python_record(text)
            if observed["skips"]:
                status = "blocked"
            elif not observed["method_started"]:
                status = "setup_failed"
        elif kind == "go" and returncode not in (0, 77):
            observed = _go_setup_failure(text)
            if observed:
                status = "setup_failed"
        if returncode:
            raise InventoryError(f"active execution {execution['id']} failed with exit {returncode}")
        if kind == "python":
            _validate_python_result(execution, observed, strict_skips)
        elif kind == "go":
            observed = _go_result(execution, text, strict_skips)
        elif kind == "rust-common":
            from modsecurity_test_framework import rust_common_integration
            try:
                observed = rust_common_integration.validate_notice(raw_notice, case_id=execution["cases"][0]["id"])
            except ValueError as error:
                raise InventoryError("Rust Common did not emit its exact successful notice") from error
        else:
            observed = {"native_expansion": "reviewed-source-bound", "cases": len(execution["cases"])}
        status = "blocked" if observed.get("skips") else "passed"
    except InventoryError as exc:
        raise ExecutionFailure(str(exc), dict(receipt, status=status, observed=observed,
                                              exit_code=returncode, reason=str(exc))) from exc
    return dict(receipt, status=status, observed=observed, exit_code=returncode)


def execute_selected(inventory: Inventory, selected: tuple[dict[str, Any], ...], output_root: Path,
                     race: bool = False, strict_skips: bool = False, *,
                     on_demand: bool = False, keep_going: bool = False,
                     rust_tools: RustCommonExecutionTools | None = None) -> dict[str, Any]:
    # Re-admit even API callers before creating output or starting a child.
    admitted = select_executions(inventory, execution_ids=tuple(item["id"] for item in selected),
                                 on_demand=on_demand)
    if not selected or admitted != selected:
        raise InventoryError("execution selection differs from the admitted inventory")
    if not on_demand and sum(len(item["cases"]) for item in selected) > HARD_CASE_LIMIT:
        raise InventoryError("expanded default selection exceeds the hard limit of 100")
    if any(item["selector"]["kind"] == "rust-common" for item in selected):
        if rust_tools is None or inventory.product_admission is None:
            raise InventoryError("Rust Common requires captured tools and a complete product admission before any child")
        rust_tools.recheck(inventory.product_admission.contract.context)
        if rust_tools.development_framework_revision != inventory.product_admission.contract.development_framework_revision:
            raise InventoryError("Rust tools and product admission have different authenticated combination modes")
    output = _output_directory(inventory.root, output_root)
    summary = selection_summary(inventory, selected)
    summary["output_directory"] = str(output)
    summary["results"] = []
    destination = output / "summary.json"
    failures = 0
    try:
        for execution in selected:
            try:
                if rust_tools is None:
                    result = run_execution(inventory, execution, output, race, strict_skips)
                else:
                    result = run_execution(inventory, execution, output, race, strict_skips, rust_tools=rust_tools)
                summary["results"].append(result)
            except ExecutionFailure as exc:
                summary["results"].append(exc.result)
                failures += 1
                if not keep_going:
                    raise
    finally:
        observed_ids = {item["execution_id"] for item in summary["results"]}
        summary["unrecorded_execution_ids"] = [item["id"] for item in selected if item["id"] not in observed_ids]
        destination.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if failures:
        raise InventoryError(f"{failures} selected executions did not pass; results in {destination}")
    return summary


def _default_output_root() -> Path:
    selected = (os.environ.get("CONNECTOR_TEST_OUTPUT_ROOT") or
                os.environ.get("RUNNER_TEMP") or os.environ.get("TMP_ROOT"))
    if not selected:
        raise InventoryError("execution requires --output-root or an existing RUNNER_TEMP/TMP_ROOT")
    return Path(selected)


def _framework_test_module(physical: Path, root: Path) -> str | None:
    """Resolve only the selected Framework's physical test namespaces and bindings."""
    module_name = None
    framework = test_root() / "connector_suite"
    if physical.is_relative_to(test_root() / "tests"):
        relative = physical.relative_to(test_root() / "tests").with_suffix("")
        module_name = "modsecurity_test_framework.selftests." + ".".join(relative.parts)
    for directory, package, logical_prefix in (
            ("modsecurity_connector_tests", "modsecurity_connector_tests", "tests"),
            ("modsecurity_connector_ci", "modsecurity_connector_ci", "ci"),
            ("adapters", "connector_suite.adapters", "connectors")):
        try:
            source = physical.relative_to(framework / directory)
        except ValueError:
            continue
        logical = logical_prefix + "/" + source.as_posix()
        if source_path(logical, root=root).resolve(strict=True) != physical:
            return None
        module_name = package + "." + ".".join(source.with_suffix("").parts)
        break
    return module_name


def canonical_test_id(test: Any, root: Path) -> str | None:
    """Bind a unittest instance to its actual source, including bare discovery imports."""
    if isinstance(test, OfflineInventoryCase):
        return test.id()
    owner = type(test)
    try:
        filename = inspect.getsourcefile(owner)
    except TypeError:
        return None
    if not isinstance(filename, str):
        return None
    try:
        physical = Path(filename).resolve(strict=True)
    except (OSError, ValueError):
        return None
    if physical.suffix != ".py":
        return None
    identifier = test.id()
    prefix = owner.__module__ + "."
    if not isinstance(identifier, str) or not identifier.startswith(prefix):
        return None
    module_name = None
    if _real_checkout(root):
        module_name = _framework_test_module(physical, root)
    else:
        try:
            source = physical.relative_to(root)
        except ValueError:
            return None
        module_name = ".".join(source.with_suffix("").parts)
    if module_name is None:
        return None
    return module_name + "." + identifier.removeprefix(prefix)


class OfflineInventoryCase(unittest.TestCase):
    """Keep offline discovery in the same guarded child as direct/CI selection."""

    def __init__(self, inventory: Inventory, execution: dict[str, Any]):
        super().__init__("test_admitted_execution")
        self.inventory = inventory
        self.execution = execution

    def id(self) -> str:
        return self.execution["selector"]["target"]

    def test_admitted_execution(self) -> None:
        execute_selected(self.inventory, (self.execution,), _default_output_root(), strict_skips=True)


def _offline_execution(execution: dict[str, Any]) -> bool:
    return bool({"offline-i12", "offline-unit"}.intersection(execution["groups"]))


def python_discovery_suite(inventory: Inventory, loader: Any):
    """Load core cases normally and defer offline imports to their guarded child."""
    suite = unittest.TestSuite()
    for execution in inventory.default_executions:
        if execution["selector"]["kind"] != "python":
            continue
        if _offline_execution(execution):
            suite.addTest(OfflineInventoryCase(inventory, execution))
        else:
            suite.addTests(loader.loadTestsFromName(execution["selector"]["target"]))
    return suite


def _suite_cases(suite: Any):
    import unittest

    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _suite_cases(item)
        else:
            yield item


def module_load_tests(_loader: Any, standard_tests: Any, pattern: Any):
    """Filter every Parent module's default discovery through the same admitted inventory."""
    import unittest

    if os.environ.get("ON_DEMAND_TESTS") == "1":
        return standard_tests
    root = ConnectorContext.from_environment().connector
    inventory = load_inventory(root)
    allowed = {execution["selector"]["target"]: execution for execution in inventory.default_executions
               if execution["selector"]["kind"] == "python"}
    selected = {}
    for test in _suite_cases(standard_tests):
        if type(test).__module__ == "unittest.loader" and type(test).__name__ == "_FailedTest":
            raise InventoryError("default discovery encountered a test import failure")
        identifier = canonical_test_id(test, root)
        if identifier in allowed:
            execution = allowed[identifier]
            selected.setdefault(identifier, OfflineInventoryCase(inventory, execution)
                                if _offline_execution(execution) else test)
    if pattern is None and not selected:
        raise InventoryError("this test module is archived; explicit ON_DEMAND_TESTS=1 is required")
    return unittest.TestSuite(selected.values())


def main(argv: list[str] | None = None, root: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--product-contract", choices=(products.LEGACY_CONTRACT, products.RUST_CONTRACT),
                        default=products.LEGACY_CONTRACT)
    parser.add_argument("--expected-product-contract", choices=(products.LEGACY_CONTRACT, products.RUST_CONTRACT))
    parser.add_argument("--development-framework-revision")
    parser.add_argument("--rust-cargo", type=Path)
    parser.add_argument("--rust-rustc", type=Path)
    parser.add_argument("--rust-cargo-home", type=Path)
    parser.add_argument("--rust-version")
    parser.add_argument("--rust-host")
    parser.add_argument("--group", action="append", default=[])
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--execution", action="append", default=[])
    parser.add_argument("--module", choices=sorted(GO_MODULES))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--race", action="store_true")
    parser.add_argument("--strict-skips", action="store_true")
    parser.add_argument("--keep-going", action="store_true",
                        help="retain results for remaining selectors after a test failure")
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--emit-go-overlay", choices=sorted(GO_MODULES),
                        help="write a complete module overlay for an explicit specialist caller; never execute tests")
    parser.add_argument("--on-demand", action="store_true",
                        help="explicitly select additional archived/specialist cases; never a default opt-in")
    arguments = parser.parse_args(argv)
    try:
        context = ConnectorContext.from_environment() if root is None else None
        selected_root = root if root is not None else context.connector
        rust_tools = None
        requested_tools = (arguments.rust_cargo, arguments.rust_rustc, arguments.rust_cargo_home,
                           arguments.rust_version, arguments.rust_host)
        if any(value is not None for value in requested_tools):
            if arguments.product_contract != products.RUST_CONTRACT or not all(value is not None for value in requested_tools):
                raise InventoryError("all explicit Rust tool flags require the Rust product contract")
            rust_tools = RustCommonExecutionTools.capture(*requested_tools, arguments.development_framework_revision)
        if arguments.expected_product_contract and arguments.expected_product_contract != arguments.product_contract:
            raise InventoryError("selected product contract differs from the consumer's expected contract")
        if arguments.development_framework_revision is not None and arguments.product_contract != products.RUST_CONTRACT:
            raise InventoryError("development product override requires its explicit Rust contract")
        if arguments.emit_go_overlay:
            if any((arguments.group, arguments.case, arguments.execution, arguments.module,
                    arguments.inventory, arguments.check, arguments.race, arguments.strict_skips,
                    arguments.keep_going, arguments.product_contract != products.LEGACY_CONTRACT,
                    arguments.development_framework_revision)):
                raise InventoryError("Go overlay preparation cannot be combined with test-selection options")
            output_root = arguments.output_root if arguments.output_root is not None else _default_output_root()
            print(create_module_go_overlay(selected_root, arguments.emit_go_overlay, output_root,
                                           on_demand=arguments.on_demand))
            return 0
        if arguments.product_contract == products.RUST_CONTRACT:
            if arguments.inventory is not None:
                raise InventoryError("Rust product execution never accepts a caller-selected inventory")
            context = context or ConnectorContext.from_environment()
            if context.connector != selected_root:
                raise InventoryError("Rust product context differs from the selected root")
            inventory = load_product_inventory(
                context, expected_product_contract_id=products.RUST_CONTRACT,
                development_framework_revision=arguments.development_framework_revision)
        else:
            inventory = load_inventory(selected_root, arguments.inventory)
        canonical = (inventory.product_contract.inventory_path if inventory.product_contract is not None else
                     source_path(INVENTORY_PATH, root=inventory.root) if _real_checkout(inventory.root)
                     else inventory.root / INVENTORY_PATH)
        if (not arguments.check and inventory.path is not None and
                inventory.path.absolute() != canonical):
            raise InventoryError("alternate inventories are admission-only fixtures; execution requires the canonical inventory")
        selected = select_executions(inventory, tuple(arguments.group), tuple(arguments.case),
                                     arguments.module, tuple(arguments.execution), on_demand=arguments.on_demand)
        if arguments.check:
            summary = selection_summary(inventory, selected)
        else:
            output_root = arguments.output_root if arguments.output_root is not None else _default_output_root()
            strict_skips = arguments.strict_skips or not arguments.on_demand
            options = {"on_demand": arguments.on_demand, "keep_going": arguments.keep_going}
            if rust_tools is not None:
                options["rust_tools"] = rust_tools
            summary = execute_selected(inventory, selected, output_root, arguments.race, strict_skips, **options)
        print(json.dumps(summary, indent=2))
        return 0
    except (InventoryError, products.ProductContractError, ContextError, OSError, subprocess.SubprocessError) as exc:
        print(f"ACTIVE_INVENTORY_REJECTED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
