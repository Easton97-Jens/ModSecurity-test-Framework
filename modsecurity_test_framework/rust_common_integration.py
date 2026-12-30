"""Strict result consumption for the explicitly admitted Rust Common probe.

This module does not turn a Rust development result into a legacy C or complete
native-host acceptance. The clean-combination controller supplies its admitted
roots, revisions and product binding as the expected contract.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess

from modsecurity_test_framework import connector_integration as integration


PRODUCT_CONTRACT_ID = "rust-product-v1"
LANE = "rust-common"
EXECUTIONS = (
    "common.header-valid-length",
    "common.header-duplicate-length",
    "rust.common.header-overflow-length",
)
NOTICE_FIELDS = frozenset({
    "schema_version", "product_contract_id", "case_id", "status",
    "native_waf_transactions", "receipt_path", "receipt_sha256",
})
TOOL_NAMES = ("cargo", "rustc", "cargo-fmt", "rustfmt", "cargo-clippy", "clippy-driver")
SCENARIOS = dict(zip(EXECUTIONS, ("valid-length", "duplicate-length", "overflow-length"), strict=True))
PROBE_TARGET = "test-rust-common-framework-probe"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise integration.IntegrationError(message)


def strict_json(raw: bytes, *, maximum: int = 2 * 1024 * 1024):
    require(isinstance(raw, bytes) and 0 < len(raw) <= maximum,
            "Rust probe JSON must contain bounded nonempty bytes")

    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Rust probe JSON repeats a key")
            result[key] = value
        return result

    def constant(_value):
        raise integration.IntegrationError("Rust probe JSON cannot contain nonfinite values")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                          parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise integration.IntegrationError("Rust probe JSON is invalid") from error


def validate_expected(expected: dict) -> tuple[str, ...]:
    require(isinstance(expected, dict), "Rust probe expected contract must be an object")
    require(type(expected.get("schema_version")) is int
            and expected["schema_version"] == 1
            and expected.get("product_contract_id") == PRODUCT_CONTRACT_ID
            and expected.get("profile") == LANE,
            "Rust probe requires its exact product and lane contract")
    binding = expected.get("product_admission")
    require(isinstance(binding, dict) and bool(binding),
            "Rust probe requires its captured product admission")
    for name in ("connector_revision", "framework_revision"):
        integration.exact_revision(expected.get(name))
    require(isinstance(expected.get("inventory_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", expected["inventory_sha256"]) is not None,
            "Rust probe requires its admitted inventory identity")
    for name in ("connector_root", "test_root"):
        value = expected.get(name)
        require(isinstance(value, str) and Path(value).is_absolute()
                and str(Path(value)) == value and ".." not in Path(value).parts,
                "Rust probe requires its exact admitted physical roots")
    identifiers = expected.get("selected_execution_ids")
    require(isinstance(identifiers, list) and len(identifiers) == len(EXECUTIONS)
            and all(type(value) is str for value in identifiers)
            and set(identifiers) == set(EXECUTIONS),
            "Rust probe must retain both original Common IDs and its overflow specialist")
    require(expected.get("selected_case_ids")
            == [identifier + ".case" for identifier in identifiers],
            "Rust probe case membership differs from its fixed execution IDs")
    return tuple(identifiers)


def validate_summary(summary: dict, expected: dict, *, output_directory: str) -> list[dict]:
    identifiers = validate_expected(expected)
    require(isinstance(summary, dict) and all(identical(summary.get(key), value)
                                             for key, value in expected.items()),
            "Rust summary belongs to another product, source, revision or selection")
    require(summary.get("output_directory") == output_directory,
            "Rust summary belongs to another output directory")
    rows = summary.get("results")
    require(isinstance(rows, list) and len(rows) == len(identifiers),
            "Rust probe requires every selected actual execution exactly once")
    checked = []
    for identifier, row in zip(identifiers, rows, strict=True):
        require(isinstance(row, dict) and row.get("execution_id") == identifier
                and row.get("case_ids") == [identifier + ".case"],
                "Rust probe actual execution or case membership differs")
        require(row.get("status") == "passed" and type(row.get("exit_code")) is int
                and row["exit_code"] == 0,
                "Rust probe requires actual successful zero-exit execution")
        require(row.get("log") == identifier + ".log",
                "Rust probe must retain its exact contained execution log")
        checked.append(dict(row))
    return checked


def validate_notice(raw: bytes, *, case_id: str) -> dict:
    require(type(case_id) is str and case_id in {value + ".case" for value in EXECUTIONS},
            "Rust Common notice requires a fixed admitted parser case")
    value = strict_json(raw, maximum=16384)
    require(isinstance(value, dict) and set(value) == NOTICE_FIELDS,
            "Rust Common notice must retain its closed schema")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["product_contract_id"] == PRODUCT_CONTRACT_ID
            and value["case_id"] == case_id and value["status"] == "passed"
            and type(value["native_waf_transactions"]) is int
            and value["native_waf_transactions"] == 0,
            "Rust Common notice does not describe the selected parser case")
    path = value["receipt_path"]
    require(isinstance(path, str) and Path(path).is_absolute()
            and str(Path(path)) == path and ".." not in Path(path).parts,
            "Rust Common notice requires a canonical absolute receipt path")
    require(isinstance(value["receipt_sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", value["receipt_sha256"]) is not None,
            "Rust Common notice requires its complete receipt identity")
    return dict(value)


def identical(observed, expected) -> bool:
    """Compare JSON values without treating a boolean as an integer."""
    if type(observed) is not type(expected):
        return False
    if isinstance(expected, dict):
        return (observed.keys() == expected.keys()
                and all(identical(observed[key], value) for key, value in expected.items()))
    if isinstance(expected, list):
        return (len(observed) == len(expected)
                and all(identical(left, right) for left, right in zip(observed, expected, strict=True)))
    return observed == expected


def expected_stages(directory: str, scenario: str, tool_records: dict) -> tuple:
    manifest = directory + "/fixture/Cargo.toml"
    cargo = tool_records["cargo"]["path"]
    binary = directory + "/target/debug/common-header-case-fixture"
    return (
        ("rustc-version", [tool_records["rustc"]["path"], "--version", "--verbose"]),
        ("cargo-version", [cargo, "--version", "--verbose"]),
        ("fixture-format", [cargo, "fmt", "--manifest-path", manifest, "--", "--check"]),
        ("fixture-clippy", [cargo, "clippy", "--offline", "--locked", "--manifest-path",
                            manifest, "--all-targets", "--", "-Dwarnings"]),
        ("fixture-build", [cargo, "build", "--offline", "--locked", "--manifest-path", manifest]),
        ("case-" + scenario, [binary, scenario]),
    )


def _validated_case(check, case_id: str, directory: str) -> dict:
    require(isinstance(check, dict) and set(check) == {
        "case_id", "execution_id", "scenario", "status", "observed", "raw_stdout",
        "stdout_path", "stdout_sha256", "stderr_sha256",
    }, "Rust Common check must retain its closed evidence schema")
    execution = case_id.removesuffix(".case")
    scenario = SCENARIOS[execution]
    require(check["case_id"] == case_id and check["execution_id"] == execution
            and check["scenario"] == scenario and check["status"] == "PASS",
            "Rust Common check differs from its fixed selected case")
    require(type(check["raw_stdout"]) is str, "Rust Common raw case result is required")
    raw = check["raw_stdout"].encode("utf-8")
    value = strict_json(raw, maximum=16384)
    bits = struct.calcsize("P") * 8
    expected = {
        "case_id": case_id, "status": "passed", "native_waf_transactions": 0,
        "compatibility_status": 1 if scenario == "valid-length" else -1,
        "compatibility_length": 42 if scenario == "valid-length" else (1 << bits) - 1,
        "usize_bits": bits, "function": "modsecurity_core::headers::parse_content_length",
    }
    require(identical(value, expected) and identical(check["observed"], expected),
            "Rust Common result differs from the original parser vector")
    require(check["stdout_path"] == directory + "/case-" + scenario + ".stdout"
            and check["stdout_sha256"] == hashlib.sha256(raw).hexdigest()
            and check["stderr_sha256"] == hashlib.sha256(b"").hexdigest(),
            "Rust Common actual output identity or diagnostic differs")
    return dict(check)


def validate_receipt(receipt: dict, expected: dict, *, case_id: str,
                     receipt_directory: str, tool_records: dict, source_binding: dict,
                     fixture_projection: dict, rust_version: str, rust_host: str) -> dict:
    """Validate a complete case against the controller's captured expectations.

    This pure check does not attest physical files; ``consume_probe_results``
    additionally reads and binds the actual receipt, logs, fixture and tools.
    """
    identifiers = validate_expected(expected)
    require(case_id in {value + ".case" for value in identifiers},
            "Rust Common receipt requires its fixed selected case")
    require(isinstance(receipt, dict) and type(receipt.get("schema_version")) is int
            and receipt["schema_version"] == 1 and receipt.get("profile") == LANE
            and receipt.get("status") == "PASS" and type(receipt.get("exit_code")) is int
            and receipt["exit_code"] == 0 and receipt.get("case_ids") == [case_id],
            "Rust Common receipt must describe its actual zero-exit selected case")
    for name in ("native_waf_transactions", "native_waf_events"):
        require(type(receipt.get(name)) is int and receipt[name] == 0,
                "Common parser execution cannot claim native WAF evidence")
    require(identical(receipt.get("source_binding"), source_binding)
            and identical(receipt.get("product_admission"), expected["product_admission"])
            and identical(receipt.get("fixture_projection"), fixture_projection),
            "Rust Common source, admission or fixture projection differs")
    artifacts = receipt.get("artifacts")
    require(isinstance(tool_records, dict) and set(tool_records) == set(TOOL_NAMES)
            and isinstance(artifacts, dict) and set(artifacts) == {*TOOL_NAMES, "fixture"}
            and all(identical(artifacts[name], value) for name, value in tool_records.items()),
            "Rust Common compiler artifacts differ from captured tools")
    fixture = artifacts["fixture"]
    require(isinstance(fixture, dict) and set(fixture) == {"path", "sha256"}
            and fixture["path"] == receipt_directory + "/target/debug/common-header-case-fixture"
            and isinstance(fixture["sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", fixture["sha256"]) is not None,
            "Rust Common compiled fixture identity differs")
    checks = receipt.get("checks")
    require(isinstance(checks, list) and len(checks) == 1,
            "Rust Common receipt must retain exactly one actual case")
    check = _validated_case(checks[0], case_id, receipt_directory)
    stages = receipt.get("stages")
    commands = expected_stages(receipt_directory, check["scenario"], tool_records)
    require(isinstance(stages, list) and len(stages) == len(commands),
            "Rust Common receipt must retain every actual compiler and case stage")
    for stage, (name, argv) in zip(stages, commands, strict=True):
        require(isinstance(stage, dict) and set(stage) == {
                    "name", "argv", "exit_code", "cwd", "process_group_gone", "pid",
                    "process_group_id", "reaped_descendants", "unexpected_descendants",
                } and stage.get("name") == name
                and stage.get("argv") == argv and type(stage.get("exit_code")) is int
                and stage["exit_code"] == 0 and stage.get("cwd") == "/"
                and stage.get("process_group_gone") is True
                and type(stage["pid"]) is int and stage["pid"] > 0
                and type(stage["process_group_id"]) is int
                and stage["process_group_id"] == stage["pid"]
                and stage["reaped_descendants"] == [] and stage["unexpected_descendants"] == [],
                "Rust Common compiler/case stage differs or lacks successful supervision")
    versions = receipt.get("tool_versions")
    require(isinstance(versions, dict) and set(versions) == {"cargo", "rustc"},
            "Rust Common receipt requires both measured compiler versions")
    for value in versions.values():
        require(isinstance(value, dict) and set(value) == {"release", "host", "stdout_sha256"}
                and value["release"] == rust_version and value["host"] == rust_host
                and isinstance(value["stdout_sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", value["stdout_sha256"]) is not None,
                "Rust Common measured compiler version or host differs")
    cleanup = receipt.get("cleanup")
    require(isinstance(cleanup, dict) and cleanup.get("stage_supervision_completed") is True,
            "Rust Common receipt lacks completed stage supervision")
    return check


def artifact_record(path: Path) -> dict:
    """Measure protected physical ELF bytes without executing a tool or shim."""
    path = Path(path)
    require(path.is_absolute() and str(path) == os.fspath(path)
            and ".." not in path.parts, "artifact must have a physical absolute path")
    integration.physical_directory(path.parent)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.geteuid())
                    and not before.st_mode & 0o022 and before.st_mode & 0o111
                    and 4 <= before.st_size <= 256 * 1024 * 1024,
                    "artifact must contain protected bounded executable bytes")
            head = stream.read(4)
            require(head == b"\x7fELF", "artifact must contain an actual native ELF")
            digest = hashlib.sha256(head)
            total = len(head)
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                require(total <= 256 * 1024 * 1024, "artifact exceeds its size bound")
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            fields = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size",
                      "st_mtime_ns", "st_ctime_ns")
            require(total == before.st_size and all(getattr(before, field) == getattr(after, field)
                                                   for field in fields),
                    "artifact changed during measurement")
    except OSError as error:
        raise integration.IntegrationError("artifact must be a physical regular executable") from error
    return {"path": str(path), "sha256": digest.hexdigest()}


def _read_receipt(output: Path, notice: dict) -> tuple[Path, dict]:
    path = Path(notice["receipt_path"])
    try:
        relative = path.relative_to(output)
    except ValueError as error:
        raise integration.IntegrationError("case receipt must be contained in owned output") from error
    require(len(relative.parts) == 2 and relative.name == "summary.json"
            and re.fullmatch(r"common-rust-[A-Za-z0-9_.-]+", relative.parts[0]) is not None,
            "case receipt must retain its owned Common directory and name")
    integration.physical_directory(path.parent, private=True)
    raw = integration.read_contained(output, relative.as_posix(), maximum=2 * 1024 * 1024)
    require(hashlib.sha256(raw).hexdigest() == notice["receipt_sha256"],
            "case receipt identity differs from its notice digest")
    return path.parent, strict_json(raw)


def _consume_case_files(directory: Path, receipt: dict, check: dict, capture: dict,
                        *, rust_version: str, rust_host: str) -> None:
    for name in ("Cargo.toml", "Cargo.lock", "src/main.rs"):
        raw = integration.read_contained(directory, "fixture/" + name, maximum=16384)
        require(hashlib.sha256(raw).hexdigest() == capture["fixture_projection"]["projected"][name],
                "actual Common fixture projection bytes differ")
    for artifact in receipt["artifacts"].values():
        require(identical(artifact_record(Path(artifact["path"])), artifact),
                "actual Common compiler or fixture ELF differs")
    for stage in receipt["stages"]:
        name = stage["name"]
        stdout = integration.read_contained(directory, name + ".stdout", maximum=1024 * 1024)
        stderr = integration.read_contained(directory, name + ".stderr", maximum=1024 * 1024)
        if name.endswith("-version"):
            tool = name.removesuffix("-version")
            require(hashlib.sha256(stdout).hexdigest() == receipt["tool_versions"][tool]["stdout_sha256"],
                    "actual compiler version output differs")
            text = stdout.decode("utf-8")
            require(text.startswith(tool + " " + rust_version + " ")
                    and text.splitlines().count("release: " + rust_version) == 1
                    and text.splitlines().count("host: " + rust_host) == 1,
                    "actual compiler release or host differs")
        if name == "case-" + check["scenario"]:
            require(stdout == check["raw_stdout"].encode("utf-8") and not stderr,
                    "actual Common case output or diagnostic differs")


def consume_probe_results(output: Path, expected: dict, *, capture: dict,
                          rust_version: str, rust_host: str) -> list[dict]:
    """Consume actual physical engine, case, compiler and fixture evidence."""
    output = integration.physical_directory(output, private=True)
    candidates = integration._probe_summary_directories(output)
    relative = candidates[0] + "/summary.json"
    summary = strict_json(integration.read_contained(output, relative, maximum=2 * 1024 * 1024))
    rows = validate_summary(summary, expected, output_directory=str(output / candidates[0]))
    receipts, checked = set(), []
    for row in rows:
        raw = integration.read_contained(output, candidates[0] + "/" + row["log"], maximum=16384)
        notice = validate_notice(raw, case_id=row["case_ids"][0])
        require(notice["receipt_path"] not in receipts,
                "Common cases cannot share a case receipt")
        receipts.add(notice["receipt_path"])
        directory, receipt = _read_receipt(output, notice)
        check = validate_receipt(
            receipt, expected, case_id=row["case_ids"][0], receipt_directory=str(directory),
            tool_records=capture["tools"], source_binding=capture["source_binding"],
            fixture_projection=capture["fixture_projection"], rust_version=rust_version,
            rust_host=rust_host,
        )
        require(identical(row.get("observed"), notice),
                "engine observed result differs from the actual Common notice")
        _consume_case_files(directory, receipt, check, capture,
                            rust_version=rust_version, rust_host=rust_host)
        checked.append({**row, "case_receipt": notice, "case_result": check})
    return checked


@dataclass(frozen=True)
class RustToolchain:
    cargo: Path
    rustc: Path
    cargo_home: Path
    rust_version: str
    rust_host: str

    def validate(self) -> None:
        require(type(self.rust_version) is str
                and re.fullmatch(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                                 self.rust_version) is not None
                and type(self.rust_host) is str and len(self.rust_host) <= 128
                and re.fullmatch(r"[a-z0-9_]+(?:-[a-z0-9_]+){2,3}", self.rust_host) is not None,
                "Rust integration requires an explicit compiler release and host")
        for path in (self.cargo, self.rustc, self.cargo_home):
            require(isinstance(path, Path) and path.is_absolute()
                    and all(character.isalnum() or character in "/._-+@" for character in str(path))
                    and ".." not in path.parts,
                    "Rust tools require explicit Make-safe absolute paths")
        require(self.cargo.parent == self.rustc.parent,
                "Rust tools must select the same physical toolchain directory")
        integration.physical_directory(self.cargo_home)
        metadata = self.cargo_home.stat()
        require(metadata.st_uid in (0, os.geteuid()) and not metadata.st_mode & 0o022,
                "Cargo home must be an owned protected directory")
        for name in TOOL_NAMES:
            artifact_record(self.cargo.parent / name)

    def environment(self, development_revision: str | None) -> dict[str, str]:
        return {
            "RUST_COMMON_CARGO": str(self.cargo), "RUST_COMMON_RUSTC": str(self.rustc),
            "RUST_COMMON_CARGO_HOME": str(self.cargo_home),
            "RUST_COMMON_VERSION": self.rust_version, "RUST_COMMON_HOST": self.rust_host,
            "RUST_COMMON_DEVELOPMENT_FRAMEWORK_REVISION": (
                integration.exact_revision(development_revision) if development_revision is not None else ""),
            "PYTHON_ENV_AUTO": "0", "PYTHON_ENV_MANAGED": "", "SECURITY_TOOLS_AUTO": "0",
            "ON_DEMAND_TESTS": "1",
        }


def fixture_expectation(parent: Path, framework: Path) -> dict:
    from modsecurity_test_framework.rust_workspace import discover
    from connector_native_tests import common_rust

    workspace = discover(parent)
    core = workspace.manifest.parent / "modsecurity-core"
    prefix = "connector_native_tests/fixtures/common_headers/"
    names = ("Cargo.toml", "Cargo.lock", "src/main.rs")
    originals = {name: integration.read_contained(framework, prefix + name, maximum=16384)
                 for name in names}
    token = b'"../../../../../modsecurity-core"'
    require(originals["Cargo.toml"].count(token) == 1,
            "Common fixture must retain its single closed Core path slot")
    manifest = originals["Cargo.toml"].replace(token, json.dumps(str(core), ensure_ascii=False).encode())
    projected = {**originals, "Cargo.toml": manifest}
    graph = common_rust.fixture_graph(framework / prefix / "Cargo.lock", workspace.lockfile)
    return {
        "source": {name: hashlib.sha256(raw).hexdigest() for name, raw in originals.items()},
        "projected": {name: hashlib.sha256(raw).hexdigest() for name, raw in projected.items()},
        "core_path": str(core), "only_core_path_changed": True, "graph": graph,
    }


def controller_snapshot(payload: dict) -> dict:
    """Admit all catalogue/source members before inspecting runner expectations."""
    from modsecurity_connector_ci.lib import active_test_inventory as active
    from modsecurity_test_framework.connector_context import ConnectorContext

    context = ConnectorContext.from_environment()
    require(context.profile == LANE, "Rust Common controller requires its explicit lane")
    inventory = active.load_product_inventory(
        context, expected_product_contract_id=PRODUCT_CONTRACT_ID,
        development_framework_revision=payload["development_framework_revision"],
    )
    selected = active.select_executions(inventory, execution_ids=EXECUTIONS, on_demand=True)
    summary = active.selection_summary(inventory, selected)
    validate_expected(summary)
    # These imports inspect admitted Framework metadata; they allocate no lane,
    # invoke no product test, and execute no Cargo/toolchain process.
    from argparse import Namespace
    from connector_native_tests import common_rust, native_common

    tools = RustToolchain(*(Path(payload[name]) for name in ("cargo", "rustc", "cargo_home")),
                          payload["rust_version"], payload["rust_host"])
    tools.validate()
    arguments = Namespace(cargo=tools.cargo, rustc=tools.rustc, cargo_home=tools.cargo_home,
                          rust_version=tools.rust_version, rust_host=tools.rust_host)
    records = common_rust._tool_inputs(arguments, context.connector)
    projection = fixture_expectation(context.connector, context.tests)
    inventory.product_admission.recheck()
    return {"schema_version": 1, "summary": summary, "tools": records,
            "source_binding": native_common._binding(context), "fixture_projection": projection}


ADMISSION_PROGRAM = r"""
import json,sys
from modsecurity_test_framework.rust_common_integration import controller_snapshot
print(json.dumps(controller_snapshot(json.loads(sys.argv[1])),sort_keys=True))
"""


def prepare_probe(parent: Path, framework: Path, revision: str, selected: str,
                  pin: str, tools: RustToolchain, development_revision: str | None,
                  output: Path, environment: dict, python: Path) -> tuple[dict, dict]:
    payload = {name: str(getattr(tools, name)) for name in ("cargo", "rustc", "cargo_home")}
    payload.update(rust_version=tools.rust_version, rust_host=tools.rust_host,
                   development_framework_revision=development_revision)
    integration.run_logged(
        [str(python), "-P", "-c", ADMISSION_PROGRAM, json.dumps(payload)],
        parent, environment, output, "rust-admission",
    )
    capture = strict_json(integration.read_contained(output, "rust-admission.stdout.log", maximum=2 * 1024 * 1024))
    require(isinstance(capture, dict) and type(capture.get("schema_version")) is int
            and capture["schema_version"] == 1 and isinstance(capture.get("summary"), dict),
            "Rust controller did not retain its admission capture")
    expected = capture["summary"]
    validate_expected(expected)
    require(all(expected.get(key) == value for key, value in {
        "connector_root": str(parent), "test_root": str(framework),
        "connector_revision": revision, "framework_revision": selected, "profile": LANE,
    }.items()), "Rust admission capture belongs to another selected combination")
    binding = expected["product_admission"]
    require(all(binding.get(key) == value for key, value in {
        "product_contract_id": PRODUCT_CONTRACT_ID, "connector_root": str(parent),
        "connector_revision": revision, "framework_root": str(framework),
        "recorded_framework_revision": pin, "selected_framework_revision": selected,
        "combination_mode": "development" if development_revision is not None else "standard",
        "host_profile": LANE,
    }.items()) and binding.get("standard_combination") is (development_revision is None),
            "Rust admission must retain the exact recorded and selected Framework mode")
    require(identical(capture.get("tools"), {name: artifact_record(tools.cargo.parent / name)
                                           for name in TOOL_NAMES})
            and identical(capture.get("fixture_projection"), fixture_expectation(parent, framework)),
            "Rust admission capture differs from actual compiler or fixture inputs")
    return expected, capture


def _fixed_parent_command(command: list[str], parent: Path) -> tuple[list[str], dict]:
    require(len(command) == 6 and command[:4] == ["make", "--no-print-directory", "-C", str(parent)]
            and command[4] == PROBE_TARGET and command[5].startswith("PYTHON="),
            "Rust composition requires its fixed Parent Make probe")
    integration.make_safe_python(Path(command[5].removeprefix("PYTHON=")))
    executable = shutil.which("make", path=os.defpath)
    require(executable is not None, "installed native Make is required")
    make = Path(executable).resolve(strict=True)
    return [str(make), *command[1:]], artifact_record(make)


def run_parent_probe(command: list[str], parent: Path, environment: dict,
                     output: Path) -> dict:
    """Compose three existing 600-second case limits, with owned supervision.

    Legacy single-case ``run_logged`` retains its 180-second ceiling. Neither
    the Common case/step limits nor the complete result requirement changes.
    """
    from modsecurity_test_framework import common_stage

    actual, make = _fixed_parent_command(command, parent)
    record = {"schema_version": 1, "status": "failed", "execution_ids": list(EXECUTIONS),
              "per_execution_timeout_seconds": 600, "timeout_seconds": 600 * len(EXECUTIONS),
              "make": make, "stage": {"name": "parent-make", "argv": actual}}
    try:
        with os.fdopen(os.open(output / "parent-make.stdout.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stdout:
            with os.fdopen(os.open(output / "parent-make.stderr.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stderr:
                code = common_stage.run_stage(actual, environment, stdout, stderr,
                                              timeout=record["timeout_seconds"], observation=record["stage"])
        require(type(code) is int and code == 0 and record["stage"].get("process_group_gone") is True
                and record["stage"].get("unexpected_descendants") == []
                and record["stage"].get("reaped_descendants") == []
                and identical(artifact_record(Path(make["path"])), make),
                "Rust Parent Make failed or its execution/cleanup identity differs")
        record["status"] = "passed"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        record["error"] = type(error).__name__
        raise integration.IntegrationError("Rust parent-make failed: " + str(error)) from error
    finally:
        descriptor = os.open(output / "parent-make.supervision.json",
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(json.dumps(record, indent=2) + "\n")
    return record
