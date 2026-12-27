"""Explicit Rust execution of original Common header cases; zero native WAF."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

from connector_native_tests import native_common, rust_invoke
from connector_native_tests.native_common import NativeLane, NativeLaneError
from modsecurity_test_framework import common_stage
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.rust_workspace import discover
from modsecurity_test_framework.connector_integration import read_contained

PROFILE = "rust-common"
FIXTURE_FILES = ("Cargo.toml", "Cargo.lock", "src/main.rs")
REFERENCE = "connector_suite/modsecurity_connector_tests/active_header_case.c"
REFERENCE_SHA256 = "5726be75b5c2d652ad308c91c1f5909aa903c27b27a58435dc173756ecc83134"
CASES = (
    ("valid-length", "common.header-valid-length", True, 1, 42),
    ("duplicate-length", "common.header-duplicate-length", True, -1, None),
    ("overflow-length", "rust.common.header-overflow-length", False, -1, None),
)


def require(condition, reason):
    if not condition:
        raise NativeLaneError(reason)


def digest(path):
    return native_common._artifact(path)["sha256"]


def tool(path):
    require(
        path.is_absolute() and path.resolve(strict=True) == path,
        "tool must be an explicit physical absolute executable",
    )
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid in (0, os.geteuid())
        and not info.st_mode & 0o022
        and os.access(path, os.X_OK),
        "tool must be protected and executable",
    )
    with path.open("rb") as binary:
        require(
            binary.read(4) == b"\x7fELF",
            "native tool ELF required; no toolchain installer/shim",
        )
    return native_common._artifact(path)


def fixture_graph(fixture_lock, parent_lock):
    allowed = {
        (p["name"], p["version"], p.get("source"), p.get("checksum"))
        for p in tomllib.loads(
            read_contained(parent_lock.parent, parent_lock.name).decode()
        )["package"]
    }
    packages = tomllib.loads(
        read_contained(fixture_lock.parent, fixture_lock.name).decode()
    )["package"]
    seen = set()
    for package in packages:
        identity = (
            package["name"],
            package["version"],
            package.get("source"),
            package.get("checksum"),
        )
        require(identity not in seen, "fixture lock repeats a package identity")
        seen.add(identity)
        if package["name"] == "common-header-case-fixture":
            require(
                identity == ("common-header-case-fixture", "0.1.0", None, None),
                "fixture identity differs",
            )
        else:
            require(
                identity in allowed,
                "fixture changes an existing selected Parent package",
            )
            require(
                package.get("source") is not None
                or package["name"] == "modsecurity-core",
                "unreviewed fixture path dependency",
            )
    require(
        sum(p["name"] == "common-header-case-fixture" for p in packages) == 1
        and sum(p["name"] == "modsecurity-core" for p in packages) == 1,
        "closed fixture and Parent Core required",
    )
    return {
        "packages": len(packages),
        "registry_packages": sum("source" in p for p in packages),
        "registry_identities_match_parent": True,
    }


def reference_cases(framework):
    raw = read_contained(framework, REFERENCE, maximum=16384)
    require(
        hashlib.sha256(raw).hexdigest() == REFERENCE_SHA256,
        "original Common C vectors differ",
    )
    inventory = json.loads(
        read_contained(framework, "connector_suite/config/testing/active-cases.json")
    )
    selected = []
    for scenario, execution, active, status, length in CASES:
        if active:
            rows = [row for row in inventory["executions"] if row["id"] == execution]
            require(
                len(rows) == 1
                and rows[0]["selector"]
                == {
                    "kind": "native",
                    "script": "ci/checks/common/run-active-header-case.sh",
                    "args": [scenario],
                }
                and [row["id"] for row in rows[0]["cases"]] == [execution + ".case"],
                "original active Common selector/ID differs",
            )
        selected.append(
            {
                "scenario": scenario,
                "execution_id": execution,
                "case_id": execution + ".case",
                "active_inventory_case": active,
                "expected_status": status,
                "expected_length": length,
            }
        )
    return selected


def validate_case(value, case):
    expected_length = case["expected_length"]
    if expected_length is None:
        expected_length = (1 << (struct.calcsize("P") * 8)) - 1
    require(
        isinstance(value, dict)
        and set(value)
        == {
            "case_id",
            "status",
            "compatibility_status",
            "compatibility_length",
            "usize_bits",
            "native_waf_transactions",
            "function",
        },
        "closed Common output schema required",
    )
    require(
        all(
            type(value[name]) is int
            for name in (
                "compatibility_status",
                "compatibility_length",
                "usize_bits",
                "native_waf_transactions",
            )
        ),
        "Common numeric values must be integers",
    )
    require(
        value["case_id"] == case["case_id"]
        and value["status"] == "passed"
        and value["compatibility_status"] == case["expected_status"]
        and value["compatibility_length"] == expected_length
        and value["usize_bits"] == struct.calcsize("P") * 8
        and value["native_waf_transactions"] == 0
        and value["function"] == "modsecurity_core::headers::parse_content_length",
        "original Common Rust case result differs",
    )
    return dict(value)


MAX_OUTPUT = 16384
PRODUCT_CONTRACT = "rust-product-v1"
TOOL_FILES = ("cargo", "rustc", "cargo-fmt", "rustfmt", "cargo-clippy", "clippy-driver")


def select_case(scenario, framework):
    require(
        type(scenario) is str and scenario in {row[0] for row in CASES},
        "unknown closed Common scenario",
    )
    return next(
        row for row in reference_cases(framework) if row["scenario"] == scenario
    )


def _object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate Common JSON field")
        value[key] = item
    return value


def _constant(_value):
    raise NativeLaneError("non-finite Common JSON constant")


def parse_output(raw, case):
    require(
        type(raw) is bytes and 0 < len(raw) <= MAX_OUTPUT,
        "bounded nonempty Common output required",
    )
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise NativeLaneError("one strict Common JSON result required") from error
    return validate_case(value, case)


def verify_inputs(inputs):
    for root, relative, expected in inputs:
        require(
            hashlib.sha256(read_contained(root, relative)).hexdigest() == expected,
            "Common bound input changed",
        )


def compiler_environment(cargo, rustc, cargo_home, target, temporary):
    return {
        "PATH": str(cargo.parent) + ":" + str(rustc.parent) + ":/usr/bin:/bin",
        "CARGO_HOME": str(cargo_home),
        "RUSTC": str(rustc),
        "RUSTFMT": str(rustc.parent / "rustfmt"),
        "CARGO_TARGET_DIR": str(target),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_TERM_COLOR": "never",
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": str(os.cpu_count() or 1),
        "RUSTFLAGS": "-Dwarnings",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(temporary),
    }


def _write(path, raw):
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)


def project_fixture(framework, parent, destination):
    source = "connector_native_tests/fixtures/common_headers/"
    original = {
        name: read_contained(framework, source + name, maximum=16384)
        for name in FIXTURE_FILES
    }
    core = discover(parent).manifest.parent / "modsecurity-core"
    read_contained(
        parent, core.relative_to(parent).as_posix() + "/Cargo.toml", maximum=1024 * 1024
    )
    token = '"../../../../../modsecurity-core"'
    manifest = original["Cargo.toml"].decode("utf-8")
    require(manifest.count(token) == 1, "closed fixture Core path slot differs")
    document = tomllib.loads(manifest)
    require(
        document["package"]["build"] is False
        and document["package"]["autobins"] is False
        and document["workspace"] == {}
        and document["dependencies"]
        == {"modsecurity-core": {"path": "../../../../../modsecurity-core"}},
        "closed Common fixture manifest differs",
    )
    projected = dict(
        original,
        **{
            "Cargo.toml": manifest.replace(
                token, json.dumps(str(core), ensure_ascii=False)
            ).encode("utf-8")
        },
    )
    destination.mkdir(mode=0o700)
    (destination / "src").mkdir(mode=0o700)
    for name in FIXTURE_FILES:
        _write(destination / name, projected[name])
    graph = fixture_graph(destination / "Cargo.lock", discover(parent).lockfile)
    return {
        "source": {
            name: hashlib.sha256(raw).hexdigest() for name, raw in original.items()
        },
        "projected": {
            name: hashlib.sha256(raw).hexdigest() for name, raw in projected.items()
        },
        "core_path": str(core),
        "only_core_path_changed": True,
        "graph": graph,
    }


def _directory(path):
    require(
        path.is_absolute() and path.resolve(strict=True) == path,
        "physical absolute directory required",
    )
    info = path.stat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid in (0, os.geteuid())
        and not info.st_mode & 0o022,
        "protected owned directory required",
    )
    return path


def verify_cargo_configuration(cargo_home, parent):
    _directory(cargo_home)
    directories = (cargo_home, *(root / ".cargo" for root in (parent, *parent.parents)))
    for directory in directories:
        require(not directory.is_symlink(), "unadmitted Cargo configuration directory")
        for name in ("config", "config.toml"):
            require(
                not os.path.lexists(directory / name), "unadmitted Cargo configuration"
            )


def _tool_inputs(args, parent):
    require(
        re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.rust_version) is not None
        and re.fullmatch(r"[a-z0-9_]+(?:-[a-z0-9_]+){2,3}", args.rust_host) is not None,
        "expected native compiler release and host required",
    )
    require(
        args.cargo.parent == args.rustc.parent,
        "one physical Cargo/Rust toolchain required",
    )
    verify_cargo_configuration(args.cargo_home, parent)
    records = {name: tool(args.cargo.parent / name) for name in TOOL_FILES}
    require(
        records["cargo"]["path"] == str(args.cargo)
        and records["rustc"]["path"] == str(args.rustc),
        "selected physical tools differ",
    )
    return records


def _version(raw, executable, version, host):
    require(len(raw) <= MAX_OUTPUT, "compiler version output exceeds bound")
    lines = raw.decode("utf-8").splitlines()
    require(
        lines
        and lines[0].startswith(executable + " " + version + " ")
        and lines.count("release: " + version) == 1
        and lines.count("host: " + host) == 1,
        "actual compiler release or host differs",
    )
    return {
        "release": version,
        "host": host,
        "stdout_sha256": hashlib.sha256(raw).hexdigest(),
    }


class Lane(NativeLane):
    """Use captured admission/context and Common-only Linux process supervision."""

    def __init__(self, args, *, context, product_admission):
        product_admission.recheck()
        require(
            context == product_admission.contract.context,
            "admitted Common context differs",
        )
        require(context.profile == PROFILE, "rust-common lane profile required")
        binding = product_admission.receipt_binding()
        require(
            binding["product_contract_id"] == PRODUCT_CONTRACT,
            "admitted Rust product contract required",
        )
        records = _tool_inputs(args, context.connector)
        output = native_common.active.validate_output_root(
            context.connector, context.output
        )
        self.context, self.args, self.product_admission = (
            context,
            args,
            product_admission,
        )
        self.configuration_roots = (args.cargo_home, context.connector)
        self.directory = Path(tempfile.mkdtemp(prefix="common-rust-", dir=output))
        (self.directory / "logs").mkdir(mode=0o700)
        self.binding = native_common._binding(context)
        self.stop_signal, self.process, self.worker_root = signal.SIGTERM, None, None
        self.inputs = ()
        self.tools = records
        self.binary = None
        self.deadline = time.monotonic() + 600
        self.receipt = {
            "schema_version": 1,
            "profile": PROFILE,
            "source_binding": self.binding,
            "product_admission": binding,
            "status": "NOT_RUN",
            "checks": [],
            "stages": [],
            "cleanup": {},
            "artifacts": dict(records),
            "native_waf_transactions": 0,
            "native_waf_events": 0,
        }
        self.target, self.fixture = (
            self.directory / "target",
            self.directory / "fixture",
        )
        self.target.mkdir(mode=0o700)
        temporary = self.directory / "tmp"
        temporary.mkdir(mode=0o700)
        self.environment = compiler_environment(
            args.cargo, args.rustc, args.cargo_home, self.target, temporary
        )

    def bindings(self):
        self.product_admission.recheck()
        verify_cargo_configuration(*self.configuration_roots)
        super().bindings()
        verify_inputs(self.inputs)
        for name, expected in self.tools.items():
            require(
                tool(Path(expected["path"])) == expected, "Common tool changed: " + name
            )
        if self.binary is not None:
            require(
                tool(self.binary) == self.receipt["artifacts"]["fixture"],
                "Common compiled artifact changed",
            )

    def stage(self, name, command, timeout=60):
        self.bindings()
        require(
            re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name) is not None,
            "closed Common stage label required",
        )
        entry = {
            "name": name,
            "argv": command,
            "exit_code": None,
            "process_group_gone": False,
        }
        self.receipt["stages"].append(entry)
        remaining = min(timeout, self.deadline - time.monotonic())
        with (
            rust_invoke._open_log(self.directory / (name + ".stdout")) as out,
            rust_invoke._open_log(self.directory / (name + ".stderr")) as err,
        ):
            try:
                code = common_stage.run_stage(
                    command,
                    self.environment,
                    out,
                    err,
                    timeout=remaining,
                    observation=entry,
                )
            except common_stage.StageSupervisionError as error:
                raise NativeLaneError(str(error)) from error
        self.bindings()
        require(code == 0, name + " exited nonzero")
        return code

    def prepare(self):
        reference_cases(self.context.tests)
        sources = [("connector_native_tests/common_rust.py"), REFERENCE]
        sources += [
            "connector_native_tests/fixtures/common_headers/" + name
            for name in FIXTURE_FILES
        ]
        self.inputs = tuple(
            (
                self.context.tests,
                name,
                hashlib.sha256(read_contained(self.context.tests, name)).hexdigest(),
            )
            for name in sources
        )
        lock = discover(self.context.connector).lockfile
        self.inputs += (
            (
                self.context.connector,
                lock.relative_to(self.context.connector).as_posix(),
                hashlib.sha256(read_contained(lock.parent, lock.name)).hexdigest(),
            ),
        )
        self.receipt["fixture_projection"] = project_fixture(
            self.context.tests, self.context.connector, self.fixture
        )
        self.inputs += tuple(
            (self.fixture, name, digest(self.fixture / name)) for name in FIXTURE_FILES
        )
        for name in ("rustc", "cargo"):
            self.stage(
                name + "-version",
                [str(getattr(self.args, name)), "--version", "--verbose"],
            )
            raw = read_contained(
                self.directory, name + "-version.stdout", maximum=MAX_OUTPUT
            )
            self.receipt.setdefault("tool_versions", {})[name] = _version(
                raw, name, self.args.rust_version, self.args.rust_host
            )
        manifest = str(self.fixture / "Cargo.toml")
        cargo = str(self.args.cargo)
        self.stage(
            "fixture-format",
            [cargo, "fmt", "--manifest-path", manifest, "--", "--check"],
        )
        self.stage(
            "fixture-clippy",
            [
                cargo,
                "clippy",
                "--offline",
                "--locked",
                "--manifest-path",
                manifest,
                "--all-targets",
                "--",
                "-Dwarnings",
            ],
            timeout=300,
        )
        self.stage(
            "fixture-build",
            [cargo, "build", "--offline", "--locked", "--manifest-path", manifest],
            timeout=300,
        )
        self.binary = self.target / "debug/common-header-case-fixture"
        self.receipt["artifacts"]["fixture"] = tool(self.binary)
        self.bindings()


def run_case(lane, scenario):
    require(
        type(scenario) is str and scenario in {row[0] for row in CASES},
        "unknown closed Common scenario",
    )
    case = select_case(scenario, lane.context.tests)
    lane.bindings()
    name = "case-" + scenario
    require(
        lane.stage(name, [str(lane.binary), scenario], timeout=30) == 0,
        "Common fixture did not exit zero",
    )
    raw = read_contained(lane.directory, name + ".stdout", maximum=MAX_OUTPUT)
    diagnostic = read_contained(lane.directory, name + ".stderr", maximum=MAX_OUTPUT)
    require(not diagnostic, "Common fixture emitted an unexpected diagnostic")
    observed = parse_output(raw, case)
    lane.bindings()
    record = {
        "case_id": case["case_id"],
        "execution_id": case["execution_id"],
        "scenario": scenario,
        "status": "PASS",
        "observed": observed,
        "raw_stdout": raw.decode("utf-8"),
        "stdout_path": str(lane.directory / (name + ".stdout")),
        "stdout_sha256": hashlib.sha256(raw).hexdigest(),
        "stderr_sha256": hashlib.sha256(diagnostic).hexdigest(),
    }
    lane.receipt["checks"].append(record)
    return record


def _revision(value):
    if re.fullmatch("[0-9a-f]{40}", value) is None:
        raise argparse.ArgumentTypeError(
            "explicit full lowercase development Framework revision required"
        )
    return value


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=[row[0] for row in CASES], required=True)
    for name in ("cargo", "rustc", "cargo-home"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--rust-version", required=True)
    parser.add_argument("--rust-host", required=True)
    parser.add_argument("--development-framework-revision", type=_revision)
    return parser


def _admit(args):
    context = ConnectorContext.from_environment()
    inventory = native_common.active.load_product_inventory(
        context,
        expected_product_contract_id=PRODUCT_CONTRACT,
        development_framework_revision=args.development_framework_revision,
    )
    inventory.product_admission.recheck()
    case = select_case(args.scenario, context.tests)
    selected = [
        row
        for row in inventory.executions
        if row["selector"] == {"kind": "rust-common", "scenario": args.scenario}
    ]
    require(
        len(selected) == 1
        and selected[0]["id"] == case["execution_id"]
        and [row["id"] for row in selected[0]["cases"]] == [case["case_id"]],
        "admitted Common case/selector binding differs",
    )
    return context, inventory.product_admission, case


def _failure(lane, error):
    if lane is not None:
        lane.receipt.update(
            status="FAIL",
            reason=type(error).__name__,
            diagnostic_detail=str(error)[:512],
        )
    else:
        print("COMMON_RUST_REJECTED: " + str(error)[:512], file=sys.stderr)


def _completed_case(lane):
    checks = lane.receipt["checks"]
    identifiers = lane.receipt.get("case_ids", [])
    require(
        lane.receipt["status"] == "PASS" and len(checks) == 1 and len(identifiers) == 1,
        "exactly one executed Common case required",
    )
    check = checks[0]
    require(
        check["status"] == "PASS" and check["case_id"] == identifiers[0],
        "completed Common case identity differs",
    )
    expected = select_case(check["scenario"], lane.context.tests)
    observed = parse_output(check["raw_stdout"].encode("utf-8"), expected)
    require(
        observed == check["observed"]
        and check["execution_id"] == expected["execution_id"],
        "completed Common result differs",
    )


def _finish(lane, code):
    try:
        lane.cleanup()
        lane.bindings()
        if not code:
            _completed_case(lane)
        require(
            lane.receipt["product_admission"]
            == lane.product_admission.receipt_binding(),
            "Common product admission differs from captured receipt",
        )
        stages = lane.receipt.get("stages", [])
        require(
            all(stage.get("process_group_gone") is True for stage in stages),
            "Common stage group cleanup is not proven",
        )
        lane.receipt["cleanup"]["stage_supervision_completed"] = bool(stages)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        code = 1
        _failure(lane, error)
    lane.receipt["exit_code"] = code
    path = lane.directory / "summary.json"
    rust_invoke._write_json(path, lane.receipt)
    if not code:
        raw = read_contained(lane.directory, path.name, maximum=1024 * 1024)
        notice = {
            "schema_version": 1,
            "product_contract_id": lane.receipt["product_admission"][
                "product_contract_id"
            ],
            "case_id": lane.receipt["case_ids"][0],
            "status": "passed",
            "native_waf_transactions": 0,
            "receipt_path": str(path),
            "receipt_sha256": hashlib.sha256(raw).hexdigest(),
        }
        print(json.dumps(notice, sort_keys=True))
    return code


def _alarm(_signal, _frame):
    raise subprocess.TimeoutExpired("Common Rust lane", 600)


def main(argv=None, *, lane_factory=Lane):
    args = _parser().parse_args(argv)
    lane, code = None, 1
    previous = signal.signal(
        signal.SIGTERM, native_common.active._termination_requested
    )
    previous_alarm = signal.signal(signal.SIGALRM, _alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    try:
        context, admission, case = _admit(args)
        lane = lane_factory(args, context=context, product_admission=admission)
        lane.prepare()
        run_case(lane, args.scenario)
        lane.receipt.update(status="PASS", case_ids=[case["case_id"]])
        code = 0
    except subprocess.TimeoutExpired as error:
        code = 124
        _failure(lane, error)
    except (KeyboardInterrupt, SystemExit) as error:
        code = (
            max(1, int(error.code))
            if isinstance(error, SystemExit) and isinstance(error.code, int)
            else 130
        )
        _failure(lane, error)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        _failure(lane, error)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            if lane is not None:
                code = _finish(lane, code)
        finally:
            signal.signal(signal.SIGTERM, previous)
            signal.signal(signal.SIGALRM, previous_alarm)
            if previous_timer[0]:
                signal.setitimer(
                    signal.ITIMER_REAL,
                    max(0.001, previous_timer[0] - (time.monotonic() - started)),
                    previous_timer[1],
                )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
