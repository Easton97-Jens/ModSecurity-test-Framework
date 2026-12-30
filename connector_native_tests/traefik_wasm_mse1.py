"""Explicit real Traefik/WASI to native MSE1 buffered handoff/action lane.

This mode is separate from the SDK API investigation. Native connection/BEGIN
cardinality is a source-plus-run inference, not a syscall observation. No
COMMIT is inferred. Optional actions separate the native host report from the
actual client status, Location, body and backend-dispatch observation.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import tomllib

from connector_native_tests import catalog_cases, native_common
from connector_native_tests import traefik_wasm as sdk
from connector_native_tests.native_common import NativeLane, NativeLaneError
from modsecurity_test_framework.event_integrity import event_integrity_hash

PROFILE = "traefik-wasm-mse1-handoff"
EVIDENCE_KIND = "real_wasm_mse1_native_handoff"
ORIGINAL_CASE = (
    "tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml"
)
GUEST_PATH = "modsecurity-connectors/traefik/wasm-mse1-handoff"
GUEST_FILES = (
    "Cargo.lock",
    "Cargo.toml",
    *(
        f"src/{name}.rs"
        for name in (
            "budget",
            "config",
            "context",
            "guest",
            "lib",
            "main",
            "metadata",
            "session",
            "tests",
            "transport",
        )
    ),
)
PHASES = (
    "request_headers",
    "request_body",
    "response_headers",
    "response_body",
    "logging",
)
require = sdk.require
digest = sdk.digest
private_text = sdk.private_text
private_json = sdk.private_json


def validate_selection(args):
    require(
        os.environ.get("ON_DEMAND_TESTS") == "1",
        "MSE1 host lane requires explicit ON_DEMAND_TESTS=1",
    )
    require(args.traefik_version == "3.8.3", "this lane selects actual Traefik3.8.3")
    require(
        re.fullmatch(r"[0-9a-f]{64}", args.traefik_sha256) is not None,
        "an exact selected Traefik artifact digest is required",
    )


def guest_inputs(root):
    paths = {
        path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()
    }
    require(paths == set(GUEST_FILES), "published Guest source closure differs")
    return {name: native_common._artifact(root / name) for name in GUEST_FILES}


def marker_rules():
    """Independent functional marker; never amend an original catalogue rule."""
    return """SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecAction "id:992510,phase:1,pass,nolog,setvar:tx.wasm_mse1_owner=47"
SecRule &TX:wasm_mse1_owner "@eq 0" "id:992513,phase:3,deny,status:403"
SecRule TX:wasm_mse1_owner "!@eq 47" "id:992514,phase:3,deny,status:403"
SecRule &TX:wasm_mse1_owner "@eq 0" "id:992515,phase:4,deny,status:403"
SecRule TX:wasm_mse1_owner "!@eq 47" "id:992516,phase:4,deny,status:403"
"""


def validate_native(rows, run_id):
    """Keep the original traefik-<seq> ID and exact shared Common projection."""
    require(len(rows) == 5, "Allow requires four native phases and one cleanup")
    identity = rows[0].get("transaction_id")
    require(
        isinstance(identity, str) and re.fullmatch(r"traefik-[1-9][0-9]*", identity),
        "native transaction ID differs from the original service contract",
    )
    previous = 0
    for index, (row, phase) in enumerate(zip(rows, PHASES), 1):
        require(
            row.get("run_id") == run_id
            and row.get("connector") == "traefik"
            and row.get("integration_mode") == "native-traefik-middleware"
            and row.get("transaction_id") == identity
            and row.get("phase") == phase
            and row.get("status") == "ok",
            "native provenance, owner or phase differs",
        )
        counters = [
            row.get(key) for key in ("sequence", "previous_event_hash", "event_hash")
        ]
        require(
            all(type(value) is int and 0 <= value < 2**64 for value in counters)
            and counters[0] == index
            and counters[1] == previous
            and counters[2] != 0,
            "native integrity sequence differs",
        )
        try:
            expected = event_integrity_hash(row, previous)
        except (RuntimeError, ValueError, TypeError, KeyError) as error:
            raise NativeLaneError("invalid existing Common event projection") from error
        require(expected == counters[2], "native Common integrity hash differs")
        require(
            row.get("event")
            == ("transaction_cleanup" if index == 5 else "phase_complete"),
            "Allow native event kind differs",
        )
        previous = counters[2]
    require(
        rows[-1].get("cleanup_reason") == "normal" and rows[-1].get("eos_seen") is True,
        "original native transaction lacks normal terminal cleanup",
    )
    return {
        "transaction_id": identity,
        "transactions": 1,
        "normal_cleanup": 1,
        "events": len(rows),
        "phases": list(PHASES),
        "common_hash_projection": "unchanged",
    }


def settle_case(result):
    clean = {"exit_code": 0, "forced": False, "group_gone": True}
    inference = {
        "kind": "source_plus_run",
        "native_connection_quota": 1,
        "successful_connections": 1,
        "begin_count": 1,
    }
    action = result.get("action_case")
    action_valid = (
        isinstance(action, dict)
        and set(action) == {"phase", "action", "status", "rule_id"}
        and (
            action["phase"] in (1, 2, 3, 4)
            and action["action"] in {"deny", "redirect"}
            and type(action["status"]) is int
            and isinstance(action["rule_id"], str)
            and bool(action["rule_id"])
            and (
                (action["action"] == "deny" and 400 <= action["status"] <= 599)
                or (action["action"] == "redirect" and 300 <= action["status"] <= 399)
            )
        )
    )
    action_passed = action_valid and (
        result.get("functional_expectations_pass") is True
        and result.get("native", {}).get("host_outcome_report") == action
        and result.get("client", {}).get("location") == result.get("expected_location")
    )
    passed = (
        result.get("status") == "OBSERVATIONS_PASS"
        and result.get("evidence_kind") == EVIDENCE_KIND
        and result.get("cleanup_host") == clean
        and result.get("cleanup_engine") == clean
        and result.get("fixture_threads_gone") is True
        and result.get("socket_removed") is True
        and result.get("errors") == []
        and (
            action_passed
            if action is not None
            else result.get("original_expectations_pass") is True
        )
        and result.get("engine_live_maps_verified") is True
        and result.get("host_native_free") is True
        and result.get("native", {}).get("transactions") == 1
        and result.get("native", {}).get("normal_cleanup") == 1
        and result.get("client", {}).get("status")
        == (action["status"] if action_valid else 200)
        and result.get("client", {}).get("framing_complete") is True
        and all(
            result.get("source_run_inference", {}).get(key) == value
            for key, value in inference.items()
        )
        and result.get("physical_action_proven", False) is (action is not None)
    )
    result["status"] = "PASS" if passed else "FAIL"


def physical_directory(path, *, private=False):
    require(
        path.is_absolute()
        and ".." not in path.parts
        and path.resolve(strict=True) == path,
        "directory must be an explicit physical absolute path",
    )
    observed = path.lstat()
    require(
        stat.S_ISDIR(observed.st_mode)
        and observed.st_uid == os.geteuid()
        and not observed.st_mode & 0o022,
        "directory owner or write permissions differ",
    )
    if private:
        require(
            stat.S_IMODE(observed.st_mode) == 0o700, "runtime directory must be0700"
        )
    return path


def spawn(command, directory, environment, prefix):
    with (
        (directory / f"{prefix}.stdout").open("xb") as out,
        (directory / f"{prefix}.stderr").open("xb") as err,
    ):
        os.fchmod(out.fileno(), 0o600)
        os.fchmod(err.fileno(), 0o600)
        return subprocess.Popen(
            command,
            cwd=directory,
            env=environment,
            stdout=out,
            stderr=err,
            start_new_session=True,
            umask=0o022,
        )


def finish_process(process, *, natural=False):
    if process is None:
        return {"exit_code": None, "forced": False, "group_gone": True}
    forced = False
    try:
        if not natural and process.poll() is None:
            process.send_signal(signal.SIGTERM)
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        forced = True
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)
    gone = not native_common.active._process_group_exists(process.pid)
    if not gone:
        forced = True
        native_common.active._terminate_process_group(process)
        gone = not native_common.active._process_group_exists(process.pid)
    return {"exit_code": process.returncode, "forced": forced, "group_gone": gone}


class Lane(NativeLane):
    def __init__(self, args):
        validate_selection(args)
        super().__init__(
            args,
            profile=PROFILE,
            prefix="traefik-wasm-mse1-",
            stop_signal=signal.SIGTERM,
        )
        self.guest_root = self.context.connector / GUEST_PATH
        self.guest_sources = guest_inputs(self.guest_root)
        self.parent_lock = digest(self.context.connector / "Cargo.lock")
        self.selected = catalog_cases.load_cases(
            [Path(ORIGINAL_CASE)], self.context.tests
        )[0]
        from connector_native_tests.traefik_wasm_mse1_fixture import action_cases

        self.actions = action_cases(self.context.tests) if args.actions else ()
        self.preamble = self.context.tests / "tests/rules/no-crs-baseline.conf"
        self.preamble_source = native_common._artifact(self.preamble)
        self.assertion_sources = {
            str(path): digest(path)
            for directory in ("tests/runners", "tests/normalizers")
            for path in (self.context.tests / directory).rglob("*.py")
        }
        self.socket_root = physical_directory(args.socket_parent, private=True)
        require(
            len(os.fsencode(str(self.socket_root / "s"))) < 108,
            "explicit private socket path is too long",
        )
        self.target_root = physical_directory(args.target_root, private=True)
        require(
            not any(self.target_root.iterdir()),
            "each compiler requires a fresh empty own target root",
        )
        self.toolchain = physical_directory(args.toolchain_root)
        self.cargo_home = physical_directory(args.cargo_home)
        self.sdk_prefix = physical_directory(args.sdk_prefix)
        self.receipt.update(
            evidence_kind=EVIDENCE_KIND,
            cases=[],
            runtime_inputs={},
            guest_sources=self.guest_sources,
            original_case=self.selected.binding(),
            assertion_sources=self.assertion_sources,
            physical_action_proven=False,
            full_profile_acceptance=False,
            selected_actions=[
                {
                    **case.expectation(),
                    "name": case.name,
                    "location": case.location,
                    "original": case.original.binding() if case.original else None,
                }
                for case in self.actions
            ],
            rules_preamble=self.preamble_source,
            native_connection_proof_kind="source_plus_run",
        )
        for name in ("cargo", "rustc", "rustdoc"):
            self.receipt["artifacts"][name] = native_common._artifact(
                self.toolchain / name
            )
        host = native_common._artifact(args.traefik_binary)
        require(
            host["sha256"] == args.traefik_sha256, "selected Traefik ELF digest differs"
        )
        with args.traefik_binary.open("rb") as source:
            require(source.read(4) == b"\x7fELF", "selected Traefik is not ELF")
        self.receipt["artifacts"]["traefik"] = host
        header = self.sdk_prefix / "include/modsecurity/modsecurity.h"
        require(
            "#define MODSECURITY_VERSION_NUM 30190100" in header.read_text(),
            "selected native SDK is not3.0.19",
        )
        self.receipt["artifacts"]["sdk_header"] = native_common._artifact(header)
        self.receipt["artifacts"]["libmodsecurity"] = native_common._artifact(
            (self.sdk_prefix / "lib/libmodsecurity.so").resolve(strict=True)
        )
        self.environment.update(
            CARGO_HOME=str(self.cargo_home),
            CARGO_NET_OFFLINE="true",
            CARGO_INCREMENTAL="0",
            CARGO_BUILD_JOBS=str(os.cpu_count()),
            RUSTC=str(self.toolchain / "rustc"),
            RUSTDOC=str(self.toolchain / "rustdoc"),
            RUSTFLAGS="-Dwarnings",
            PATH=str(self.toolchain) + ":/usr/bin:/bin",
            MODSECURITY_INCLUDE_DIR=str(self.sdk_prefix / "include"),
            MODSECURITY_LIB_DIR=str(self.sdk_prefix / "lib"),
        )

    def bindings(self):
        super().bindings()
        if not hasattr(self, "guest_sources"):
            return
        require(
            guest_inputs(self.guest_root) == self.guest_sources,
            "published Guest source changed",
        )
        require(
            digest(self.context.connector / "Cargo.lock") == self.parent_lock,
            "Parent lock changed",
        )
        self.selected.verify_unchanged()
        require(
            native_common._artifact(self.preamble) == self.preamble_source,
            "canonical action rules preamble changed",
        )
        for case in self.actions:
            if case.original is not None:
                case.original.verify_unchanged()
        for name, value in self.assertion_sources.items():
            require(digest(Path(name)) == value, "original assertion source changed")
        for value in self.receipt["artifacts"].values():
            require(
                native_common._artifact(Path(value["path"])) == value,
                "selected artifact changed",
            )
        for name, value in self.receipt["runtime_inputs"].items():
            require(digest(Path(name)) == value, "materialized runtime input changed")

    def record_input(self, path):
        self.receipt["runtime_inputs"][str(path)] = digest(path)

    def build(self):
        cargo = str(self.toolchain / "cargo")
        self.stage(
            "compiler",
            [str(self.toolchain / "rustc"), "--version", "--verbose"],
            timeout=10,
        )
        compiler = (self.directory / "compiler.stdout").read_text()
        require(
            re.search(
                r"^release: " + re.escape(self.args.compiler_version) + r"$",
                compiler,
                re.M,
            ),
            "actual physical Rust compiler differs",
        )
        self.receipt["actual_compiler"] = compiler
        self.stage(
            "wasi-stdlib",
            [
                str(self.toolchain / "rustc"),
                "--target",
                "wasm32-wasip1",
                "--print",
                "target-libdir",
            ],
            timeout=10,
        )
        stdlib = Path((self.directory / "wasi-stdlib.stdout").read_text().strip())
        require(stdlib.is_dir(), "preinstalled WASI standard library is absent")
        self.receipt["wasi_stdlib"] = {
            str(path): digest(path) for path in stdlib.glob("*.rlib")
        }
        require(
            self.receipt["wasi_stdlib"], "WASI standard-library artifacts are absent"
        )
        self.environment["CARGO_TARGET_DIR"] = str(self.target_root / "native")
        self.stage(
            "engine-build",
            [
                cargo,
                "build",
                "--locked",
                "--offline",
                "--manifest-path",
                str(self.context.connector / "Cargo.toml"),
                "-p",
                "modsecurity-connector-traefik",
                "--bin",
                "traefik_engine_service",
                "--message-format=json",
            ],
            timeout=300,
        )
        self.engine = self.built_artifact(
            "engine-build", "traefik_engine_service", wasm=False
        )
        self.receipt["artifacts"]["module"] = native_common._artifact(self.engine)
        self.environment["CARGO_TARGET_DIR"] = str(self.target_root / "wasm")
        manifest = str(self.guest_root / "Cargo.toml")
        self.stage(
            "guest-metadata",
            [
                cargo,
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
                "--filter-platform",
                "wasm32-wasip1",
                "--manifest-path",
                manifest,
            ],
            timeout=30,
        )
        metadata = json.loads((self.directory / "guest-metadata.stdout").read_text())
        packages = [
            item for item in metadata["packages"] if item["name"] == "http-wasm-guest"
        ]
        require(
            len(packages) == 1
            and packages[0]["version"] == "1.2.0"
            and packages[0]["source"]
            == "registry+https://github.com/rust-lang/crates.io-index",
            "actual Guest SDK binding differs",
        )
        locked = tomllib.loads((self.guest_root / "Cargo.lock").read_text())["package"]
        sdk_lock = [item for item in locked if item["name"] == "http-wasm-guest"]
        require(
            len(sdk_lock) == 1
            and sdk_lock[0]["version"] == packages[0]["version"]
            and sdk_lock[0]["source"] == packages[0]["source"]
            and sdk_lock[0]["checksum"]
            == "12b3699eceda2bc9a34ecf1682aee225032f3a3d53dea5db59bc6843c56a6e53",
            "locked Guest SDK release differs",
        )
        self.receipt["guest_sdk"] = {
            key: sdk_lock[0][key] for key in ("name", "version", "source", "checksum")
        }
        self.stage(
            "guest-build",
            [
                cargo,
                "build",
                "--locked",
                "--offline",
                "--target",
                "wasm32-wasip1",
                "--manifest-path",
                manifest,
                "--message-format=json",
            ],
            timeout=300,
        )
        self.guest = self.built_artifact(
            "guest-build", "modsecurity-traefik-wasm-mse1", wasm=True
        )
        require(
            self.guest.read_bytes()[:8] == b"\0asm\x01\0\0\0",
            "selected Guest is not a WASI module",
        )
        self.receipt["artifacts"]["guest"] = native_common._artifact(self.guest)
        self.stage(
            "traefik-version", [str(self.args.traefik_binary), "version"], timeout=10
        )
        version = (self.directory / "traefik-version.stdout").read_text()
        require(
            re.search(r"^Version:\s*3\.8\.3\s*$", version, re.M),
            "actual host version differs",
        )
        self.receipt["actual_traefik_version"] = version

    def built_artifact(self, stage, name, *, wasm):
        found = []
        for line in (self.directory / f"{stage}.stdout").read_text().splitlines():
            value = json.loads(line)
            if (
                value.get("reason") == "compiler-artifact"
                and value["target"]["name"] == name
            ):
                if wasm:
                    found.extend(
                        path for path in value["filenames"] if path.endswith(".wasm")
                    )
                if not wasm and value.get("executable"):
                    found.append(value["executable"])
        require(
            len(found) == 1,
            "selected Cargo producer did not emit exactly one declared artifact",
        )
        path = Path(found[0])
        require(
            path.is_relative_to(self.target_root),
            "produced artifact escaped fresh own target",
        )
        return path

    def execute(self):
        from connector_native_tests.traefik_wasm_mse1_fixture import run_case

        self.build()
        for name, delay, marker in (
            ("original-allow", 0, False),
            ("original-allow-origin-gap", 0.75, False),
            ("native-state-marker", 0, True),
        ):
            run_case(self, name, delay, marker)
        for case in self.actions:
            run_case(self, case.name, 0, False, action=case)
        self.verify_final()
        self.receipt.update(
            status="PASS",
            native_transactions=3 + len(self.actions),
            normal_cleanups=3 + len(self.actions),
            http=3 + len(self.actions),
            physical_action_proven=bool(self.actions),
            scope="Buffered Allow plus explicitly selected precommit actions; streaming, late actions and all full profiles remain open.",
        )
        return 0

    def verify_final(self):
        self.bindings()
        require(
            len(self.receipt["cases"]) == 3 + len(self.actions)
            and all(item["status"] == "PASS" for item in self.receipt["cases"]),
            "selected separate functional observations are incomplete",
        )
        for path, value in self.receipt["wasi_stdlib"].items():
            require(digest(Path(path)) == value, "selected WASI stdlib changed")


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--actions",
        action="store_true",
        help="add eight bounded P1-P4 Deny/Redirect host cases",
    )
    for name in (
        "traefik-binary",
        "toolchain-root",
        "sdk-prefix",
        "cargo-home",
        "target-root",
        "socket-parent",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("traefik-sha256", "traefik-version", "compiler-version"):
        parser.add_argument("--" + name, required=True)
    return parser


def run_lane(args):
    previous_term = signal.signal(
        signal.SIGTERM, native_common.active._termination_requested
    )

    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("Traefik WASM MSE1 functional lane", 600)

    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started, lane, code = time.monotonic(), None, 2
    try:
        lane = Lane(args)
        code = lane.execute()
    except KeyboardInterrupt, SystemExit:
        code = 130
        if lane:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status="FAIL", reason="bounded_stage_timeout")
    except (
        ValueError,
        OSError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ) as error:
        code = 1
        if lane:
            lane.receipt.update(
                status="FAIL",
                reason=type(error).__name__,
                diagnostic_detail=str(error)[:512],
            )
        else:
            print("MSE1 lane admission failed: " + str(error)[:256], file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                lane.receipt.update(status="FAIL", final_check_error=str(error)[:512])
                code = 1
            lane.receipt["exit_code"] = code
            private_json(lane.directory / "summary.json", lane.receipt)
            print(
                f"Traefik WASM MSE1 lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}"
            )
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(
                signal.ITIMER_REAL,
                max(0.001, previous_timer[0] - (time.monotonic() - started)),
                previous_timer[1],
            )
    return code


def main(argv=None):
    parser = argument_parser()
    args = parser.parse_args(argv)
    try:
        validate_selection(args)
    except NativeLaneError as error:
        parser.error(str(error))
    return run_lane(args)


if __name__ == "__main__":
    raise SystemExit(main())
