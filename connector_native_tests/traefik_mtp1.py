"""On-demand actual Rust MTP1+HTTP+MRC1 peer component lane.

Default mode uses the bounded library fixture; --service runs the actual product
forwardAuth executable. Neither mode is a real Traefik-host qualification.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
import time

from connector_native_tests import rust_invoke
from connector_native_tests.native_common import NativeLane, NativeLaneError, _artifact, _loaded_artifacts, _private_file, _validate_events
from modsecurity_connector_ci.lib import active_test_inventory as active
from connector_native_tests.traefik_service_lifecycle import run_lifecycle, service_report

PROFILE = "traefik-rust-mtp1-peer"
SERVICE_PROFILE = "traefik-rust-forwardauth-service-peer"
MEMBERS = ("modsecurity-rs", "modsecurity-core", "modsecurity-connectors/native-engine", "modsecurity-connectors/traefik")
RUN_ID = "rust-mtp1-peer"
RULES = '''SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule &REQUEST_HEADERS:X-Msconnector-Trusted-Reservation "@gt 0" "id:992000,phase:1,deny,status:510"
SecRule REQUEST_HEADERS:X-Rust-Phase "@streq 1" "id:992001,phase:1,deny,status:403"
SecRule ARGS:marker "@streq rust-phase-2" "id:992002,phase:2,deny,status:403"
SecRule RESPONSE_BODY "@contains rust-phase-4" "id:992004,phase:4,deny,status:403"
'''


def locked_packages(source: dict, projected: dict) -> int:
    """Projection may add only its source-only fixture; no resolved upgrades."""
    def identity(package):
        return tuple(package.get(key) for key in ("name", "version", "source", "checksum"))
    allowed = {identity(package) for package in source["package"]}
    selected = {identity(package) for package in projected["package"] if package.get("source")}
    if not selected or not selected <= allowed:
        raise NativeLaneError("fixture resolved a package outside Parent Cargo.lock")
    return len(selected)


def verify_outcomes(groups: dict, owner: int) -> dict:
    """Additional case-specific checks after shared Common integrity validation."""
    phases = {
        "allow": ["request_headers", "request_body", "response_headers", "response_body", "logging"],
        "p1": ["request_headers", "logging"],
        "p2": ["request_headers", "request_body", "logging"],
        "p4": ["request_headers", "request_body", "response_headers", "response_body", "response_body", "logging"],
    }
    if type(owner) is not int or owner <= 0 or len(groups) != 4:
        raise NativeLaneError("peer owner/transaction count differs")
    for index, (case, expected_phases) in enumerate(phases.items(), 1):
        rows = groups.get(f"mtp-{owner}-{index}", [])
        if [row.get("phase") for row in rows] != expected_phases or any(
            row.get("transport_case_id") != case or row.get("connection_reused") is not False
            or not isinstance(row.get("connection_id"), str)
            or re.fullmatch(r"[0-9a-f]{64}", row["connection_id"]) is None for row in rows
        ):
            raise NativeLaneError("private provenance or native phase sequence differs")
        decisions = [row for row in rows if row.get("event") == "engine_decision"]
        expected_rule = {"p1": "992001", "p2": "992002", "p4": "992004"}.get(case)
        if expected_rule is None:
            if decisions:
                raise NativeLaneError("legitimate request received a rule intervention")
        elif len(decisions) != 1 or any(decisions[0].get(key) != value for key, value in
            {"rule_id": expected_rule, "action": "deny", "requested_action": "deny", "http_status": 403,
             "reason": "ModSecurity rule requested an intervention"}.items()):
            raise NativeLaneError("native rule/status/reason differs")
        if case == "p4":
            outcomes = [row for row in rows if row.get("event") == "phase4_intervention"]
            expected = {"rule_id": "992004", "requested_action": "deny", "actual_action": "log_only",
                        "visible_http_status": 200, "response_committed": True, "eos_seen": True,
                        "late_intervention_mode": "safe", "body_bytes_seen": 13, "body_bytes_inspected": 13}
            if len(outcomes) != 1 or any(outcomes[0].get(key) != value for key, value in expected.items()):
                raise NativeLaneError("observed Safe continuation is incomplete")
    return {"transactions": 4, "events": sum(map(len, groups.values())), "normal_cleanups": 4,
            "native_rules": ["992001", "992002", "992004"], "safe_continuation": True}

def verify_service_report(output: str) -> dict:
    """Require complete product CLI admission/frame/drain accounting."""
    observed = service_report(output)
    # Actual retained peer: allow has six operations, Safe-P4 adds OUTCOME.
    expected = dict(accepted=4, completed=4, failed=0, observers=2,
                    observer_frames=13, observer_errors=2, forced_shutdown=0)
    if observed != expected:
        raise NativeLaneError("product service admission/frame/drain counts differ")
    return observed


class Lane(NativeLane):
    def __init__(self, args):
        self.service_mode = bool(getattr(args, "service", False))
        super().__init__(args, profile=SERVICE_PROFILE if self.service_mode else PROFILE,
                         prefix="forwardauth-peer-" if self.service_mode else "mtp1-peer-", stop_signal=signal.SIGTERM)
        self.projections = {}

    def bindings(self):
        super().bindings()
        for path, digest in self.inputs.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("peer fixture input changed during invocation")

    def copy_input(self, source, destination):
        if source.is_symlink() or not stat.S_ISREG(source.lstat().st_mode):
            raise NativeLaneError("peer input must be a physical regular file")
        self.inputs[source] = rust_invoke._source_digest(source)
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        if rust_invoke._source_digest(destination) != self.inputs[source]:
            raise NativeLaneError("external projection differs from source")
        self.projections[destination] = self.inputs[source]

    def verify_projection(self):
        for path, digest in self.projections.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("materialized build input changed during invocation")

    def execute(self):
        fixtures = self.context.tests / "connector_native_tests/fixtures/traefik_mtp1"
        projection = self.directory / "workspace"
        members = [*MEMBERS, "mtp1-peer-fixture"]
        for member in [*MEMBERS, "modsecurity-connectors/build-support"]:
            for path in (self.context.connector / member).rglob("*"):
                if path.is_symlink():
                    raise NativeLaneError("Rust projection cannot follow source symlinks")
                if path.is_file():
                    self.copy_input(path, projection / path.relative_to(self.context.connector))
        self.copy_input(self.context.connector / "Cargo.toml", self.directory / "parent-Cargo.toml")
        self.copy_input(self.context.connector / "Cargo.lock", projection / "Cargo.lock")
        manifest = (self.directory / "parent-Cargo.toml").read_text()
        if not set(MEMBERS) <= set(tomllib.loads(manifest)["workspace"]["members"]):
            raise NativeLaneError("source workspace does not select required Rust libraries")
        manifest, count = re.subn(r"(?m)^members = \[.*?\]", "members = " + json.dumps(members), manifest, count=1, flags=re.S)
        if count != 1 or tomllib.loads(manifest)["workspace"]["members"] != members:
            raise NativeLaneError("source workspace shape is unsupported")
        _private_file(projection / "Cargo.toml", manifest)
        self.projections[projection / "Cargo.toml"] = rust_invoke._source_digest(projection / "Cargo.toml")
        self.copy_input(fixtures / "host.rs", projection / "mtp1-peer-fixture/src/main.rs")
        self.copy_input(fixtures / "client.rs", projection / "mtp1-peer-fixture/src/client.rs")
        self.copy_input(fixtures / "Cargo.toml", projection / "mtp1-peer-fixture/Cargo.toml")
        target = rust_invoke._cargo_target_dir(self.context) / "mtp1-peer"
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.environment.update(CARGO_TARGET_DIR=str(target))
        self.stage("rust-version", ["rustc", "--version", "--verbose"])
        target_name = "traefik_forwardauth_service" if self.service_mode else "mtp1-peer-fixture"
        selection = ["-p", "modsecurity-connector-traefik", "--bin", target_name] if self.service_mode else ["-p", target_name, "--bin", target_name]
        self.stage("build-peer", ["cargo", "build", "--manifest-path", str(projection / "Cargo.toml"),
                   *selection, "--offline", "--message-format=json"], 480)
        original_lock = tomllib.loads((self.context.connector / "Cargo.lock").read_text())
        self.receipt["resolved_packages_match_parent"] = locked_packages(original_lock, tomllib.loads((projection / "Cargo.lock").read_text()))
        self.projections[projection / "Cargo.lock"] = rust_invoke._source_digest(projection / "Cargo.lock")
        self.stage("locked-peer", ["cargo", "build", "--manifest-path", str(projection / "Cargo.toml"),
                   *selection, "--locked", "--offline", "--message-format=json"], 480)
        messages = [json.loads(line) for line in (self.directory / "locked-peer.stdout").read_text().splitlines() if line.startswith("{")]
        executables = {item["executable"] for item in messages if item.get("reason") == "compiler-artifact"
                       and item.get("target", {}).get("name") == target_name and item.get("executable")}
        if len(executables) != 1:
            raise NativeLaneError("Cargo must identify one actual peer executable")
        binary = self.directory / ("rust-service" if self.service_mode else "rust-peer")
        shutil.copyfile(executables.pop(), binary)
        binary.chmod(0o700)
        self.stage("build-client", ["cargo", "build", "--manifest-path", str(projection / "Cargo.toml"),
                   "-p", "mtp1-peer-fixture", "--bin", "mtp1-rust-client", "--locked", "--offline", "--message-format=json"], 480)
        client_messages = [json.loads(line) for line in (self.directory / "build-client.stdout").read_text().splitlines() if line.startswith("{")]
        client_executables = {item["executable"] for item in client_messages if item.get("reason") == "compiler-artifact"
                              and item.get("target", {}).get("name") == "mtp1-rust-client" and item.get("executable")}
        if len(client_executables) != 1:
            raise NativeLaneError("Cargo must identify one actual Rust client executable")
        peer = self.directory / "rust-client"
        shutil.copyfile(client_executables.pop(), peer)
        peer.chmod(0o700)
        self.stage("peer-loader", ["/usr/bin/ldd", str(binary)])
        library = Path(self.environment["MODSECURITY_LIB_DIR"]).resolve(strict=True)
        expected = {p.resolve(strict=True) for p in library.glob("libmodsecurity.so*") if p.is_file()}
        loaded = re.findall(r"^\s*libmodsecurity\.so(?:\.\d+)* => (.+?) \(", (self.directory / "peer-loader.stdout").read_text(), re.M)
        if len(expected) != 1 or len(loaded) != 1 or Path(loaded[0]).resolve(strict=True) not in expected:
            raise NativeLaneError("Cargo consumer did not select the explicit native SDK")
        self.receipt["artifacts"] = {"rust_peer": _artifact(binary), "rust_client": _artifact(peer), "libmodsecurity": _artifact(next(iter(expected)))}
        self.verify_projection()
        active.validate_output_root(self.context.connector, self.args.socket_parent)
        self.worker_root = Path(tempfile.mkdtemp(prefix="mtp1-", dir=self.args.socket_parent))
        self.worker_root.chmod(0o700)
        private = self.worker_root
        self.stage("preflight", [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                   "--execution-context-only", "--connector", "traefik", "--profile", self.context.profile,
                   "--runtime-root", str(private), "--output-dir", str(private / "preflight"),
                   "--uds-root", str(private), "--uds-path", str(private / "probe.sock")])
        _private_file(private / "rules.conf", RULES)
        _private_file(private / "runtime.conf", f"enabled=on\nrules_file={private}/rules.conf\nrequest_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode=safe\nevent_path={private}/events.jsonl\n")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        if self.service_mode:
            observed = self.run_service(binary, peer, private, port)
        else:
            self.stage("interop", [str(binary), str(private / "runtime.conf"), str(private), str(peer), f"127.0.0.1:{port}"], 30)
            observed = json.loads((self.directory / "interop.stdout").read_text())
        required = {"status": "PASS", "authorizations": 4, "companion_sessions": 2, "pending": 0,
                    "private_sessions": 0, "socket_paths_removed": True}
        if any(type(observed.get(key)) is not type(value) or observed.get(key) != value for key, value in required.items()):
            raise NativeLaneError("peer lifecycle receipt differs")
        owner = observed.get("owner_pid")
        rows = [json.loads(line) for line in (private / "events.jsonl").read_text().splitlines()]
        groups = _validate_events(rows, RUN_ID, {owner}, connector="traefik", integration_mode="forwardAuth" if self.service_mode else "http-forwardauth-service", id_prefix="mtp")
        self.receipt["event_evidence"] = verify_outcomes(groups, owner)
        if self.service_mode:
            run_lifecycle(self, binary)
        if Path(f"/proc/{owner}").exists() or any((private / name).exists() for name in ("mtp.sock", "mrc.sock", "probe.sock")):
            raise NativeLaneError("peer process or endpoint survived")
        for name in ("events.jsonl", "rust-peer.log"):
            self.copy_output(private / name, self.directory / name)
        self.receipt["input_sources"] = {str(path): digest for path, digest in self.inputs.items()}
        projection_record = self.directory / "projection-bindings.json"
        rust_invoke._write_json(projection_record, {str(path.relative_to(self.directory)): digest for path, digest in self.projections.items()})
        self.receipt["projection_bindings_sha256"] = rust_invoke._source_digest(projection_record)
        self.receipt.update(status="PASS", component_only=True, product_service=self.service_mode, peer=observed)
        return 0

    def run_service(self, binary, peer, private, port):
        configuration = private / "runtime.conf"
        self.stage("service-config", [str(binary), "--check-config", "--config", str(configuration)], 15)
        self.environment.update(MSCONNECTOR_TRAEFIK_FORWARDAUTH_COMPANION_SOCKET=str(private / "mrc.sock"),
                                MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET=str(private / "mtp.sock"))
        command = [str(binary), "--serve", "--config", str(configuration), "--listen", f"127.0.0.1:{port}",
                   "--max-requests", "4", "--max-connections", "4", "--connection-timeout-ms", "1000"]
        self.bindings()
        with rust_invoke._open_log(self.directory / "service.stdout") as out:
            with rust_invoke._open_log(self.directory / "service.stderr") as err:
                self.process = subprocess.Popen(command, cwd=self.directory, env=self.environment,
                                                stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
        ready = time.monotonic() + 8
        expected = f"connector=traefik integration_mode=forwardAuth listen=127.0.0.1:{port} status=ready"
        while expected not in (self.directory / "service.stdout").read_text().splitlines():
            if self.process.poll() is not None or time.monotonic() >= ready:
                raise NativeLaneError("product service did not reach readiness")
            time.sleep(0.01)
        owner = self.process.pid
        self.receipt["service_process"] = {"pid": owner, "argv": command}
        self.receipt["loaded_artifacts"] = _loaded_artifacts(owner, {
            "module": self.receipt["artifacts"]["rust_peer"],
            "libmodsecurity": self.receipt["artifacts"]["libmodsecurity"],
        })
        self.environment.update(MSC_MTP_SOCKET=str(private / "mtp.sock"), MSC_MRC_SOCKET=str(private / "mrc.sock"),
                                MSC_AUTH_ADDRESS=f"127.0.0.1:{port}", MSC_OWNER_PID=str(owner))
        self.stage("interop", [str(peer)], 30)
        self.process.wait(timeout=10)
        if self.process.returncode != 0:
            raise NativeLaneError("product service did not shut down successfully")
        controller = verify_service_report((self.directory / "service.stdout").read_text())
        self.receipt["controller"] = controller
        self.copy_output(self.directory / "interop.stdout", private / "rust-peer.log")
        return {"status": "PASS", "owner_pid": owner, "authorizations": controller["accepted"],
                "companion_sessions": controller["observers"], "pending": 0, "private_sessions": 0,
                "socket_paths_removed": not any((private / name).exists() for name in ("mtp.sock", "mrc.sock"))}

    @staticmethod
    def copy_output(source, destination):
        with source.open("rb") as incoming, rust_invoke._open_log(destination) as out:
            out.write(incoming.read().decode("utf-8"))

    def cleanup(self):
        # Preserve evidence on failures too, before removing the private socket
        # projection. Logs contain static fixture diagnostics, never capabilities.
        try:
            if self.worker_root is not None and self.worker_root.is_dir():
                for name in ("events.jsonl", "rust-peer.log", "runtime.conf", "rules.conf"):
                    source, destination = self.worker_root / name, self.directory / name
                    if source.is_file() and not destination.exists():
                        self.copy_output(source, destination)
        finally:
            try:
                if self.worker_root is not None and self.worker_root.is_dir():
                    for case in ("admission", "signal"):
                        for name in ("events.jsonl", "runtime.conf"):
                            source = self.worker_root / case / name
                            destination = self.directory / f"{case}.{name}"
                            if source.is_file() and not destination.exists():
                                self.copy_output(source, destination)
            finally:
                super().cleanup()

    def verify_final(self):
        self.bindings()
        self.verify_projection()
        for artifact in self.receipt.get("artifacts", {}).values():
            if _artifact(Path(artifact["path"])) != artifact:
                raise NativeLaneError("component artifact changed during invocation")
        if self.receipt.get("status") != "PASS" or self.worker_root is None or self.worker_root.exists():
            raise NativeLaneError("peer component cleanup/verification is incomplete")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket-parent", required=True, type=Path)
    parser.add_argument("--service", action="store_true", help="run the actual product forwardAuth executable")
    args = parser.parse_args(argv)
    previous = signal.signal(signal.SIGTERM, active._termination_requested)
    lane, code = None, 2
    try:
        lane = Lane(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit):
        code = 130
        if lane:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError) as error:
        code = 1
        if lane:
            lane.receipt.update(status="FAIL", reason=type(error).__name__)
    finally:
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError):
                lane.receipt.update(status="FAIL", cleanup_error=True)
                code = 1
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"MTP1 component lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
