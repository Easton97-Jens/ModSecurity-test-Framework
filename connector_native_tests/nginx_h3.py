"""Explicit native NGINX HTTP/3 lane with an isolated persistent QUIC client."""

from __future__ import annotations

import argparse
import base64
import grp
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

from connector_native_tests import native_common, nginx_h2, nginx_native, rust_invoke
from connector_native_tests.native_common import NativeLane, NativeLaneError
from connector_native_tests.nginx_h3_evidence import (
    select_artifacts,
    verify_host_and_native,
    verify_wire,
)
from modsecurity_test_framework.connector_context import ConnectorContext

PROFILE = "nginx-rust-native-h3"
BODY, DENIAL, P4_BODY = nginx_h2.BODY, nginx_h2.DENIAL, nginx_h2.P4_BODY
REDIRECT_LOCATION = b"https://redirect.invalid/keep%2Fbytes"
# Unmodified stock ngx_http_error_307_page + ngx_http_error_tail; the new
# redirect location alone selects server_tokens off and msie_refresh off.
REDIRECT_BODY = (
    b"<html>\r\n<head><title>307 Temporary Redirect</title></head>\r\n"
    b"<body>\r\n<center><h1>307 Temporary Redirect</h1></center>\r\n"
    b"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)
RULES = (
    nginx_native.RULES
    + """SecRule REQUEST_PROTOCOL "!@streq HTTP/3.0" "id:991006,phase:1,deny,status:501"
SecRule RESPONSE_HEADERS:X-Rust-P3-Redirect "@streq yes" "id:991007,phase:3,redirect:https://redirect.invalid/keep%2Fbytes,status:307"
"""
)


require, sha = nginx_h2.require, nginx_h2.sha
private_json = nginx_h2.private_json


def validate_args(args):
    require(
        os.environ.get("ON_DEMAND_TESTS") == "1", "explicit ON_DEMAND_TESTS=1 required"
    )
    require(
        re.fullmatch(r"[a-f0-9]{64}", args.build_review_sha256) is not None,
        "exact lowercase build-review digest required",
    )
    for value in (args.nginx_version, args.rust_version):
        require(
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value) is not None,
            "explicit host/compiler release required",
        )
    require(
        args.client_python.is_absolute()
        and args.client_python.is_file()
        and os.access(args.client_python, os.X_OK),
        "explicit installed client Python required",
    )


class Lane(nginx_h2.Lane):
    def __init__(self, args):
        validate_args(args)
        context = ConnectorContext.from_environment()
        selected = select_artifacts(args, context)
        native_common.active.validate_output_root(context.connector, args.worker_parent)
        self.helper = context.tests / "tests/runners/native_h3_probe.py"
        self.helper_sha = sha(self.helper)
        self.lock = (
            context.tests
            / "connector_suite/modsecurity_connector_ci/requirements/nginx-h3-client-linux-x86_64.txt"
        )
        self.lock_sha = sha(self.lock)
        self.connections, self.key = [], None
        NativeLane.__init__(
            self,
            args,
            profile=PROFILE,
            prefix="nginx-h3-native-",
            stop_signal=signal.SIGQUIT,
        )
        self.receipt.update(
            artifacts=selected["artifacts"],
            wire=[],
            client_observations=[],
            build_review={
                "path": str(args.build_review),
                "sha256": args.build_review_sha256,
                "nginx_version": args.nginx_version,
                "rust_version": args.rust_version,
            },
            source_inputs={
                str(self.helper): self.helper_sha,
                str(self.lock): self.lock_sha,
            },
        )
        self.inputs.update(
            {args.build_review: args.build_review_sha256, self.lock: self.lock_sha}
        )
        self.inputs.update(
            {Path(name): digest for name, digest in selected["runtime_inputs"].items()}
        )

    def bindings(self):
        NativeLane.bindings(self)
        require(
            sha(self.helper) == self.helper_sha and sha(self.lock) == self.lock_sha,
            "H3 helper/dependency lock changed",
        )
        for value in self.receipt["artifacts"].values():
            require(
                native_common._artifact(Path(value["path"])) == value,
                "qualified Native artifact changed",
            )

    def wire(self, name, groups):
        cases, plan = [], []
        for group in groups:
            batch = []
            for case in group:
                case = dict(
                    case, stream=len(cases) * 4, method=case.get("method", "GET")
                )
                cases.append(case)
                batch.append(
                    {
                        "name": case["name"],
                        "path": case["path"],
                        "method": case["method"],
                        "headers": list(case.get("headers", ())),
                        "split_body": case.get("split_body", False),
                        "body_base64": base64.b64encode(
                            case.get("request_body", b"")
                        ).decode(),
                    }
                )
            plan.append(batch)
        plan_path, output = (
            self.directory / (name + "-plan.json"),
            self.directory / (name + ".json"),
        )
        private_json(plan_path, plan)
        self.inputs[plan_path] = sha(plan_path)
        self.stage(
            "client-" + name,
            [
                str(self.args.client_python),
                "-I",
                "-B",
                str(self.helper),
                "--port",
                str(self.port),
                "--certificate",
                str(self.directory / "tls.crt"),
                "--plan",
                str(plan_path),
                "--output",
                str(output),
                "--alias",
                name,
            ],
            60,
        )
        wire = json.loads(output.read_text())
        require(
            wire.get("status") == "OBSERVATIONS_COMPLETE"
            and wire.get("client_identity") == self.receipt["client_identity"],
            "actual client identity/result differs",
        )
        observed = verify_wire(wire, cases)
        for row in observed:
            row["wire"] = name
        self.receipt["wire"].append({"path": str(output), "sha256": sha(output)})
        self.receipt["client_observations"].extend(observed)

    def execute(self):
        artifact = self.receipt["artifacts"]
        host, module = Path(artifact["nginx"]["path"]), Path(artifact["module"]["path"])
        self.stage("host-version", [str(host), "-V"], 10)
        version = (self.directory / "host-version.stdout").read_text() + (
            self.directory / "host-version.stderr"
        ).read_text()
        require(
            "nginx/" + self.args.nginx_version in version
            and "--with-http_v3_module" in version,
            "actual NGINX release differs",
        )
        self.stage(
            "module-producer", ["readelf", "--string-dump=.comment", str(module)], 10
        )
        require(
            "rustc version " + self.args.rust_version + " "
            in (self.directory / "module-producer.stdout").read_text(),
            "actual module compiler producer differs",
        )
        self.stage(
            "client-identity",
            [str(self.args.client_python), "-I", "-B", str(self.helper), "--identity"],
            10,
        )
        identity = json.loads((self.directory / "client-identity.stdout").read_text())
        pins = dict(re.findall(r"^([a-z0-9-]+)==([^\s]+)", self.lock.read_text(), re.M))
        require(
            identity.get("packages") == pins,
            "installed optional client packages differ from lock",
        )
        self.receipt["client_identity"] = identity
        worker, group = pwd.getpwnam("nobody"), grp.getgrnam("nogroup")
        require(
            worker.pw_uid == group.gr_gid == 65534, "selected worker identity differs"
        )
        self.worker_root = Path(
            tempfile.mkdtemp(prefix="nginx-h3-workers-", dir=self.args.worker_parent)
        )
        self.worker_root.chmod(0o755)
        docroot, state = self.worker_root / "www", self.worker_root / "state"
        docroot.mkdir(mode=0o755)
        docroot.chmod(0o755)
        state.mkdir(mode=0o700)
        os.chown(state, worker.pw_uid, group.gr_gid)
        spool = state / "spool"
        spool.mkdir(mode=0o700)
        os.chown(spool, worker.pw_uid, group.gr_gid)
        details = spool.stat()
        require(details.st_uid == worker.pw_uid and details.st_gid == group.gr_gid
                and details.st_mode & 0o777 == 0o700, "buffered spool ownership/mode differs")
        payloads = {
            name: BODY
            for name in (
                "allow",
                "buffered-allow",
                "p1",
                "p2",
                "p3",
                "p3-redirect",
                "unaffected",
                "disabled",
                "follow-up",
                "head",
                "body-file",
                "reload-allow",
                "reload-p1",
                "reload-follow-up",
                *(f"parallel-{index}" for index in range(4)),
            )
        }
        payloads.update(
            error=DENIAL, safe=P4_BODY, strict=P4_BODY, **{"default-off": P4_BODY}
        )
        for name, payload in payloads.items():
            path = docroot / name
            path.write_bytes(payload)
            path.chmod(0o444)
        self.key = self.directory / "tls.key"
        certificate = self.directory / "tls.crt"
        self.stage(
            "fixture-tls",
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
                str(self.key),
                "-out",
                str(certificate),
            ],
            15,
        )
        self.key.chmod(0o600)
        certificate.chmod(0o600)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            self.port = reservation.getsockname()[1]
            self.receipt["udp_port_preflight"] = {
                "family": socket.AF_INET,
                "type": socket.SOCK_DGRAM,
                "port": self.port,
                "bind_succeeded": True,
            }
        rules, config = self.directory / "rules.conf", self.directory / "nginx.conf"
        native_common._private_file(rules, RULES)
        quote = nginx_native._quote
        native_common._private_file(self.directory / "access.jsonl", "")
        native_common._private_file(
            config,
            f"""load_module {quote(module)};
daemon off; master_process on; user nobody nogroup; worker_processes 2;
pid {quote(self.directory / "nginx.pid")}; error_log {quote(self.directory / "error.log")} notice;
events {{ worker_connections 128; }}
http {{
 log_format native_h3 escape=json '{{"request_uri":"$request_uri","status":$status,"protocol":"$server_protocol","http3":"$http3","alpn":"$ssl_alpn_protocol","pid":$pid,"connection":$connection,"requests":$connection_requests}}';
 access_log {quote(self.directory / "access.jsonl")} native_h3;
 client_body_temp_path {quote(state / "body")}; proxy_temp_path {quote(state / "proxy")};
 fastcgi_temp_path {quote(state / "fastcgi")}; uwsgi_temp_path {quote(state / "uwsgi")}; scgi_temp_path {quote(state / "scgi")};
 client_max_body_size 64k; client_body_buffer_size 1k; default_type text/plain; postpone_output 0;
 modsecurity on; modsecurity_rules_file {quote(rules)};
 modsecurity_phase4_log {quote(self.directory / "events.jsonl")}; modsecurity_event_run_id {self.directory.name};
 server {{
  listen 127.0.0.1:{self.port} quic reuseport; http3 on; http3_hq off; ssl_protocols TLSv1.3;
  ssl_certificate {quote(certificate)}; ssl_certificate_key {quote(self.key)};
  server_name example.test; root {quote(docroot)}; error_page 403 /error;
  location = /error {{ internal; }} location = /p3 {{ add_header X-Rust-Phase 3 always; }}
  location = /p3-redirect {{ add_header X-Rust-P3-Redirect yes always; server_tokens off; msie_refresh off; }}
  location = /safe {{ modsecurity_phase4_mode safe; }} location = /strict {{ modsecurity_phase4_mode strict; }}
  location = /disabled {{ modsecurity off; }}
  location = /body-file {{ error_page 405 =200 /allow; }}
  location = /buffered-allow {{
   modsecurity_response_body_mode buffered;
   modsecurity_response_spool_dir {quote(spool)};
   modsecurity_response_capture_limit 65536;
  }}
 }}
}}
""",
        )
        self.inputs.update({path: sha(path) for path in (rules, config, certificate)})
        preflight = [
            sys.executable,
            "-P",
            "-m",
            "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
            "--execution-context-only",
            "--connector",
            "nginx",
            "--profile",
            PROFILE,
            "--runtime-root",
            str(self.directory),
            "--output-dir",
            str(self.directory / "preflight"),
            "--worker-user",
            "nobody",
            "--worker-group",
            "nogroup",
            "--require-root-master",
            "--require-chown",
            "--worker-read",
            str(docroot / "allow"),
            "--worker-write",
            str(state),
            "--worker-deny",
            str(rules),
            "--worker-deny",
            str(config),
        ]
        try:
            self.stage("preflight", preflight, 30)
        except NativeLaneError:
            self.receipt["status"] = "BLOCKED"
            return 77
        self.stage(
            "configuration",
            [str(host), "-p", str(self.directory) + "/", "-c", str(config), "-t"],
            15,
        )
        with (
            rust_invoke._open_log(self.directory / "host.stdout") as stdout,
            rust_invoke._open_log(self.directory / "host.stderr") as stderr,
        ):
            self.process = subprocess.Popen(
                [str(host), "-p", str(self.directory) + "/", "-c", str(config)],
                cwd=self.directory,
                env=self.environment,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
            )
        self.receipt["workers"] = self.workers()
        self.receipt["loaded_artifacts"] = [
            native_common._loaded_artifacts(self.process.pid, artifact)
        ]

        def case(
            stream, name, *, status=200, body=BODY, reset=False, native=True, **extra
        ):
            # Native evidence deliberately redacts query strings. Distinct,
            # synthetic path components preserve a one-to-one trusted join.
            return dict(
                stream=stream,
                name=name,
                path="/" + name,
                status=status,
                body=body,
                reset=reset,
                native=native,
                **extra,
            )

        self.wire(
            "initial-wire",
            [
                [
                    case(1, "allow"),
                    case(
                        3,
                        "p1",
                        status=403,
                        body=DENIAL,
                        headers=(("x-rust-phase", "1"),),
                    ),
                    case(
                        5,
                        "p2",
                        status=403,
                        body=DENIAL,
                        method="POST",
                        request_body=b"marker=rust-phase-2",
                    ),
                    case(7, "p3", status=403, body=DENIAL),
                ],
                [
                    case(9, "safe", body=P4_BODY),
                    case(11, "strict", reset=True),
                    case(13, "unaffected"),
                ],
                [case(15, "default-off", reset=True)],
                [case(17, "disabled", native=False)],
                [case(19, "follow-up")],
                [case(21, "head", method="HEAD", body=b"")],
                [case(23 + index * 2, "parallel-" + str(index)) for index in range(4)],
                [
                    case(
                        31,
                        "body-file",
                        method="POST",
                        request_body=b"padding=" + b"x" * 8192,
                        split_body=True,
                    )
                ],
                [
                    case(
                        33,
                        "p3-redirect",
                        status=307,
                        body=REDIRECT_BODY,
                        location=REDIRECT_LOCATION,
                    )
                ],
                [case(35, "buffered-allow")],
            ],
        )
        previous = {row["pid"] for row in self.receipt["workers"]}
        os.kill(self.process.pid, signal.SIGHUP)
        self.receipt["reload_workers"] = self.workers(previous)
        self.receipt["loaded_artifacts"].append(
            native_common._loaded_artifacts(self.process.pid, artifact)
        )
        self.wire(
            "reload-wire",
            [
                [
                    case(1, "reload-allow"),
                    case(
                        3,
                        "reload-p1",
                        status=403,
                        body=DENIAL,
                        headers=(("x-rust-phase", "1"),),
                    ),
                    case(5, "reload-follow-up"),
                ]
            ],
        )
        self.bindings()
        self.receipt.update(
            status="OBSERVATIONS_PASS",
            http=len(self.receipt["client_observations"]),
            scope="Real H3/QUIC TLS and original stream/native association; separate client reset evidence, no full profile promotion.",
        )
        return 0

    def verify_final(self):
        self.bindings()
        require(
            self.receipt["status"] == "OBSERVATIONS_PASS",
            "Native H3 observations incomplete",
        )
        require(
            self.receipt["cleanup"]
            == {
                "master_exit_code": 0,
                "forced_shutdown": False,
                "process_group_gone": True,
                "worker_projection_removed": True,
                "private_tls_key_removed": True,
            },
            "Native H3 cleanup incomplete or forced",
        )
        require(
            len(self.receipt["client_observations"]) == 21,
            "Native H3 case count differs",
        )
        pids = {
            row["pid"]
            for row in self.receipt["workers"] + self.receipt["reload_workers"]
        }
        require(sum(row["name"] == "buffered-allow" for row in self.receipt["client_observations"]) == 1,
                "one buffered Allow replay observation required")
        self.receipt["event_evidence"] = verify_host_and_native(
            self.directory,
            self.receipt["client_observations"],
            pids,
            self.directory.name,
        )
        for path, digest in self.inputs.items():
            require(sha(path) == digest, "Native H3 input changed")
        self.receipt["runtime_inputs"] = {
            str(path): digest for path, digest in self.inputs.items()
        }
        self.receipt["status"] = "PASS"


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-review", type=Path, required=True)
    parser.add_argument("--build-review-sha256", required=True)
    parser.add_argument("--nginx-version", required=True)
    parser.add_argument("--rust-version", required=True)
    parser.add_argument("--client-python", type=Path, required=True)
    parser.add_argument("--worker-parent", type=Path, required=True)
    return parser


def run_lane(args):
    previous_term = signal.signal(
        signal.SIGTERM, native_common.active._termination_requested
    )

    def timeout_requested(_signum, _frame):
        raise subprocess.TimeoutExpired("Native NGINX H3 invocation", 600)

    previous_alarm = signal.signal(signal.SIGALRM, timeout_requested)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started, lane, code = time.monotonic(), None, 2
    try:
        lane = Lane(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit) as interruption:
        code = (
            interruption.code
            if isinstance(interruption, SystemExit)
            and isinstance(interruption.code, int)
            else 130
        )
        if lane:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status="FAIL", reason="bounded_stage_timeout")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        code = 1
        if lane:
            lane.receipt.update(
                status="FAIL",
                reason=type(error).__name__,
                diagnostic_detail=str(error)[:512],
            )
        else:
            print("Native H3 admission failed: " + str(error)[:256], file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                code = 1
                lane.receipt.update(
                    status="FAIL", cleanup_or_final_check_error=str(error)[:512]
                )
            lane.receipt["exit_code"] = code
            private_json(lane.directory / "summary.json", lane.receipt)
            print(
                f"Native NGINX H3 lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}"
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
        validate_args(args)
    except NativeLaneError as error:
        parser.error(str(error))
    return run_lane(args)


if __name__ == "__main__":
    raise SystemExit(main())
