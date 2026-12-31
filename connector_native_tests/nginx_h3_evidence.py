"""H3-specific wire, host/native and selected-build verification."""

from __future__ import annotations

import hashlib
from connector_native_tests.nginx_h2 import BODY
import json
import os
from pathlib import Path
import re
import socket
import stat

from connector_native_tests import native_common, nginx_h2, rust_invoke
from connector_native_tests.native_common import NativeLaneError

PROFILE = "nginx-rust-native-h3"
P4_BODY = nginx_h2.P4_BODY
require, sha, private_review = nginx_h2.require, nginx_h2.sha, nginx_h2.private_review


def select_artifacts(args, context):
    require(
        context.profile == PROFILE, "CONNECTOR_TEST_PROFILE must select the H3 lane"
    )
    doc = private_review(args.build_review, args.build_review_sha256)
    try:
        require(
            doc["status"] == "PASS_NGINX_H3_BUILD_REVIEW"
            and doc["nginx_version"] == args.nginx_version
            and doc["rust_version"] == args.rust_version
            and doc["connector_rust_source_sha256"]
            == rust_invoke._rust_sources(context.connector),
            "fresh H3 build/source/compiler review required",
        )
        require(
            set(doc["artifacts"]) == {"nginx", "module", "libmodsecurity"},
            "closed native ELF tuple required",
        )
        for artifact in doc["artifacts"].values():
            path = Path(artifact["path"])
            require(
                path.resolve(strict=True) == path
                and not path.is_relative_to(context.connector)
                and not path.is_relative_to(context.tests)
                and native_common._artifact(path) == artifact,
                "external immutable artifact identity differs",
            )
            with path.open("rb") as binary:
                require(binary.read(4) == b"\x7fELF", "native artifact must be ELF")
        source, build = Path(doc["nginx_source"]), Path(doc["nginx_build"])
        required = (
            source / "src/core/nginx.h",
            build / "Makefile",
            build / "ngx_auto_config.h",
        )
        require(
            isinstance(doc["runtime_inputs"], dict)
            and 3 <= len(doc["runtime_inputs"]) <= 4096
            and all(str(path) in doc["runtime_inputs"] for path in required),
            "selected ABI inputs missing",
        )
        require(
            doc["artifacts"]["nginx"]["path"] == str(build / "nginx"),
            "host/build selection differs",
        )
        for name, digest in doc["runtime_inputs"].items():
            require(sha(Path(name)) == digest, "selected H3 build input changed")
        require(
            re.search(r"^#define NGX_HTTP_V3\s+1\s*$", required[2].read_text(), re.M)
            is not None,
            "selected ABI does not enable HTTP/3",
        )
    except (KeyError, TypeError) as error:
        raise NativeLaneError("H3 build-review schema differs") from error
    return doc


def verify_wire(wire, cases):
    require(
        wire.get("transport") == "quic_udp"
        and wire.get("alpn") == "h3"
        and wire.get("tls_verified") is True
        and wire.get("tls_version") == "TLSv1.3"
        and wire.get("tls_cipher_suite") in (0x1301, 0x1302, 0x1303)
        and wire.get("handshakes") == 1,
        "one verified TLS1.3/ALPNh3 handshake required",
    )
    udp = wire.get("udp_socket", {})
    require(
        udp.get("family") in (socket.AF_INET, socket.AF_INET6)
        and udp.get("type") == socket.SOCK_DGRAM
        and udp.get("protocol") == socket.IPPROTO_UDP
        and udp.get("datagrams_received", 0) > 0
        and 1 <= udp.get("local_port", 0) <= 65535
        and 1 <= udp.get("peer_port", 0) <= 65535,
        "actual QUIC/UDP socket evidence required",
    )
    require(
        wire.get("cleanup")
        == {
            "connection_closed": True,
            "udp_transport_closed": True,
            "pending_requests": 0,
        },
        "client QUIC cleanup incomplete",
    )
    require(
        len(wire["requests"]) == len(cases) and 1 <= len(cases) <= 64,
        "bounded original H3 request count differs",
    )
    require(
        not wire.get("connection_terminal", {}).get("error_code", 0),
        "QUIC connection failed instead of an isolated request stream",
    )
    observed = []
    for case, sent in zip(cases, wire["requests"], strict=True):
        stream = str(case["stream"])
        require(
            case["stream"] % 4 == 0
            and sent["stream_id"] == case["stream"]
            and sent["path"] == case["path"]
            and sent["transaction_id"] == case["name"]
            and sent["method"] == case["method"]
            and sent["connection_alias"] == wire["connection_alias"],
            "original H3 request association differs",
        )
        terminal = wire["terminal"].get(stream)
        require(
            wire["response_status"].get(stream) == case["status"]
            and terminal in wire["events"]
            and terminal["stream_id"] == case["stream"],
            "H3 status/original terminal differs",
        )
        size = wire["body_bytes"].get(stream, 0)
        digest = wire["body_sha256"].get(stream)
        if case["reset"]:
            require(
                terminal["kind"] == "StreamReset"
                and terminal.get("error_code") == 0x102,
                "Strict/default late rule lacks actual H3_INTERNAL_ERROR stream reset",
            )
            require(
                0 <= size < len(P4_BODY), "reset response is not physically shortened"
            )
        else:
            require(
                terminal["kind"] in ("DataReceived", "HeadersReceived")
                and terminal.get("stream_ended") is True,
                "ordinary H3 stream lacks its original FIN",
            )
            require(
                size == len(case["body"])
                and digest == hashlib.sha256(case["body"]).hexdigest(),
                "actual H3 response bytes differ",
            )
        if "location" in case:
            expected = {
                "bytes": len(case["location"]),
                "sha256": hashlib.sha256(case["location"]).hexdigest(),
            }
            require(
                wire.get("response_location", {}).get(stream) == expected
                and any(
                    event["kind"] == "HeadersReceived"
                    and event["stream_id"] == case["stream"]
                    and event.get("location") == expected
                    for event in wire["events"]
                ),
                "redirect lacks exact original Location",
            )
        observed.append(
            {
                "name": case["name"],
                "path": case["path"],
                "stream_id": case["stream"],
                "status": wire["response_status"][stream],
                "body_bytes": size,
                "body_sha256": digest,
                "terminal": terminal,
                "method": case["method"],
                "native": case["native"],
            }
        )
    strict = [row for row in observed if row["name"] == "strict"]
    followup = [row for row in wire["requests"] if row["transaction_id"] == "follow-up"]
    if strict:
        require(
            len(followup) == 1
            and followup[0]["monotonic_ns"] > strict[0]["terminal"]["monotonic_ns"],
            "follow-up was not sent after the original server stream reset",
        )
    return observed


def verify_host_and_native(directory, observations, worker_pids, run_id):
    """Use trusted URI/worker/access association, retaining original default native IDs."""
    access = [
        json.loads(line)
        for line in (directory / "access.jsonl").read_text().splitlines()
    ]
    require(len(access) == len(observations), "host access count differs")
    events_path = directory / "events.jsonl"
    info = events_path.lstat()
    require(
        info.st_uid == os.geteuid()
        and stat.S_ISREG(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_size <= 1024 * 1024,
        "native journal must remain bounded/private",
    )
    events = [json.loads(line) for line in events_path.read_text().splitlines()]
    require(len(events) <= 4096, "native event count exceeds fixture bound")
    groups = native_common._validate_events(events, run_id, worker_pids)
    native_count = sum(row["native"] for row in observations)
    require(len(groups) == native_count, "native transaction count differs")
    connections = {}
    for row in observations:
        records = [item for item in access if item["request_uri"] == row["path"]]
        require(len(records) == 1, "ambiguous host request association")
        host = records[0]
        require(
            host["protocol"] == "HTTP/3.0"
            and host.get("http3") == host["alpn"] == "h3"
            and host["status"] == row["status"]
            and host["pid"] in worker_pids
            and type(host.get("requests")) is int
            and host["requests"] >= 1
            and 4 * (host["requests"] - 1) == row["stream_id"],
            "host protocol/status/worker differs from the physical stream",
        )
        connection = host["pid"]
        require(
            connections.setdefault(row["wire"], connection) == connection,
            "one persistent QUIC connection changed its original worker",
        )
        row["host_connection"] = host["connection"]
        row["host_worker_pid"] = host["pid"]
        transactions = [
            (identity, rows)
            for identity, rows in groups.items()
            if rows[0].get("uri") == row["path"]
        ]
        require(
            len(transactions) == int(row["native"]), "native URI association differs"
        )
        if transactions:
            identity, rows = transactions[0]
            pid = int(re.fullmatch(r"ngx-([1-9][0-9]*)-[1-9][0-9]*", identity)[1])
            require(
                pid == host["pid"],
                "native owner differs from the actual host access worker",
            )
            row["native_transaction_id"] = identity
            if row["name"] == "buffered-allow":
                require(row["path"] == "/buffered-allow" and row["status"] == 200
                        and row["body_bytes"] == len(BODY)
                        and row["body_sha256"] == hashlib.sha256(BODY).hexdigest(),
                        "buffered Allow replay must contain exact complete client bytes once")
                p4 = [event for event in rows if event.get("event") == "phase_complete"
                      and event.get("phase") == "response_body"]
                require(len(p4) == 1 and p4[0].get("status") == "ok"
                        and p4[0].get("eos_seen") is True
                        and p4[0].get("body_bytes_seen") == len(BODY)
                        and p4[0].get("body_bytes_inspected") == len(BODY)
                        and all(p4[0].get(key) is False for key in
                                ("headers_sent", "body_started", "response_committed")),
                        "buffered Allow requires original precommit P4 bytes/EOS")
                require(not any(event.get("event") in ("engine_decision", "phase4_intervention")
                                and event.get("requested_action") in ("deny", "drop", "abort", "redirect")
                                for event in rows), "buffered Allow cannot be a disruptive outcome")
                cleanup = [event for event in rows if event.get("event") == "transaction_cleanup"]
                require(len(cleanup) == 1 and cleanup[0].get("cleanup_reason") == "normal"
                        and cleanup[0].get("status") == "ok" and cleanup[0].get("eos_seen") is True
                        and cleanup[0]["sequence"] > p4[0]["sequence"],
                        "buffered Allow requires normal same-owner P5 after P4")
            wanted = {
                "p1": ("991001", "request_headers"),
                "p2": ("991002", "request_body"),
                "p3": ("991003", "response_headers"),
                "reload-p1": ("991001", "request_headers"),
            }.get(row["name"])
            if wanted:
                decisions = [
                    event
                    for event in rows
                    if event.get("event") == "engine_decision"
                    and event.get("rule_id") == wanted[0]
                    and event.get("phase") == wanted[1]
                ]
                require(
                    len(decisions) == 1 and decisions[0]["requested_action"] == "deny",
                    "block lacks its original Native phase/rule decision",
                )
            if row["name"] in ("safe", "strict", "default-off"):
                decisions = [
                    event
                    for event in rows
                    if event.get("event") == "engine_decision"
                    and event.get("rule_id") == "991004"
                    and event.get("phase") == "response_body"
                ]
                require(
                    len(decisions) == 1
                    and decisions[0]["body_bytes_inspected"] == len(P4_BODY)
                    and decisions[0]["eos_seen"] is True,
                    "P4 lacks original byte/EOS evidence",
                )
            if row["name"] == "p3-redirect":
                redirects = [
                    event
                    for event in rows
                    if event.get("event") == "engine_decision"
                    and event.get("rule_id") == "991007"
                    and event.get("phase") == "response_headers"
                    and event.get("requested_action") == "redirect"
                    and event.get("http_status") == 307
                ]
                require(
                    len(redirects) == 1,
                    "P3 redirect lacks its original Native decision",
                )
            if row["name"] == "safe":
                actions = [
                    event
                    for event in rows
                    if event.get("event") == "phase4_intervention"
                ]
                require(
                    len(actions) == 1 and actions[0]["actual_action"] == "log_only",
                    "Safe lacks original observed host continuation",
                )
    return {
        "transactions": native_count,
        "events": len(events),
        "cleanups": len(groups),
        "artifact": native_common._artifact(events_path),
        "host_access": native_common._artifact(directory / "access.jsonl"),
        "wire_worker_owners": connections,
        "host_stream_association": "4*(connection_requests-1)",
        "strict_reset_kind": "original_QUIC_StreamReset_0x102",
        "separate_native_transport_event": "not_promoted_from_client_events",
    }
