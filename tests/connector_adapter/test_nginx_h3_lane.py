"""Functional H3 stream/UDP/native joins for the explicit optional client lane."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from connector_native_tests import nginx_h3 as native
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import test_nginx_native_lane as native_guards
from tests.runners import native_h3_probe as probe


def fixture_wire():
    reset = {
        "kind": "StreamReset",
        "stream_id": 0,
        "error_code": 0x102,
        "monotonic_ns": 20,
    }
    end = {
        "kind": "DataReceived",
        "stream_id": 4,
        "stream_ended": True,
        "monotonic_ns": 40,
    }
    return {
        "schema_version": 1,
        "transport": "quic_udp",
        "alpn": "h3",
        "tls_verified": True,
        "tls_version": "TLSv1.3",
        "tls_cipher_suite": 0x1301,
        "handshakes": 1,
        "connection_alias": "initial-wire",
        "udp_socket": {
            "family": 2,
            "type": 2,
            "protocol": 17,
            "local_port": 12345,
            "peer_port": 9443,
            "datagrams_received": 3,
        },
        "events": [reset, end],
        "terminal": {"0": reset, "4": end},
        "requests": [
            {
                "stream_id": 0,
                "path": "/strict",
                "transaction_id": "strict",
                "method": "GET",
                "monotonic_ns": 10,
                "connection_alias": "initial-wire",
            },
            {
                "stream_id": 4,
                "path": "/follow-up",
                "transaction_id": "follow-up",
                "method": "GET",
                "monotonic_ns": 30,
                "connection_alias": "initial-wire",
            },
        ],
        "response_status": {"0": 200, "4": 200},
        "body_bytes": {"0": 0, "4": len(native.BODY)},
        "body_sha256": {
            "0": hashlib.sha256(b"").hexdigest(),
            "4": hashlib.sha256(native.BODY).hexdigest(),
        },
        "cleanup": {
            "connection_closed": True,
            "udp_transport_closed": True,
            "pending_requests": 0,
        },
    }


def fixture_cases():
    return [
        {
            "stream": 0,
            "name": "strict",
            "path": "/strict",
            "method": "GET",
            "status": 200,
            "body": native.P4_BODY,
            "reset": True,
            "native": True,
        },
        {
            "stream": 4,
            "name": "follow-up",
            "path": "/follow-up",
            "method": "GET",
            "status": 200,
            "body": native.BODY,
            "reset": False,
            "native": True,
        },
    ]


class ReceiptBoundaryTests(unittest.TestCase):
    def test_main_serialized_receipt_preserves_http_status_map_for_validator(self):
        async def completed_probe(args, _plan, _identity):
            args.receipt = fixture_wire()
            return args.receipt

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plan, output = root / "plan.json", root / "wire.json"
            plan.write_text(json.dumps([[{"name": "strict"}], [{"name": "follow-up"}]]))
            with (
                patch.object(probe, "client_identity", return_value={"fixture": True}),
                patch.object(probe, "probe", completed_probe),
            ):
                result = probe.main(
                    [
                        "--port",
                        "9443",
                        "--certificate",
                        str(root / "fixture.crt"),
                        "--plan",
                        str(plan),
                        "--output",
                        str(output),
                        "--alias",
                        "initial-wire",
                    ]
                )
            self.assertEqual(result, 0)
            receipt = json.loads(output.read_text())
            self.assertEqual(receipt["status"], "OBSERVATIONS_COMPLETE")
            observed = native.verify_wire(receipt, fixture_cases())
            self.assertEqual([row["status"] for row in observed], [200, 200])


class WireTests(unittest.TestCase):
    def test_real_h3_reset_and_followup_schema_accepts_zero_and_four(self):
        result = native.verify_wire(fixture_wire(), fixture_cases())
        self.assertEqual(result[0]["terminal"]["error_code"], 0x102)
        self.assertEqual(result[1]["stream_id"], 4)

    def test_tls13_cipher_certificate_and_alpn_are_required(self):
        for key, value in [
            ("alpn", "h2"),
            ("tls_verified", False),
            ("tls_version", "TLSv1.2"),
            ("tls_cipher_suite", 0xC02F),
            ("handshakes", 2),
        ]:
            with self.subTest(key=key):
                wire = {**fixture_wire(), key: value}
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_tcp_or_unobserved_udp_cannot_prove_quic(self):
        for key, value in [("type", 1), ("protocol", 6), ("datagrams_received", 0)]:
            with self.subTest(key=key):
                wire = fixture_wire()
                wire["udp_socket"][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_strict_requires_original_h3_reset_not_fin_or_h2_code(self):
        for replacement in [
            {"kind": "DataReceived", "stream_ended": True},
            {"error_code": 2},
            {"error_code": 8},
        ]:
            with self.subTest(replacement=replacement):
                wire = fixture_wire()
                wire["terminal"]["0"].update(replacement)
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_reset_cannot_substitute_complete_body_or_missing_original_event(self):
        for mode in ("complete", "missing"):
            with self.subTest(mode=mode):
                wire = fixture_wire()
                if mode == "complete":
                    wire["body_bytes"]["0"] = len(native.P4_BODY)
                else:
                    wire["events"].pop(0)
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_followup_requires_later_send_on_same_persistent_connection(self):
        for key, value in [("monotonic_ns", 19), ("connection_alias", "replacement")]:
            with self.subTest(key=key):
                wire = fixture_wire()
                wire["requests"][1][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_exact_status_body_digest_and_unforced_client_cleanup_are_required(self):
        for section, key, value in [
            ("response_status", "4", 403),
            ("body_sha256", "4", "0" * 64),
            ("cleanup", "udp_transport_closed", False),
            ("cleanup", "pending_requests", 1),
        ]:
            with self.subTest(section=section, key=key):
                wire = fixture_wire()
                wire[section][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_p3_complete_denial_body_still_requires_clean_fin(self):
        wire, cases = fixture_wire(), fixture_cases()
        cases[0].update(
            name="p3", path="/p3", status=403, body=native.DENIAL, reset=False
        )
        wire["requests"][0].update(path="/p3", transaction_id="p3")
        wire["response_status"]["0"] = 403
        wire["body_bytes"]["0"] = len(native.DENIAL)
        wire["body_sha256"]["0"] = hashlib.sha256(native.DENIAL).hexdigest()
        with self.assertRaisesRegex(native.NativeLaneError, "original FIN"):
            native.verify_wire(wire, cases)
        terminal = wire["terminal"]["0"]
        terminal.clear()
        terminal.update(
            kind="DataReceived", stream_id=0, stream_ended=True, monotonic_ns=20
        )
        self.assertEqual(native.verify_wire(wire, cases)[0]["status"], 403)

    def test_p3_redirect_requires_exact_original_location(self):
        wire, cases = fixture_wire(), fixture_cases()
        body, location = (
            b"fixed redirect fixture\n",
            b"https://redirect.invalid/keep%2Fbytes",
        )
        cases[0].update(
            name="p3-redirect",
            path="/p3-redirect",
            status=307,
            body=body,
            reset=False,
            location=location,
        )
        wire["requests"][0].update(path="/p3-redirect", transaction_id="p3-redirect")
        wire["response_status"]["0"] = 307
        wire["body_bytes"]["0"] = len(body)
        wire["body_sha256"]["0"] = hashlib.sha256(body).hexdigest()
        terminal = wire["terminal"]["0"]
        terminal.clear()
        terminal.update(
            kind="DataReceived", stream_id=0, stream_ended=True, monotonic_ns=20
        )
        with self.assertRaisesRegex(native.NativeLaneError, "Location"):
            native.verify_wire(wire, cases)
        wire["response_location"] = {
            "0": {
                "bytes": len(location),
                "sha256": hashlib.sha256(location).hexdigest(),
            }
        }
        wire["events"].insert(
            0,
            {
                "kind": "HeadersReceived",
                "stream_id": 0,
                "location": dict(wire["response_location"]["0"]),
            },
        )
        self.assertEqual(native.verify_wire(wire, cases)[0]["status"], 307)
        wire["response_location"]["0"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(native.NativeLaneError, "Location"):
            native.verify_wire(wire, cases)


class HostJoinTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.events = native_guards.NativeNginxEventTests.rows()
        previous = 0
        for row in self.events:
            row["uri"] = "/allow"
            row["previous_event_hash"] = previous
            previous = row["event_hash"] = event_integrity_hash(row, previous)
        self.observed = [
            {
                "name": "allow",
                "path": "/allow",
                "status": 200,
                "native": True,
                "stream_id": 0,
                "wire": "one",
            },
            {
                "name": "disabled",
                "path": "/disabled",
                "status": 200,
                "native": False,
                "stream_id": 4,
                "wire": "one",
            },
        ]
        self.access = [
            {
                "request_uri": "/allow",
                "status": 200,
                "pid": 123,
                "protocol": "HTTP/3.0",
                "http3": "h3",
                "alpn": "h3",
                "connection": 70,
                "requests": 1,
            },
            {
                "request_uri": "/disabled",
                "status": 200,
                "pid": 123,
                "protocol": "HTTP/3.0",
                "http3": "h3",
                "alpn": "h3",
                "connection": 71,
                "requests": 2,
            },
        ]

    def verify(self):
        for name, rows in [
            ("events.jsonl", self.events),
            ("access.jsonl", self.access),
        ]:
            path = self.directory / name
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            path.chmod(0o600)
        return native.verify_host_and_native(
            self.directory, self.observed, {123}, "native-fixture"
        )

    def test_distinct_h3_virtual_connections_join_original_stream_ordinals(self):
        result = self.verify()
        self.assertEqual(result["transactions"], 1)
        self.assertEqual(self.observed[0]["native_transaction_id"], "ngx-123-1")
        self.assertEqual(self.observed[1]["host_connection"], 71)

    def finalization_fixture(self, missing=None, duplicate=False):
        names = """allow p1 p2 p3 safe strict unaffected default-off disabled follow-up
        head parallel-0 parallel-1 parallel-2 parallel-3 body-file p3-redirect
        reload-allow reload-p1 reload-follow-up""".split()
        names.append("buffered-allow")
        observations, access, events, ordinals = [], [], [], {}
        wanted = {
            "p1": ("991001", "request_headers"), "reload-p1": ("991001", "request_headers"),
            "p2": ("991002", "request_body"), "p3": ("991003", "response_headers"), "p3-redirect": ("991007", "response_headers"),
            "safe": ("991004", "response_body"), "strict": ("991004", "response_body"), "default-off": ("991004", "response_body"),
        }
        for index, name in enumerate(name for name in names if name != missing):
            wire = "reload" if name.startswith("reload-") else "initial"
            ordinal = ordinals.get(wire, 0)
            ordinals[wire] = ordinal + 1
            pid = 456 if wire == "reload" else 123
            status = 403 if name in ("p1", "p2", "p3", "reload-p1") else 200
            if name == "p3-redirect":
                status = 307
            observations.append(
                dict(
                    name=name,
                    path="/" + name,
                    status=status,
                    native=name != "disabled",
                    stream_id=ordinal * 4,
                    wire=wire,
                )
            )
            if name == "buffered-allow":
                observations[-1].update(body_bytes=len(native.BODY), body_sha256=hashlib.sha256(native.BODY).hexdigest())
            access.append(
                dict(
                    self.access[0],
                    request_uri="/" + name,
                    status=status,
                    pid=pid,
                    connection=70 + index,
                    requests=ordinal + 1,
                )
            )
            if name == "disabled":
                continue
            rows = copy.deepcopy(self.events)
            if name == "buffered-allow":
                rows = [dict(copy.deepcopy(self.events[0]), event="phase_complete", phase=phase,
                             status="ok", eos_seen=True, requested_action="none", action="none",
                             body_bytes_seen=len(native.BODY), body_bytes_inspected=len(native.BODY),
                             headers_sent=False, body_started=False, response_committed=False)
                        for phase in ("request_headers", "request_body", "response_headers", "response_body")]
                rows.append(dict(copy.deepcopy(self.events[-1]), eos_seen=True))
            if name in wanted:
                rows[0].update(zip(("rule_id", "phase"), wanted[name], strict=True))
                rows[0].update(
                    requested_action="redirect" if status == 307 else "deny",
                    http_status=status,
                    body_bytes_inspected=len(native.P4_BODY),
                    eos_seen=True,
                )
            if name == "safe":
                continuation = dict(
                    rows[0], event="phase4_intervention", actual_action="log_only"
                )
                rows.insert(1, continuation)
            previous = 0
            identity = f"ngx-{pid}-{index + 1}"
            if duplicate and name == "reload-follow-up":
                identity = "ngx-123-1"
            for sequence, row in enumerate(rows, 1):
                row.update(
                    uri="/" + name,
                    run_id=self.directory.name,
                    transaction_id=identity,
                    sequence=sequence,
                    previous_event_hash=previous,
                )
                previous = row["event_hash"] = event_integrity_hash(row, previous)
            events.extend(rows)
        for name, rows in (("access.jsonl", access), ("events.jsonl", events)):
            path = self.directory / name
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            path.chmod(0o600)
        lane = native.Lane.__new__(native.Lane)
        lane.directory, lane.inputs = self.directory, {}
        lane.receipt = dict(
            status="OBSERVATIONS_PASS",
            client_observations=observations,
            workers=[dict(pid=123)],
            reload_workers=[dict(pid=456)],
            cleanup=dict(
                master_exit_code=0,
                forced_shutdown=False,
                process_group_gone=True,
                worker_projection_removed=True,
                private_tls_key_removed=True,
            ),
        )
        return lane

    def test_actual_finalizer_requires_twenty_original_observations(self):
        for variant in (None, "reload-follow-up", "p3-redirect", "duplicate"):
            with self.subTest(variant=variant):
                duplicate = variant == "duplicate"
                lane = self.finalization_fixture(
                    None if duplicate else variant, duplicate
                )
                with patch.object(lane, "bindings"):
                    if variant is None:
                        self.assertEqual(len(lane.receipt["client_observations"]), 21)
                        lane.verify_final()
                        self.assertEqual(lane.receipt["status"], "PASS")
                        self.assertEqual(lane.receipt["event_evidence"]["cleanups"], 20)
                    else:
                        with self.assertRaises(native.NativeLaneError):
                            lane.verify_final()
                        self.assertNotEqual(lane.receipt["status"], "PASS")

    def test_p3_redirect_requires_original_rule_phase_action_and_status(self):
        self.observed[0].update(name="p3-redirect", status=307)
        self.access[0]["status"] = 307
        with self.assertRaisesRegex(native.NativeLaneError, "redirect"):
            self.verify()
        self.events[0].update(
            event="engine_decision",
            rule_id="991007",
            phase="response_headers",
            requested_action="redirect",
            http_status=307,
        )
        for key, wrong in (
            ("rule_id", "991003"),
            ("phase", "request_headers"),
            ("requested_action", "deny"),
            ("http_status", 302),
            (None, None),
        ):
            with self.subTest(key=key):
                correct = self.events[0].get(key)
                if key:
                    self.events[0][key] = wrong
                previous = 0
                for event in self.events:
                    event["previous_event_hash"] = previous
                    previous = event["event_hash"] = event_integrity_hash(
                        event, previous
                    )
                if key:
                    with self.assertRaisesRegex(native.NativeLaneError, "redirect"):
                        self.verify()
                    self.events[0][key] = correct
                else:
                    self.assertEqual(self.verify()["transactions"], 1)

    def test_wrong_stream_ordinal_worker_or_hq_fails(self):
        for key, value in [
            ("requests", 3),
            ("pid", 456),
            ("http3", "hq"),
            ("alpn", "h2"),
        ]:
            with self.subTest(key=key):
                original = self.access[1][key]
                self.access[1][key] = value
                with self.assertRaises(native.NativeLaneError):
                    self.verify()
                self.access[1][key] = original

    def test_duplicate_path_or_false_disabled_native_owner_fails(self):
        self.access.append(copy.deepcopy(self.access[0]))
        with self.assertRaises(native.NativeLaneError):
            self.verify()
        self.access.pop()
        self.observed[0]["native"] = False
        with self.assertRaises(native.NativeLaneError):
            self.verify()


class ClientEventTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection
        import ssl

        self.protocol = probe.protocol_type()(
            QuicConnection(
                configuration=QuicConfiguration(
                    is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_REQUIRED
                )
            ),
            alias="unit-wire",
        )
        self.transmit = patch.object(self.protocol, "transmit")
        self.transmit.start()
        self.addCleanup(self.transmit.stop)

    async def test_real_request_api_allocates_zero_and_four_and_reset_keeps_peer_pending(
        self,
    ):
        from aioquic.quic.events import StreamReset

        first = await self.protocol.request(
            {"method": "GET", "path": "/strict", "name": "strict"}, 9443
        )
        second = await self.protocol.request(
            {"method": "GET", "path": "/unaffected", "name": "unaffected"}, 9443
        )
        self.assertEqual((first, second), (0, 4))
        self.protocol.quic_event_received(
            StreamReset(error_code=0x102, stream_id=first)
        )
        self.assertEqual(self.protocol.receipt["terminal"]["0"]["error_code"], 0x102)
        self.assertEqual(self.protocol.pending, {4})
        self.assertIsNone(self.protocol.failure)

    async def test_actual_h3_event_types_record_exact_bytes_and_original_fin(self):
        from aioquic.h3.events import DataReceived, HeadersReceived
        from aioquic.quic.events import StreamDataReceived

        stream = await self.protocol.request(
            {"method": "GET", "path": "/allow", "name": "allow"}, 9443
        )
        decoded = [
            HeadersReceived(
                headers=[(b":status", b"200")], stream_id=stream, stream_ended=False
            ),
            DataReceived(data=native.BODY, stream_id=stream, stream_ended=True),
        ]
        with patch.object(self.protocol.http, "handle_event", return_value=decoded):
            self.protocol.quic_event_received(
                StreamDataReceived(data=b"", end_stream=False, stream_id=stream)
            )
        self.assertEqual(self.protocol.receipt["response_status"]["0"], 200)
        self.assertEqual(
            self.protocol.receipt["body_sha256"]["0"],
            hashlib.sha256(native.BODY).hexdigest(),
        )
        self.assertEqual(self.protocol.receipt["body_bytes"]["0"], len(native.BODY))
        self.assertFalse(self.protocol.pending)
        self.assertNotIn(native.BODY.decode(), json.dumps(self.protocol.receipt))

    async def test_unsolicited_or_duplicate_reset_is_not_an_original_terminal(self):
        from aioquic.quic.events import StreamReset

        stream = await self.protocol.request(
            {"method": "GET", "path": "/strict", "name": "strict"}, 9443
        )
        self.protocol.quic_event_received(
            StreamReset(error_code=0x102, stream_id=stream)
        )
        original = dict(self.protocol.receipt["terminal"]["0"])
        self.protocol.quic_event_received(
            StreamReset(error_code=0x102, stream_id=stream)
        )
        self.assertEqual(self.protocol.receipt["terminal"]["0"], original)
        self.assertIn("duplicate", self.protocol.failure)

    async def parsed_response(
        self, method, content_length, body=b"", *, status=b"200", extra_headers=()
    ):
        import pylsqpack
        from aioquic.h3.connection import FrameType, encode_frame
        from aioquic.quic.events import StreamDataReceived

        stream = await self.protocol.request(
            {"method": method, "path": "/head-control", "name": "head-control"}, 9443
        )
        _, block = pylsqpack.Encoder().encode(
            stream,
            [(b":status", status), (b"content-length", content_length), *extra_headers],
        )
        data = encode_frame(FrameType.HEADERS, block)
        if body:
            data += encode_frame(FrameType.DATA, body)
        self.protocol.quic_event_received(
            StreamDataReceived(data=data, end_stream=True, stream_id=stream)
        )
        return str(stream)

    async def test_actual_qpack_head_representation_length_allows_only_empty_fin(self):
        stream = await self.parsed_response("HEAD", b"18")
        self.assertEqual(self.protocol.receipt["response_status"][stream], 200)
        self.assertEqual(self.protocol.receipt["body_bytes"][stream], 0)
        self.assertTrue(self.protocol.receipt["terminal"][stream]["stream_ended"])
        self.assertFalse(self.protocol._quic.is_closing())
        self.assertFalse(self.protocol.pending)

    async def test_actual_qpack_get_missing_body_still_fails_length_check(self):
        stream = await self.parsed_response("GET", b"18")
        self.assertNotIn(stream, self.protocol.receipt["terminal"])
        self.assertTrue(self.protocol._quic.is_closing())

    async def test_actual_qpack_head_with_data_still_fails(self):
        stream = await self.parsed_response("HEAD", b"18", body=b"x")
        self.assertNotIn(stream, self.protocol.receipt["terminal"])
        self.assertTrue(self.protocol._quic.is_closing())

    async def test_actual_qpack_head_invalid_length_syntax_still_fails(self):
        stream = await self.parsed_response("HEAD", b"invalid")
        self.assertNotIn(stream, self.protocol.receipt["terminal"])
        self.assertTrue(self.protocol._quic.is_closing())

    async def test_actual_qpack_redirect_location_is_bound_from_final_headers(self):
        location = b"https://redirect.invalid/keep%2Fbytes"
        stream = await self.parsed_response(
            "GET", b"0", status=b"307", extra_headers=((b"location", location),)
        )
        self.assertEqual(self.protocol.receipt["response_status"][stream], 307)
        self.assertEqual(
            self.protocol.receipt["response_location"][stream],
            {"bytes": len(location), "sha256": hashlib.sha256(location).hexdigest()},
        )
        self.assertTrue(self.protocol.receipt["terminal"][stream]["stream_ended"])


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        source, build = self.root / "source", self.root / "build"
        (source / "src/core").mkdir(parents=True)
        build.mkdir()
        for path, content in [
            (source / "src/core/nginx.h", "selected-source"),
            (build / "Makefile", "selected-build"),
            (build / "ngx_auto_config.h", "#define NGX_HTTP_V3  1\n"),
        ]:
            path.write_text(content)
        artifacts = {}
        for name, path in [
            ("nginx", build / "nginx"),
            ("module", self.root / "module.so"),
            ("libmodsecurity", self.root / "sdk.so"),
        ]:
            path.write_bytes(b"\x7fELFbounded-artifact-fixture")
            path.chmod(0o600)
            artifacts[name] = native.native_common._artifact(path)
        self.review = {
            "status": "PASS_NGINX_H3_BUILD_REVIEW",
            "nginx_version": "1.31.11", "rust_version": "1.100.1", "connector_rust_source_sha256": "c" * 64,
            "nginx_source": str(source), "nginx_build": str(build), "artifacts": artifacts, "runtime_inputs": {
                str(p): native.sha(p)
                for p in (
                    source / "src/core/nginx.h",
                    build / "Makefile",
                    build / "ngx_auto_config.h",
                )
            },
        }
        self.args = SimpleNamespace(
            build_review=self.root / "review.json",
            nginx_version="1.31.11",
            rust_version="1.100.1",
            client_python=Path(sys.executable),
            worker_parent=self.root,
        )
        self.context = SimpleNamespace(
            profile=native.PROFILE,
            connector=self.root / "parent",
            tests=self.root / "framework",
        )
        self.rebind()
        patcher = patch.object(
            native.rust_invoke, "_rust_sources", return_value="c" * 64
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def rebind(self):
        self.args.build_review.write_text(json.dumps(self.review))
        self.args.build_review.chmod(0o600)
        self.args.build_review_sha256 = native.sha(self.args.build_review)

    def test_exact_fresh_h3_artifacts_and_selected_abi_are_accepted(self):
        self.assertEqual(native.select_artifacts(self.args, self.context), self.review)

    def test_legacy_or_source_changed_review_refuses_before_lane_allocation(self):
        for key, value in [
            ("status", "PASS_BOUNDED_CURRENT_NGINX_NATIVE_MATRIX"),
            ("connector_rust_source_sha256", "d" * 64),
        ]:
            with self.subTest(key=key):
                previous = self.review[key]
                self.review[key] = value
                self.rebind()
                with (
                    patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}),
                    patch.object(
                        native.ConnectorContext,
                        "from_environment",
                        return_value=self.context,
                    ),
                    patch.object(native.native_common.tempfile, "mkdtemp") as allocate,
                ):
                    with self.assertRaises(native.NativeLaneError):
                        native.Lane(self.args)
                    allocate.assert_not_called()
                self.review[key] = previous

    def test_changed_abi_and_rebound_non_h3_abi_both_refuse(self):
        config = Path(self.review["nginx_build"]) / "ngx_auto_config.h"
        config.write_text("#define NGX_HTTP_V2  1\n")
        with self.assertRaises(native.NativeLaneError):
            native.select_artifacts(self.args, self.context)
        self.review["runtime_inputs"][str(config)] = native.sha(config)
        self.rebind()
        with self.assertRaises(native.NativeLaneError):
            native.select_artifacts(self.args, self.context)


class CleanupTests(unittest.TestCase):
    def test_wire_failure_still_stops_owned_process_and_removes_tls_key(self):
        class BrokenWire:
            def close(self):
                raise OSError("fixture receipt failure")

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lane = native.Lane.__new__(native.Lane)
            lane.connections = [BrokenWire()]
            lane.receipt = {"cleanup": {}}
            lane.worker_root = root / "workers"
            lane.worker_root.mkdir()
            lane.key = root / "tls.key"
            lane.key.write_bytes(b"fixture-placeholder")
            lane.process = subprocess.Popen(
                [
                    sys.executable,
                    "-c", 'import signal; signal.signal(signal.SIGQUIT, lambda *_: exit(0)); print("ready", flush=True); signal.pause()',
                ],
                stdout=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                self.assertEqual(lane.process.stdout.readline(), b"ready\n")
                with self.assertRaises(native.NativeLaneError):
                    lane.cleanup()
                self.assertEqual(lane.process.returncode, 0)
                self.assertFalse(lane.key.exists())
                self.assertFalse(lane.worker_root.exists())
                self.assertTrue(lane.receipt["cleanup"]["process_group_gone"])
            finally:
                if lane.process.poll() is None:
                    native.native_common.active._terminate_process_group(lane.process)
                lane.process.stdout.close()


if __name__ == "__main__":
    unittest.main()
