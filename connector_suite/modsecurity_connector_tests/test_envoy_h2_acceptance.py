"""Corruption controls for the opt-in real Envoy HTTP/2 evidence join."""
from modsecurity_test_framework.storage import storage_root
from contextlib import nullcontext
from copy import deepcopy
import hashlib
import importlib.util
from io import BytesIO
from pathlib import Path
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "adapters/envoy/harness/envoy_h2_acceptance.py"
SPEC = importlib.util.spec_from_file_location("envoy_h2_acceptance", SOURCE)
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class EnvoyH2AcceptanceTests(unittest.TestCase):
    def test_service_listener_is_ready_before_envoy_starts(self):
        launched, probes, processes = [], [], []

        def start(recorded, _root, name, _command, _env):
            launched.append(name)
            recorded.append((name, SimpleNamespace(poll=lambda: None)))

        def connect(address, _timeout):
            probes.append((address, tuple(launched)))
            if len(probes) < 3:
                raise ConnectionRefusedError()
            return nullcontext()

        args = SimpleNamespace(connector_root=Path("/connector"), service=Path("/service"),
                               envoy=Path("/envoy"))
        with patch.object(ADAPTER, "start_process", side_effect=start), \
             patch.object(ADAPTER.socket, "create_connection", side_effect=connect), \
             patch.object(ADAPTER.time, "sleep") as sleep:
            ADAPTER.start_hosts(args, Path("/runtime"), {}, Path("/config"),
                                Path("/common.conf"), 12345, processes)
        self.assertEqual(launched, ["service", "envoy"])
        self.assertEqual(probes, [(('127.0.0.1', 12345), ('service',))] * 3)
        self.assertEqual(sleep.call_count, 2)

    def test_service_exit_prevents_envoy_start(self):
        launched, processes = [], []

        def start(recorded, _root, name, _command, _env):
            launched.append(name)
            recorded.append((name, SimpleNamespace(poll=lambda: 1)))

        args = SimpleNamespace(connector_root=Path("/connector"), service=Path("/service"),
                               envoy=Path("/envoy"))
        with patch.object(ADAPTER, "start_process", side_effect=start), \
             self.assertRaisesRegex(ValueError, "host process exited"):
            ADAPTER.start_hosts(args, Path("/runtime"), {}, Path("/config"),
                                Path("/common.conf"), 12345, processes)
        self.assertEqual(launched, ["service"])

    def test_upstream_reads_legitimate_streamed_and_buffered_entities(self):
        body = ADAPTER.P2_ALLOW_BODY
        for headers, encoded in (
            ({"content-length": str(len(body))}, body),
            ({"transfer-encoding": "chunked"}, b"A\r\n" + body[:10] + b"\r\n10\r\n" + body[10:] + b"\r\n0\r\n\r\n"),
        ):
            handler = object.__new__(ADAPTER.Handler)
            handler.headers = headers
            handler.rfile = BytesIO(encoded)
            self.assertEqual(handler.read_request_body(), body)
        for encoded in (b"401\r\n", b"2\r\na", b"0\r\nX: y\r\n\r\n"):
            handler = object.__new__(ADAPTER.Handler)
            handler.headers = {"transfer-encoding": "chunked"}
            handler.rfile = BytesIO(encoded)
            with self.assertRaises(ValueError):
                handler.read_request_body()

    def fixture(self, case="phase2"):
        access, completion, requests = [], [], []
        denied = case in ("phase1", "phase2", "phase3")
        for role, stream in (("peer", 1), ("target", 3), ("followup", 5)):
            transaction = f"envoy-h2-{case}-{role}"
            status = 403 if role == "target" and denied else 200
            access.append({"transaction_id": transaction, "protocol": "HTTP/2", "connection_id": "7",
                           "stream_id": str(stream), "status": str(status)})
            size = 26 if role == "target" and case in ("phase2", "phase2_allow") else 0
            requests.append({"stream_id": stream, "transaction_id": transaction, "path": f"/{case}/{role}",
                             "method": "POST" if size else "GET", "body_bytes": size})
            completion.append({"transaction_id": transaction, "rule_evaluation": "libmodsecurity", "request_body_bytes": size,
                               "close_reason": "request_immediate_response" if role == "target" and denied else "response_end_of_stream"})
        body = 33 if case.startswith("phase4") else (6 if case in ("client_cancel", "upstream_reset") else (0 if denied else 10))
        wire = {"alpn": "h2", "tls_verified": True, "tls_version": "TLSv1.3", "requests": requests,
                "body_bytes": {"1": 10, "3": body, "5": 10},
                "body_sha256": {str(stream): hashlib.sha256(b"first\n" + (b"no-crs-response-body-marker" if stream == 3 and case.startswith("phase4") else b"end\n")).hexdigest() for stream in (1, 3, 5)},
                "terminal": {str(stream): {"type": 0, "flags": 1} for stream in (1, 3, 5)},
                "status": {"1": 200, "3": 403 if denied else 200, "5": 200},
                "frames": [{"type": "native_completion_observed", "transaction_id": f"envoy-h2-{case}-target", "peer_held": True,
                            "target_eos_held": case == "client_cancel", "monotonic_ns": 30}]}
        if case in ("phase4_safe", "phase4_off", "phase4_strict", "client_cancel", "upstream_reset"):
            wire["frames"].extend(({"type": 0, "stream_id": 3, "size": 6, "monotonic_ns": 10},
                                   {"type": "first_byte_before_eos", "peer_held": True, "target_eos_held": True, "monotonic_ns": 20}))
        if case == "phase4_off":
            completion[1]["late_action"] = "none"
        if case == "phase4_safe":
            completion[1]["late_action"] = "log_only"
        if case == "phase4_strict":
            completion[1]["close_reason"] = "late_immediate_response"
        if case in ("client_cancel", "upstream_reset"):
            completion[1]["close_reason"] = "grpc_context_canceled_unattributed"
        if case == "client_cancel":
            wire["frames"].append({"type": "client_rst_stream", "stream_id": 3, "reset_code": 8})
        rules = {"phase1": 1100001, "phase2": 1100101, "phase3": 1100201, "phase4_safe": 1100301, "phase4_strict": 1100301}
        phase = {"phase1": "request_headers", "phase2": "request_body", "phase3": "response_headers"}.get(case, "response_body")
        common = [{"event": "engine_decision", "transaction_id": f"envoy-h2-{case}-target", "rule_id": rules[case],
                   "phase": phase, "http_status": 403, "requested_action": "deny"}] if case in rules else []
        return [case, wire, access, completion, common]

    def test_exact_join(self):
        self.assertEqual(ADAPTER.validate_case(*self.fixture())["status"], "PASS")

    def test_missing_duplicate_and_foreign_correlation_rejected(self):
        mutations = [lambda args: args[2].pop(),
                     lambda args: args[2].append(deepcopy(args[2][0])),
                     lambda args: args[3].pop(),
                     lambda args: args[4][0].update(transaction_id="foreign"),
                     lambda args: args[4][0].update(rule_id=1100001)]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                args = self.fixture()
                mutation(args)
                with self.assertRaises(ValueError):
                    ADAPTER.validate_case(*args)

    def test_protocol_fallback_connection_replacement_peer_damage_rejected(self):
        mutations = [lambda args: args[2][0].update(protocol="HTTP/1.1"),
                     lambda args: args[2][2].update(connection_id="8"),
                     lambda args: args[2][2].update(stream_id="1"),
                     lambda args: args[2][0].update(status="500"),
                     lambda args: args[1]["status"].update({"3": 200}),
                     lambda args: args[1]["status"].pop("3"),
                     lambda args: args[1]["frames"].clear(),
                     lambda args: args[1]["terminal"]["1"].update(type=3),
                     lambda args: args[1]["terminal"].pop("5")]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                args = self.fixture()
                mutation(args)
                with self.assertRaises(ValueError):
                    ADAPTER.validate_case(*args)

    def test_independent_wire_protocol_entities_rule_phase_and_count_are_mandatory(self):
        mutations = [lambda a: a[1].update(alpn="http/1.1"), lambda a: a[1].update(tls_verified=False),
                     lambda a: a[1].update(requests=[]), lambda a: a[1].update(body_bytes={}),
                     lambda a: a[1]["requests"][1].update(method="GET"),
                     lambda a: a[4].append(deepcopy(a[4][0])), lambda a: a[4][0].update(phase="request_headers")]
        for mutation in mutations:
            args = self.fixture(); mutation(args)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ADAPTER.validate_case(*args)

    def test_cancellation_requires_native_cancel_before_upstream_eos(self):
        args = self.fixture("client_cancel")
        self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
        for mutation in (lambda a: a[3][1].update(close_reason="response_end_of_stream"),
                         lambda a: a[1]["frames"][0].update(target_eos_held=False),
                         lambda a: a[1]["frames"].pop(),
                         lambda a: a[1]["body_bytes"].update({"3": 10})):
            corrupted = deepcopy(args); mutation(corrupted)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ADAPTER.validate_case(*corrupted)

    def test_real_phase2_request_contains_post_and_entity(self):
        headers = ADAPTER.request_headers(443, "/phase2/target", "tx", "POST", b"probe", False)
        self.assertIn(b"POST", headers)
        self.assertIn(b"content-length", headers)
        self.assertIn(b"text/plain", headers)

    def test_hpack_length_and_frame_boundary(self):
        self.assertEqual(ADAPTER.hpack_string("a" * 127)[:2], bytes((127, 0)))
        self.assertEqual(ADAPTER.hpack_string("a" * 255)[:3], bytes((127, 128, 1)))
        self.assertEqual(ADAPTER.frame(3, 0, 3, b"1234"), b"\x00\x00\x04\x03\x00\x00\x00\x00\x031234")
        with self.assertRaises(ValueError):
            ADAPTER.frame(3, 0, 1 << 31)

    def test_json_evidence_rejects_duplicates_and_nonfinite_numbers(self):
        for value in ('{"same":1,"same":2}', '{"value":NaN}', '{"value":Infinity}'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ADAPTER.load_json(value)

    def test_reader_rejects_symlink_parent_leaf_and_hardlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            regular = root / "regular.jsonl"
            regular.write_text('{"event":"test"}\n')
            self.assertEqual(ADAPTER.read_records(regular), [{"event": "test"}])
            leaf = root / "link.jsonl"
            leaf.symlink_to(regular)
            with self.assertRaises(OSError):
                ADAPTER.read_records(leaf)
            parent = root / "alias"
            parent.symlink_to(root, target_is_directory=True)
            with self.assertRaises(OSError):
                ADAPTER.read_records(parent / "regular.jsonl")
            hardlink = root / "hardlink.jsonl"
            os.link(regular, hardlink)
            with self.assertRaises(ValueError):
                ADAPTER.read_records(hardlink)

    def test_strict_requires_both_actual_reset_and_native_action_correlation(self):
        args = self.fixture("phase4_strict")
        args[2][1].update(status=200, details="msconnector-ext-proc-late-decision")
        args[1]["status"]["3"] = 200
        args[3][1].update(late_action="strict_immediate_response_sent")
        args[4][0].update(rule_id=1100301)
        with self.assertRaises(ValueError):
            ADAPTER.validate_case(*args)
        args[1]["terminal"]["3"].update(type=3, reset_code=2)
        self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
        for incorrect_code in (0, 1, 7, 8):
            args[1]["terminal"]["3"]["reset_code"] = incorrect_code
            with self.subTest(incorrect_code=incorrect_code), self.assertRaises(ValueError):
                ADAPTER.validate_case(*args)
        args[1]["terminal"]["3"]["reset_code"] = 2
        args[2][1]["details"] = "foreign-action"
        with self.assertRaises(ValueError):
            ADAPTER.validate_case(*args)

    def test_additional_envoy_cases_require_body_and_digest(self):
        for case in ("phase2_allow", "phase4_off"):
            args = self.fixture(case)
            self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
            args[1]["body_sha256"]["3"] = "0" * 64
            with self.assertRaises(ValueError):
                ADAPTER.validate_case(*args)
        args = self.fixture("phase2_allow")
        args[3][1]["request_body_bytes"] = 0
        with self.assertRaises(ValueError):
            ADAPTER.validate_case(*args)

    def test_passive_sentinel_rejects_wrong_retained_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            log = root / "service.log"
            row = "Warning `RESPONSE_BODY' [id \"1100399\"] [unique_id \"target\"] [uri \"/phase4_off/target\"]\n"
            log.write_text(row)
            ADAPTER.validate_passive_sentinel(root, "target", "phase4_off")
            with self.assertRaises(ValueError):
                ADAPTER.validate_passive_sentinel(root, "foreign", "phase4_off")
            log.write_text(row + row)
            with self.assertRaises(ValueError):
                ADAPTER.validate_passive_sentinel(root, "target", "phase4_off")

    def raw_probe(self, chunks):
        from tests.runners.native_h2_probe import StatusDecoder, WireClient
        class RecordedSocket:
            def __init__(self): self.sent = []
            def recv(self, _limit): return chunks.pop(0)
            def sendall(self, value): self.sent.append(value)
        client = WireClient.__new__(WireClient)
        client.socket = RecordedSocket(); client.buffer = bytearray(); client.records = []
        client.header_stream = 0; client.header_block = bytearray(); client.status = {}
        client.bytes = {}; client.terminal = {}; client.decoder = StatusDecoder()
        return client

    def test_raw_h2_fragmented_headers_continuation_data_and_ack(self):
        wire = (ADAPTER.frame(4, 0, 0) + ADAPTER.frame(1, 0, 1, b"\x08\x03")
                + ADAPTER.frame(9, 4, 1, b"200") + ADAPTER.frame(0, 1, 1, b"probe"))
        client = self.raw_probe([wire[:5], wire[5:13], wire[13:]])
        try:
            for _ in range(3): client.poll()
            self.assertEqual(client.status, {1: 200})
            self.assertEqual(client.bytes, {1: 5})
            self.assertEqual(client.body_hashes[1].hexdigest(), hashlib.sha256(b"probe").hexdigest())
            self.assertEqual(client.terminal[1]["type"], 0)
            self.assertEqual(client.terminal[1]["flags"], 1)
            self.assertEqual(client.socket.sent[0], ADAPTER.frame(4, 1, 0))
            self.assertEqual(client.socket.sent[1], ADAPTER.frame(8, 0, 0, (5).to_bytes(4, "big")))
        finally:
            client.decoder.close()

    def test_raw_h2_interleaving_ambiguous_status_and_goaway_fail_closed(self):
        invalid = [ADAPTER.frame(1, 0, 1, b"\x88") + ADAPTER.frame(0, 0, 1, b"x"),
                   ADAPTER.frame(1, 4, 1, b"\x88\x88"), ADAPTER.frame(7, 0, 0),
                   ADAPTER.frame(3, 0, 3, b"bad")]
        for wire in invalid:
            client = self.raw_probe([wire])
            try:
                with self.subTest(wire=wire.hex()), self.assertRaises(ValueError): client.poll()
            finally:
                client.decoder.close()

    def test_private_runtime_root_rejects_traversal_and_symlink_ancestors(self):
        base = storage_root()
        with self.assertRaises(ValueError):
            ADAPTER.private_runtime_root(base / ".." / "outside")
        with tempfile.TemporaryDirectory(dir=base, prefix="envoy-runtime-control-") as temporary:
            root = Path(temporary)
            created = ADAPTER.private_runtime_root(root / "fresh")
            self.assertEqual(created.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(ValueError):
                ADAPTER.private_runtime_root(created)
            alias = root / "alias"
            alias.symlink_to(created, target_is_directory=True)
            with self.assertRaises((ValueError, OSError)):
                ADAPTER.private_runtime_root(alias / "escaped")
            self.assertFalse((created / "escaped").exists())

    def test_native_hpack_status_decoder(self):
        from tests.runners.native_h2_probe import StatusDecoder
        decoder = StatusDecoder()
        try:
            self.assertEqual(decoder.decode(b"\x88"), [200])
            self.assertEqual(decoder.decode(b"\x08\x03403"), [403])
            with self.assertRaises(ValueError):
                decoder.decode(b"\x88\x88")
        finally:
            decoder.close()


if __name__ == "__main__":
    unittest.main()
