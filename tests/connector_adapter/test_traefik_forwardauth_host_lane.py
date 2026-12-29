"""Pure/mocked original-host guards; no real sockets, signals or native runs."""
from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
import hashlib
import importlib
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from connector_native_tests import catalog_cases
from connector_native_tests.native_common import NativeLaneError
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import test_nginx_native_lane as nginx_tests


FRAMEWORK = Path(__file__).resolve().parents[2]
CASES = tuple(Path("tests/cases/no-crs-baseline") / (name + ".yaml") for name in (
    "deny_header_marker_403", "deny_request_body_marker_403"))
TOKEN = "a" * 64  # Synthetic protocol fixture, never a service capability.


def result_frame(payload):
    return b"MTP1\x01\x80\0\0" + struct.pack("!I", len(payload)) + payload


class Peer:
    def __init__(self, replies, credentials=(123, 10, 11), step=7):
        self.data = bytearray(replies)
        self.credentials = credentials
        self.step = step
        self.sent, self.timeouts, self.closed = [], [], False

    def getsockopt(self, *_args):
        return struct.pack("3i", *self.credentials)

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, value):
        self.sent.append(bytes(value))

    def recv(self, size):
        size = min(size, self.step, len(self.data))
        value = bytes(self.data[:size])
        del self.data[:size]
        return value

    def close(self):
        self.closed = True


def native_rows(selected, run="run", correlation="c" * 64):
    template = nginx_tests.NativeNginxEventTests.rows()[0]
    phases = (["request_headers", "logging"] if selected.phase == "phase1"
              else ["request_headers", "request_body", "logging"])
    rows, previous = [], 0
    for sequence, phase in enumerate(phases, 1):
        cleanup = phase == "logging"
        decision = sequence == len(phases) - 1
        row = deepcopy(template)
        row.update(connector="traefik", integration_mode="forwardAuth",
                   transaction_id="traefik-1", run_id=run,
                   transport_case_id=selected.case_id, connection_id=correlation,
                   connection_reused=False, phase=phase, sequence=sequence,
                   previous_event_hash=previous, actual_action="",
                   visible_http_status=0, cancelled=False, client_disconnected=False,
                   upstream_disconnected=False, connection_aborted=False,
                   event="transaction_cleanup" if cleanup else "engine_decision" if decision else "phase_complete",
                   status="blocked" if decision else "ok", cleanup_reason="normal" if cleanup else "",
                   method="" if cleanup else selected.document["request"]["method"],
                   uri="" if cleanup else selected.document["request"]["path"],
                   requested_action="deny" if decision else "none" if cleanup else "allow",
                   action="deny" if decision else "none" if cleanup else "allow",
                   rule_id=str(selected.expect["rule_id"]) if decision else "",
                   http_status=403 if decision else 0,
                   reason="ModSecurity rule requested an intervention" if decision else "",
                   body_bytes_seen=len(catalog_cases.core.request_body_bytes(selected.document)) if phase == "request_body" else 0,
                   body_bytes_inspected=len(catalog_cases.core.request_body_bytes(selected.document)) if phase == "request_body" else 0)
        row["event_hash"] = event_integrity_hash(row, previous)
        previous = row["event_hash"]
        rows.append(row)
    return rows


def rehash(rows):
    previous = 0
    for row in rows:
        row["previous_event_hash"] = previous
        row["event_hash"] = event_integrity_hash(row, previous)
        previous = row["event_hash"]
    return rows


class ForwardAuthHostContractTests(unittest.TestCase):
    def setUp(self):
        self.host = importlib.import_module("connector_native_tests.traefik_forwardauth_host")
        self.selected = catalog_cases.load_cases(list(CASES), FRAMEWORK)

    def test_exact_original_selector_materializes_both_definitions_without_rewriting(self):
        observed = self.host.select_cases(list(CASES), FRAMEWORK)
        self.assertIsNotNone(observed, "callable selector has not implemented the original host contract")
        self.assertEqual([x.binding() for x in observed], [x.binding() for x in self.selected])
        self.assertEqual([x.phase for x in observed], ["phase1", "phase2"])
        for selected in observed:
            selected.verify_unchanged()

    def test_unknown_duplicate_singleton_response_and_mixed_selections_refuse(self):
        for paths in ([], [CASES[0]], [CASES[0], CASES[0]], [*CASES, CASES[0]],
                      [CASES[0], Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")],
                      [CASES[0], Path("tests/cases/no-crs-baseline/deny_response_body_marker_403.yaml")]):
            with self.subTest(paths=paths), self.assertRaises(NativeLaneError):
                self.host.select_cases(paths, FRAMEWORK)

    def test_original_rules_audit_and_buffered_runtime_materialize_via_existing_preamble(self):
        preamble = FRAMEWORK / "tests/rules/no-crs-baseline.conf"
        for selected in self.selected:
            with self.subTest(case=selected.case_id), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result = self.host.materialize_original(selected, root, preamble)
                expected = (preamble.read_text() + selected.document["rules"]).replace(
                    "@@AUDIT_LOG@@", str(result["audit"])).replace("@@AUDIT_LOG_DIR@@", str(root / "audit"))
                self.assertEqual(result["rules"].read_text(), expected)
                self.assertIn("request_body_mode=buffered\n", result["config"].read_text())
                self.assertIn("response_body_mode=streaming\n", result["config"].read_text())
                self.assertEqual(result["preamble"]["sha256"], hashlib.sha256(preamble.read_bytes()).hexdigest())
                for path in (result["rules"], result["config"], result["audit"]):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual((root / "audit").stat().st_mode & 0o777, 0o700)

    def test_original_mutation_is_not_hidden_before_materialization(self):
        changed = deepcopy(self.selected[0])
        changed.document["request"]["headers"]["X-Modsec-Smoke"] = "changed"
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(NativeLaneError):
            self.host.materialize_original(changed, Path(directory), FRAMEWORK / "tests/rules/no-crs-baseline.conf")

    def test_host_config_uses_builtin_forwardauth_and_private_token_only(self):
        static, dynamic = self.host.host_config(Path("/private"), 12001, 12002, 12003, 12004, TOKEN)
        middleware = dynamic["http"]["middlewares"]
        auth = middleware["authorization"]["forwardAuth"]
        self.assertEqual(dynamic["http"]["routers"]["forwardauth"]["middlewares"],
                         ["private-reservation", "authorization"])
        self.assertTrue(auth["preserveRequestMethod"])
        self.assertTrue(auth["forwardBody"])
        self.assertEqual(auth["maxBodySize"], 4096)
        self.assertFalse(auth["trustForwardHeader"])
        self.assertNotIn("X-Request-ID", auth["authRequestHeaders"])
        self.assertIn("X-Msconnector-Trusted-Reservation", auth["authRequestHeaders"])
        self.assertNotIn("experimental", static)
        self.assertNotIn("plugin", json.dumps(dynamic))
        self.assertNotIn(TOKEN, json.dumps([x.document for x in self.selected]))
        self.assertFalse(static["providers"]["file"]["watch"])

    def test_bad_token_or_colliding_or_noninteger_ports_refuse(self):
        for token in ("", "g" * 64, "a" * 63, TOKEN + "\n"):
            with self.assertRaises(NativeLaneError):
                self.host.host_config(Path("/private"), 1, 2, 3, 4, token)
        for ports in ((1, 1, 3, 4), (True, 2, 3, 4), (0, 2, 3, 4), (65536, 2, 3, 4)):
            with self.assertRaises(NativeLaneError):
                self.host.host_config(Path("/private"), *ports, TOKEN)

    def test_existing_MTP1_reserve_bytes_and_denial_completion_are_exact(self):
        payload = b"\0\1r\0\1c\0\1n\0"
        self.assertEqual(self.host.reservation_frame("r", "c", "n"),
                         b"MTP1\x01\x01\0\0" + struct.pack("!I", len(payload)) + payload)
        self.assertEqual(self.host.decode_result(result_frame(b"\0" + TOKEN.encode()), 1), TOKEN)
        self.assertEqual(self.host.decode_result(result_frame(b"\0\x01\x93" + bytes(64)), 2), 403)

    def test_MTP1_invalid_identifier_framing_and_completion_refuse(self):
        for text in ("", "x" * 129, "r\n", "r/"):
            with self.assertRaises(NativeLaneError):
                self.host.reservation_frame(text, "c", "n")
        good = result_frame(b"\0" + TOKEN.encode())
        changed = [b"", good[:-1], good + b"x", b"FAIL" + good[4:],
                   good[:4] + b"\x02" + good[5:], good[:6] + b"\x01" + good[7:],
                   result_frame(b"\x01" + TOKEN.encode()), result_frame(b"\0" + b"g" * 64)]
        for frame in changed:
            with self.assertRaises(NativeLaneError):
                self.host.decode_result(frame, 1)
        for payload in (b"\0\0\xc8" + bytes(64), b"\0\x01\x93" + TOKEN.encode(), b"\1\x01\x93" + bytes(64)):
            with self.assertRaises(NativeLaneError):
                self.host.decode_result(result_frame(payload), 2)

    def test_fragmented_private_exchange_authenticates_actual_owner_and_closes(self):
        peer = Peer(result_frame(b"\0" + TOKEN.encode()) + result_frame(b"\0\x01\x93" + bytes(64)))
        reservation = self.host.Reservation(peer, (123, 10, 11), clock=lambda: 10)
        self.assertEqual(reservation.reserve("r", "c", "n"), TOKEN)
        self.assertEqual(reservation.query(), 403)
        self.assertEqual([x[5] for x in peer.sent], [1, 2])
        self.assertTrue(all(0 < value <= 1 for value in peer.timeouts))
        reservation.close()
        self.assertTrue(peer.closed)

    def test_wrong_owner_truncation_or_repeated_query_fail_closed(self):
        peer = Peer(b"", credentials=(124, 10, 11))
        with self.assertRaises(NativeLaneError):
            self.host.Reservation(peer, (123, 10, 11))
        self.assertTrue(peer.closed)
        peer = Peer(b"MTP1")
        reservation = self.host.Reservation(peer, (123, 10, 11))
        with self.assertRaises(NativeLaneError):
            reservation.reserve("r", "c", "n")
        self.assertTrue(peer.closed)
        peer = Peer(result_frame(b"\0" + TOKEN.encode()) + result_frame(b"\0\x01\x93" + bytes(64)))
        reservation = self.host.Reservation(peer, (123, 10, 11))
        reservation.reserve("r", "c", "n")
        reservation.query()
        with self.assertRaises(NativeLaneError):
            reservation.query()

    def test_original_five_second_TTL_cannot_be_extended_by_host_readiness(self):
        now = [0.0]
        peer = Peer(result_frame(b"\0" + TOKEN.encode()))
        reservation = self.host.Reservation(peer, (123, 10, 11), clock=lambda: now[0])
        reservation.reserve("r", "c", "n")
        now[0] = 4.9
        self.assertAlmostEqual(reservation.remaining(), 0.1)
        now[0] = 5.0
        with self.assertRaises(NativeLaneError):
            reservation.query()
        self.assertTrue(peer.closed)

    def test_original_native_ID_FNV_rules_and_normal_P5_are_verified(self):
        for selected in self.selected:
            result = self.host.verify_events(native_rows(selected), selected, "run", "c" * 64)
            self.assertEqual(result["transaction_id"], "traefik-1")
            self.assertEqual(result["normal_cleanups"], 1)
            self.assertEqual(result["events"], 2 if selected.phase == "phase1" else 3)

    def test_rehashed_wrong_native_semantics_and_missing_or_extra_TX_refuse(self):
        selected = self.selected[1]
        for field, value in (("rule_id", "992002"), ("phase", "response_body"),
                             ("http_status", 429), ("requested_action", "allow"),
                             ("method", "GET"), ("uri", "/auth"),
                             ("body_bytes_seen", 0), ("actual_action", "deny")):
            rows = native_rows(selected)
            rows[-2][field] = value
            with self.subTest(field=field), self.assertRaises(NativeLaneError):
                self.host.verify_events(rehash(rows), selected, "run", "c" * 64)
        for field, value in (("transaction_id", "mtp-123-1"), ("run_id", "other"),
                             ("transport_case_id", "other"), ("connection_id", "other"),
                             ("connection_reused", True), ("sequence", True)):
            rows = native_rows(selected)
            rows[0][field] = value
            with self.assertRaises(NativeLaneError):
                self.host.verify_events(rehash(rows), selected, "run", "c" * 64)
        original = native_rows(selected)
        for rows in (original[:-1], original + original[-1:], original + original):
            with self.assertRaises(NativeLaneError):
                self.host.verify_events(rows, selected, "run", "c" * 64)

    def test_integrity_or_error_cleanup_cannot_become_normal_P5(self):
        for field, value in (("cleanup_reason", "transaction_error"), ("status", "error"),
                             ("client_disconnected", True), ("cancelled", True)):
            rows = native_rows(self.selected[0])
            rows[-1][field] = value
            with self.assertRaises(NativeLaneError):
                self.host.verify_events(rehash(rows), self.selected[0], "run", "c" * 64)
        rows = native_rows(self.selected[0])
        rows[0]["event_hash"] ^= 1
        with self.assertRaises(NativeLaneError):
            self.host.verify_events(rows, self.selected[0], "run", "c" * 64)

    def test_missing_origin_evidence_never_becomes_zero(self):
        self.assertEqual(self.host.verify_origin({"requests": [], "errors": []}), 0)
        for state in (None, {}, {"requests": None, "errors": []},
                      {"requests": ["unexpected"], "errors": []}, {"requests": [], "errors": ["failed"]}):
            with self.assertRaises(NativeLaneError):
                self.host.verify_origin(state)

    def test_quota_readiness_or_MRC1_activity_cannot_hide_extra_authorization(self):
        line = "connector=traefik integration_mode=forwardAuth status=stopped accepted=1 completed=1 failed=0 observers=0 observer_frames=0 observer_errors=0 forced_shutdown=0"
        self.assertEqual(self.host.verify_controller(line)["completed"], 1)
        for changed in (line.replace("accepted=1", "accepted=2"), line.replace("completed=1", "completed=0"),
                        line.replace("observers=0", "observers=1"), line.replace("forced_shutdown=0", "forced_shutdown=1"), "", line + "\n" + line):
            with self.assertRaises(NativeLaneError):
                self.host.verify_controller(changed)

    def test_cleanup_requires_real_zero_exit_unforced_endpoints_threads_and_ports(self):
        record = {"host": {"exit_code": 0, "forced": False, "group_gone": True},
                  "service": {"exit_code": 0, "forced": False, "group_gone": True},
                  "origin_thread_gone": True, "origin_workers_gone": True,
                  "socket_paths_removed": True, "ports_gone": True}
        self.host.verify_cleanup(record)
        for key in ("origin_thread_gone", "origin_workers_gone", "socket_paths_removed", "ports_gone"):
            changed = deepcopy(record)
            changed[key] = False
            with self.assertRaises(NativeLaneError):
                self.host.verify_cleanup(changed)
        for field, value in (("exit_code", 1), ("forced", True), ("group_gone", False)):
            changed = deepcopy(record)
            changed["service"][field] = value
            with self.assertRaises(NativeLaneError):
                self.host.verify_cleanup(changed)
        with self.assertRaises(NativeLaneError):
            self.host.verify_cleanup({})

    def test_admin_readiness_is_control_HTTP_and_never_uses_frontend(self):
        response = mock.Mock(status=200)
        response.read.return_value = b'{"status":"enabled"}'
        connection = mock.Mock()
        connection.getresponse.return_value = response
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(self.host.http.client, "HTTPConnection", return_value=connection) as construct:
            records = self.host.ready_host(process, 12002, lambda: 1.0)
        construct.assert_called_once_with("127.0.0.1", 12002, timeout=0.3)
        connection.request.assert_called_once_with("GET", "/api/http/routers/forwardauth@file")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["scope"], "admin_control_http")

    def test_first_case_failure_stops_second_case_without_retry(self):
        lane = object.__new__(self.host.Lane)
        lane.selected = self.selected
        lane.receipt = {"cases": []}
        lane.build = mock.Mock()
        lane.run_case = mock.Mock(side_effect=NativeLaneError("fixture failure"))
        with self.assertRaises(NativeLaneError):
            lane.execute()
        lane.build.assert_called_once_with()
        lane.run_case.assert_called_once_with(0, self.selected[0])

    def test_unsupported_public_selection_refuses_before_lane_or_preparation(self):
        args = ["--case", str(CASES[0]), "--case", "tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml"]
        factory = mock.Mock()
        with mock.patch.object(self.host, "execution_args", return_value=SimpleNamespace(case=[Path(args[1]), Path(args[3])])):
            self.assertEqual(self.host.main([], lane_factory=factory), 1)
        factory.assert_not_called()

    def pipeline(self, directory, *, forwarded=False, observed=None, capture=None):
        root = Path(directory)
        lane = object.__new__(self.host.Lane)
        lane.directory = root
        lane.socket_root = root / "sockets"
        lane.socket_root.mkdir(mode=0o700)
        lane.preamble = FRAMEWORK / "tests/rules/no-crs-baseline.conf"
        lane.binary = root / "service"
        lane.args = SimpleNamespace(traefik_binary=root / "traefik")
        lane.environment = {}
        lane.receipt = {"cases": [], "artifacts": {"module": {}, "libmodsecurity": {}}}
        lane.stage, lane.bindings, lane.record_input = mock.Mock(), mock.Mock(), mock.Mock()
        lane.owner = mock.Mock(return_value=123)
        service = mock.Mock(pid=123, returncode=0)
        service.poll.return_value = None
        host = mock.Mock(pid=124)
        host.poll.return_value = None
        origin = mock.Mock(server_port=12003)
        origin.workers_gone.return_value = True
        origin.shutdown.side_effect = lambda: origin.state["requests"].extend(["unexpected"] if forwarded else [])
        thread = mock.Mock()
        thread.is_alive.return_value = False
        selected = self.selected[1]
        correlation = hashlib.sha256(f"{root.name}:0:123".encode()).hexdigest()
        rows = native_rows(selected, root.name, correlation)
        def launch(name, _command, case_dir, _environment):
            if name == "service":
                (case_dir / "service.stdout").write_text(
                    "connector=traefik integration_mode=forwardAuth listen=127.0.0.1:12004 status=ready\n"
                    "connector=traefik integration_mode=forwardAuth status=stopped accepted=1 completed=1 failed=0 observers=0 observer_frames=0 observer_errors=0 forced_shutdown=0\n")
                events = case_dir / "events.jsonl"
                events.write_text("".join(json.dumps(row) + "\n" for row in rows))
                events.chmod(0o600)
                return service
            return host
        lane.launch = mock.Mock(side_effect=launch)
        reservation = mock.Mock()
        reservation.reserve.return_value = TOKEN
        reservation.query.return_value = 403
        reservation.remaining.return_value = 1.0
        if observed is None:
            observed = {"status": 403, "body": b"request denied\n", "truncated": False, "body_length": 15}
        clean = {"exit_code": 0, "forced": False, "group_gone": True}
        finish = mock.Mock(return_value=clean)
        if capture is not None:
            capture.update(finish=finish, reservation=reservation)
        with ExitStack() as stack:
            for target, attribute, replacement in (
                (self.host.sdk, "OriginServer", mock.Mock(return_value=origin)),
                (self.host.sdk, "free_port", mock.Mock(side_effect=[12001, 12002, 12004])),
                (self.host.threading, "Thread", mock.Mock(return_value=thread)),
                (self.host.Reservation, "connect", mock.Mock(return_value=reservation)),
                (self.host, "ready_host", mock.Mock(return_value=[{"scope": "admin_control_http"}])),
                (self.host, "original_client", mock.Mock(return_value=observed)),
                (self.host, "finish_process", finish),
                (self.host, "ports_gone", mock.Mock(return_value=True)),
                (self.host.native_common, "_loaded_artifacts", mock.Mock(return_value={})),
                (self.host.catalog_cases, "assert_observation", mock.Mock(return_value=[])),
            ):
                stack.enter_context(mock.patch.object(target, attribute, replacement))
            result = lane.run_case(0, selected)
            self.host.original_client.assert_called_once_with(12001, selected)
            self.host.catalog_cases.assert_observation.assert_called_once()
        return result

    def test_complete_mocked_case_uses_original_client_assertions_and_real_materializer(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.pipeline(directory)
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["native"]["events"], 3)
            self.assertEqual(result["origin_dispatches"], 0)
            self.assertEqual(result["client"]["body_sha256"], hashlib.sha256(b"request denied\n").hexdigest())
            self.assertTrue((Path(directory) / "case-0/case-summary.json").is_file())

    def test_failed_client_status_and_framing_keep_actual_body_and_cleanup_while_failing(self):
        for status, truncated, body in ((404, False, b"actual missing route\n"),
                                        (502, False, b"actual gateway failure\n"),
                                        (403, True, b"actual incomplete denial")):
            with self.subTest(status=status, truncated=truncated), tempfile.TemporaryDirectory() as directory:
                observed = {"status": status, "truncated": truncated, "body": body,
                            "body_length": len(body)}
                capture = {}
                with self.assertRaises(NativeLaneError):
                    self.pipeline(directory, observed=observed, capture=capture)
                case_dir = Path(directory) / "case-0"
                result = json.loads((case_dir / "case-summary.json").read_text())
                self.assertIn("client", result, "failed actual HTTP observation must be retained")
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["client"]["status"], status)
                self.assertIs(result["client"]["truncated"], truncated)
                self.assertEqual(result["client"]["body_length"], len(body))
                self.assertEqual(result["client"]["body_sha256"], hashlib.sha256(body).hexdigest())
                self.assertEqual((case_dir / "body.bin").read_bytes(), body)
                self.assertEqual((case_dir / "body.bin").stat().st_mode & 0o777, 0o600)
                self.assertEqual(capture["finish"].call_count, 2)
                self.assertTrue(capture["reservation"].close.called)
                capture["reservation"].query.assert_not_called()
                self.assertTrue(result["cleanup"]["ports_gone"])
                self.assertNotIn("original_assertions_pass", result)

    def test_failed_origin_assertion_still_retains_case_summary_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(NativeLaneError):
                self.pipeline(directory, forwarded=True)
            summary = Path(directory) / "case-0/case-summary.json"
            self.assertTrue(summary.is_file(), "failed original observation must retain its raw case receipt")
            result = json.loads(summary.read_text())
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["origin_observation"]["requests"], ["unexpected"])
            self.assertTrue(result["cleanup"]["ports_gone"])

    def test_late_artifact_drift_remains_rejected_by_real_binding_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"first")
            lane = object.__new__(self.host.Lane)
            lane.inputs = {path: hashlib.sha256(b"first").hexdigest()}
            lane.receipt = {}
            with mock.patch.object(self.host.NativeLane, "bindings"):
                lane.bindings()
                path.write_bytes(b"changed")
                with self.assertRaises(NativeLaneError):
                    lane.bindings()

    def test_controller_interruption_returns_failure_and_retains_cleanup_without_real_signal(self):
        with tempfile.TemporaryDirectory() as directory:
            lane = SimpleNamespace(directory=Path(directory), receipt={"status": "NOT_RUN"},
                execute=mock.Mock(side_effect=SystemExit(143)), cleanup=mock.Mock(), bindings=mock.Mock())
            with mock.patch.object(self.host, "execution_args", return_value=SimpleNamespace(case=list(CASES))), \
                    mock.patch.object(self.host.signal, "signal"), \
                    mock.patch.object(self.host.signal, "setitimer", return_value=(0, 0)), \
                    mock.patch.object(self.host.os, "umask", return_value=0o022):
                self.assertEqual(self.host.main([], lane_factory=lambda _args: lane), 1)
            summary = json.loads((Path(directory) / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["reason"], "interrupted")
            self.assertEqual(summary["exit_code"], 1)
            lane.cleanup.assert_called_once_with()
            lane.bindings.assert_called_once_with()
