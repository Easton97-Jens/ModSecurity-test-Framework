"""Offline/socket fixture checks; these results do not qualify a host."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from adapters.lighttpd.harness import patched_strict_probe as probe
from adapters.lighttpd.harness import write_patched_lifecycle_results as writer
from adapters.lighttpd.tests.test_patched_event_validation import (
    safe_p4_event, write_lifecycle_inputs,
)


def fixtures():
    event = safe_p4_event(body_bytes_seen=probe.ENTITY_SIZE,
                          body_bytes_inspected=probe.ENTITY_SIZE,
                          transaction_id="lighttpd-10-1")
    event.update(actual_action="abort_connection", late_intervention_mode="strict",
                 connection_aborted=True, transport_result="connection_aborted", eos_seen=False)
    client = {
        "schema_version": 1, "evidence_type": "lighttpd_patched_strict_client",
        "transaction_id": "lighttpd-10-1", "visible_http_status": 200,
        "declared_body_bytes": probe.ENTITY_SIZE,
        "observed_body_bytes": len(probe.PREFIX),
        "prefix_observed_before_release": True, "eof_observed": True,
        "followup_status": 200, "followup_transaction_id": "lighttpd-10-2",
        "followup_eof_observed": True, "followup_body_bytes": len(probe.FOLLOWUP),
        "followup_declared_body_bytes": len(probe.FOLLOWUP),
        "followup_body_sha256": hashlib.sha256(probe.FOLLOWUP).hexdigest(),
        "body_payload_persisted": False,
    }
    backend = {"prefix_bytes": len(probe.PREFIX), "entity_bytes": probe.ENTITY_SIZE,
               "prefix_sent": True, "release_observed": True, "tail_sent": True,
               "followup_served": True, "followup_requests": 1,
               "followup_entity_bytes": len(probe.FOLLOWUP),
               "followup_body_sha256": hashlib.sha256(probe.FOLLOWUP).hexdigest(),
               "body_payload_persisted": False}
    return event, client, backend


def receive_request(connection):
    raw = bytearray()
    connection.settimeout(2)
    while not raw.endswith(b"\r\n\r\n"):
        chunk = connection.recv(1)
        if not chunk or len(raw) >= probe.HEADER_LIMIT:
            raise AssertionError("incomplete test request")
        raw.extend(chunk)


class StrictProbeTests(unittest.TestCase):
    def test_transaction_id_digits_remain_ascii_only(self):
        _, client, _ = fixtures()
        ascii_id = "lighttpd-123-456"
        self.assertEqual(probe.transaction_id({probe.TRANSACTION_HEADER: ascii_id}), ascii_id)
        self.assertEqual(writer.strict_transaction_identities(client),
                         (client["transaction_id"], client["followup_transaction_id"]))
        for identity in ("lighttpd-1١-2", "lighttpd-1-2٢", "lighttpd-1１-2",
                         "lighttpd-١-2", "lighttpd-1-٢"):
            with self.subTest(identity=identity):
                headers = {probe.TRANSACTION_HEADER: identity}
                with self.assertRaises(ValueError):
                    probe.transaction_id(headers)
                for field in ("transaction_id", "followup_transaction_id"):
                    invalid = dict(client, **{field: identity})
                    with self.assertRaises(ValueError):
                        writer.strict_transaction_identities(invalid)

    def test_correlated_abort_and_incomplete_eof_are_required(self):
        event, client, backend = fixtures()
        self.assertEqual(writer.validate_strict_observation([event], client, backend), event)
        for key, value in (("eof_observed", False), ("observed_body_bytes", probe.ENTITY_SIZE),
                           ("observed_body_bytes", True), ("prefix_observed_before_release", False),
                           ("followup_status", 500), ("followup_transaction_id", client["transaction_id"])):
            with self.subTest(key=key, value=value):
                invalid = dict(client, **{key: value})
                with self.assertRaises(ValueError):
                    writer.validate_strict_observation([event], invalid, backend)
        for key, value in (("transaction_id", "foreign"), ("actual_action", "log_only"),
                           ("connection_aborted", False), ("body_bytes_seen", probe.ENTITY_SIZE-1)):
            with self.subTest(event=key):
                with self.assertRaises(ValueError):
                    writer.validate_strict_observation([dict(event, **{key: value})], client, backend)
        with self.assertRaises(ValueError):
            writer.validate_strict_observation([event, copy.deepcopy(event)], client, backend)
        with self.assertRaises(ValueError):
            writer.validate_strict_observation([], client, backend)
        with self.assertRaises(ValueError):
            writer.validate_strict_observation([event], client, dict(backend, tail_sent=False))

    def test_later_target_or_followup_fault_cannot_be_dropped_by_projection(self):
        event, client, backend = fixtures()
        faults = ({"status": "error"}, *(
            {"transport_result": value} for value in (
                "engine_error", "host_error", "timeout", "short_write", "upstream_reset",
                "client_cancelled", "client_disconnected", "upstream_disconnected",
                "write_would_block")), {"cancelled": True})
        for identity in (client["transaction_id"], client["followup_transaction_id"]):
            for fault in faults:
                with self.subTest(identity=identity, fault=fault):
                    record = {"transaction_id": identity, **fault}
                    with self.assertRaisesRegex(ValueError, "observed technical failure"):
                        writer.validate_strict_observation([event, record], client, backend)
        self.assertEqual(writer.validate_strict_observation(
            [event, {"transaction_id": "unrelated", "status": "error"}], client, backend), event)

    def test_selected_strict_case_requires_all_evidence_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = argparse.Namespace(
                selected_case_ids="phase4_deny_after_commit_abort_strict",
                phase4_strict_events=None, phase4_strict_observation=None,
                phase4_strict_backend=None, phase4_strict_projected_events_output=None)
            with self.assertRaisesRegex(ValueError, "require Strict runtime evidence"):
                writer.prepare_strict_inputs(args, root, "current-run")
            args.phase4_strict_events = root / "events.jsonl"
            with self.assertRaisesRegex(ValueError, "supplied together"):
                writer.prepare_strict_inputs(args, root, "current-run")

    def test_backend_waits_for_client_acknowledgement_before_tail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            errors = []
            timeout = 10
            def run():
                try:
                    probe.serve(root, timeout)
                except BaseException as error:
                    errors.append(error)
            thread = threading.Thread(target=run, daemon=True)
            deadline = time.monotonic() + timeout
            thread.start()
            try:
                while not (root / "ready.json").exists():
                    self.assertFalse(errors, errors)
                    time.sleep(min(0.01, probe.remaining(deadline)))
                port = json.loads((root / "ready.json").read_text())["upstream_port"]
                with socket.create_connection(("127.0.0.1", port),
                                              timeout=probe.remaining(deadline)) as connection:
                    connection.sendall(b"GET /p4/barrier/strict HTTP/1.1\r\nHost: unit.test\r\n\r\n")
                    status, headers, _ = probe.read_headers(connection, deadline)
                    self.assertEqual(status, 200)
                    self.assertEqual(headers["content-length"], str(probe.ENTITY_SIZE))
                    body = probe.read_prefix(connection, deadline)
                    self.assertEqual(body, probe.PREFIX)
                    # Observe the published pause before checking that the backend
                    # withholds its tail until the client's acknowledgement.
                    while not (root / probe.PAUSED_FILE).exists():
                        self.assertFalse(errors, errors)
                        time.sleep(min(0.01, probe.remaining(deadline)))
                    connection.settimeout(min(0.05, probe.remaining(deadline)))
                    with self.assertRaises(TimeoutError):
                        connection.recv(1)
                    probe.acknowledge_prefix(root, deadline)
                    probe.read_body_to_eof(connection, deadline, body, probe.ENTITY_SIZE,
                                           "Strict fixture exceeded its declared entity")
                    if body != probe.PREFIX + probe.TAIL:
                        thread.join(max(0, deadline - time.monotonic()) + 1)
                        self.assertFalse(errors, errors)
                    self.assertEqual(body, probe.PREFIX + probe.TAIL)
                with socket.create_connection(("127.0.0.1", port),
                                              timeout=probe.remaining(deadline)) as connection:
                    connection.sendall(b"GET /p4/barrier/followup HTTP/1.1\r\nHost: unit.test\r\n\r\n")
                    status, headers, _ = probe.read_headers(connection, deadline)
                    body = bytearray()
                    probe.read_body_to_eof(connection, deadline, body, len(probe.FOLLOWUP),
                                           "Strict fixture exceeded its followup entity")
                    self.assertEqual(status, 200)
                    self.assertEqual(body, probe.FOLLOWUP)
                    self.assertEqual(headers["content-length"], str(len(probe.FOLLOWUP)))
            finally:
                active_error = sys.exception()
                thread.join(max(0, deadline - time.monotonic()) + 1)
                if active_error is not None:
                    if thread.is_alive():
                        active_error.add_note("Strict fixture thread did not terminate")
                    if errors:
                        active_error.add_note(f"Strict fixture backend errors: {errors!r}")
                else:
                    self.assertFalse(thread.is_alive(), "Strict fixture thread did not terminate")
                    self.assertFalse(errors, errors)
            self.assertTrue(json.loads((root / "backend.json").read_text())["tail_sent"])

    def run_probe_double(self, root, *, full=False, reset=False, followup_framing=None):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        server.settimeout(2)
        errors = []
        def run():
            try:
                target, _ = server.accept()
                with target:
                    receive_request(target)
                    target.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(probe.ENTITY_SIZE).encode()
                        + b"\r\nX-Msconnector-Host-Transaction-Id: lighttpd-10-1\r\nConnection: close\r\n\r\n" + probe.PREFIX)
                    probe.publish(root, "paused.json", {"prefix_sent": True, "prefix_bytes": len(probe.PREFIX)})
                    deadline = time.monotonic() + 2
                    while not (root / "release").exists():
                        if time.monotonic() >= deadline:
                            raise TimeoutError("unit release timeout")
                        time.sleep(0.01)
                    if reset:
                        target.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    elif full:
                        target.sendall(probe.TAIL)
                if not reset:
                    followup, _ = server.accept()
                    with followup:
                        receive_request(followup)
                        body = probe.FOLLOWUP
                        framing = followup_framing if followup_framing is not None else b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                        followup.sendall(b"HTTP/1.1 200 OK\r\n" + framing
                            + b"X-Msconnector-Host-Transaction-Id: lighttpd-10-2\r\nConnection: close\r\n\r\n" + body)
            except BaseException as error:
                errors.append(error)
            finally:
                server.close()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            result = probe.probe(root, server.getsockname()[1], 2)
        finally:
            thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors, errors)
        return result

    def test_probe_records_prefix_eof_and_distinct_followup(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = self.run_probe_double(Path(temporary))
            self.assertEqual(result["observed_body_bytes"], len(probe.PREFIX))
            self.assertTrue(result["eof_observed"])
            self.assertEqual(result["followup_status"], 200)
            self.assertFalse(result["body_payload_persisted"])

    def test_full_response_is_observed_and_rejected_by_contract(self):
        with tempfile.TemporaryDirectory() as temporary:
            client = self.run_probe_double(Path(temporary), full=True)
            event, _, backend = fixtures()
            self.assertEqual(client["observed_body_bytes"], probe.ENTITY_SIZE)
            with self.assertRaises(ValueError):
                writer.validate_strict_observation([event], client, backend)

    def test_followup_with_incomplete_or_transfer_encoded_framing_is_not_healthy(self):
        for framing in (b"Content-Length: 99\r\n", b"Transfer-Encoding: chunked\r\n"):
            with self.subTest(framing=framing), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with self.assertRaisesRegex(ValueError, "independent followup"):
                    self.run_probe_double(root, followup_framing=framing)
                self.assertFalse((root / "client.json").exists())

    def test_reset_does_not_publish_successful_eof(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(ConnectionResetError):
                self.run_probe_double(root, reset=True)
            self.assertFalse((root / "client.json").exists())

    def test_writer_publishes_only_the_selected_correlated_strict_row(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments, artifacts = write_lifecycle_inputs(
                root, [safe_p4_event()], selected_case_ids="phase4_deny_after_commit_abort_strict")
            event, client, backend = fixtures()
            for name, value in (("strict-events.jsonl", event), ("strict-client.json", client), ("strict-backend.json", backend)):
                (root / name).write_text(json.dumps(value) + "\n")
            arguments += ["--phase4-strict-events", str(root / "strict-events.jsonl"),
                "--phase4-strict-observation", str(root / "strict-client.json"),
                "--phase4-strict-backend", str(root / "strict-backend.json"),
                "--phase4-strict-projected-events-output", str(root / "strict-projection.jsonl"),
                "--runtime-output-root", str(root)]
            result = subprocess.run([sys.executable, writer.__file__, *arguments],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = [json.loads(line) for line in artifacts["output"].read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["case_id"], "phase4_deny_after_commit_abort_strict")
            self.assertEqual(rows[0]["actual_action"], "abort_connection")
            self.assertIs(rows[0]["eos_seen"], False)
            self.assertNotIn("end_of_stream_evaluation", rows[0])
            projection = json.loads((root / "strict-projection.jsonl").read_text())
            self.assertIs(projection["eos_seen"], False)
            self.assertNotIn("end_of_stream_evaluation", projection)
            self.assertEqual(rows[0]["transaction_ids"], [client["transaction_id"]])
            summary = json.loads(artifacts["summary"].read_text())
            self.assertEqual(summary["phase4_strict_observed_body_bytes"], len(probe.PREFIX))
            self.assertTrue(summary["phase4_strict_eof_observed"])


if __name__ == "__main__":
    unittest.main()
