'''Guards and actual HTTP reader behavior of the on-demand native NGINX lane.'''
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import socket
import copy
import json
import tempfile
import threading
import unittest

from connector_native_tests import nginx_native as native


@contextmanager
def response_fixture(response: bytes):
    errors = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)

    def serve():
        try:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(2)
                request = bytearray()
                while not request.endswith(b"\r\n\r\n"):
                    chunk = connection.recv(1024)
                    if not chunk or len(request) + len(chunk) > 16384:
                        raise ValueError("fixture request incomplete or too large")
                    request.extend(chunk)
                connection.sendall(response)
        except (OSError, ValueError) as error:
            errors.append(error)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()
        thread.join(timeout=3)
        if thread.is_alive():
            raise AssertionError("fixture server survived cleanup")
        if errors:
            raise AssertionError("fixture server failed") from errors[0]


class NativeNginxReaderTests(unittest.TestCase):
    def test_bounded_read_detects_short_content_length_without_incomplete_read_exception(self):
        with response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n") as port:
            result = native._request(port)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["body"], b"")
        self.assertTrue(result["truncated"])

    def test_complete_response_and_head_have_distinct_body_expectations(self):
        with response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello") as port:
            result = native._request(port)
        self.assertEqual(result["body"], b"hello")
        self.assertFalse(result["truncated"])
        with response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n") as port:
            result = native._request(port, method="HEAD")
        self.assertEqual(result["body"], b"")
        self.assertFalse(result["truncated"])

    def test_nginx_paths_are_literal_and_absolute(self):
        self.assertEqual(native._quote(Path("/external/native path")), '"/external/native path"')
        for path in ("relative", "/external/$variable", "/external/quote\"", "/external/line\nnext",
                     "/external/semicolon;", "/external/{block}", "/external/back\\slash"):
            with self.subTest(path=path):
                with self.assertRaises(native.NativeLaneError):
                    native._quote(Path(path))

    def test_artifact_identity_rejects_symlinks_and_writable_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "module.so"
            artifact.write_bytes(b"fixture")
            artifact.chmod(0o600)
            observed = native._artifact(artifact)
            self.assertEqual(len(observed["sha256"]), 64)
            link = root / "link.so"
            link.symlink_to(artifact)
            with self.assertRaises(native.NativeLaneError):
                native._artifact(link)
            artifact.chmod(0o666)
            with self.assertRaises(native.NativeLaneError):
                native._artifact(artifact)


class NativeNginxEventTests(unittest.TestCase):
    @staticmethod
    def rows(pid=123):
        # The public Common fixture supplies the complete event schema. The
        # scenarios below exercise provenance/lifecycle validation, rather than
        # introducing another independent hash implementation.
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        fixture = Path(__file__).resolve().parents[2] / "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        start = json.loads(fixture.read_text())["common"][0]
        start.update(connector="nginx", integration_mode="native-nginx-http-module",
                     run_id="native-fixture", transaction_id=f"ngx-{pid}-1",
                     phase="request_headers", previous_event_hash=0, sequence=1)
        start["event_hash"] = event_integrity_hash(start, 0)
        cleanup = copy.deepcopy(start)
        cleanup.update(event="transaction_cleanup", phase="logging", status="ok",
                       cleanup_reason="normal", action="none", requested_action="none",
                       sequence=2, previous_event_hash=start["event_hash"])
        cleanup["event_hash"] = event_integrity_hash(cleanup, start["event_hash"])
        return [start, cleanup]

    def test_interleaved_worker_chains_preserve_separate_transaction_sequences(self):
        first, second = self.rows(), self.rows(456)
        groups = native._validate_events(
            [first[0], second[0], first[1], second[1]], "native-fixture", {123, 456})
        self.assertEqual(set(groups), {"ngx-123-1", "ngx-456-1"})

    def test_trusted_run_and_actual_worker_provenance_are_required(self):
        for run, workers in (("different-run", {123}), ("native-fixture", {456})):
            with self.subTest(run=run, workers=workers):
                with self.assertRaises(native.NativeLaneError):
                    native._validate_events(self.rows(), run, workers)

    def test_payload_mutation_and_missing_chain_predecessor_fail(self):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        rows = self.rows()
        rows[0]["http_status"] = 451
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows, "native-fixture", {123})
        rows = self.rows()
        rows[0]["previous_event_hash"] = 81
        rows[0]["event_hash"] = event_integrity_hash(rows[0], 81)
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows, "native-fixture", {123})

    def test_missing_and_duplicate_cleanup_fail(self):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        rows = self.rows()
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows[:1], "native-fixture", {123})
        duplicate = copy.deepcopy(rows[-1])
        duplicate.update(sequence=3, previous_event_hash=rows[-1]["event_hash"])
        duplicate["event_hash"] = event_integrity_hash(duplicate, duplicate["previous_event_hash"])
        with self.assertRaises(native.NativeLaneError):
            native._validate_events([*rows, duplicate], "native-fixture", {123})

    def test_sequence_gap_fails_even_with_a_valid_record_hash(self):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        rows = self.rows()
        rows[-1]["sequence"] = 3
        rows[-1]["event_hash"] = event_integrity_hash(rows[-1], rows[-1]["previous_event_hash"])
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows, "native-fixture", {123})


if __name__ == "__main__":
    unittest.main()
