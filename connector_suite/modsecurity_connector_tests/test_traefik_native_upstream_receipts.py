from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import connector_root, load_source, source_path

runner = load_source(source_path("connectors/traefik/scripts/runtime_native_smoke.py", root=connector_root()))


class NativeUpstreamReceiptsTest(unittest.TestCase):
    def start_fixture(self, directory):
        receipts = runner.NativeUpstreamReceipts(directory, "fixture-run", "a" * 40, "b" * 40)
        state = runner.UpstreamState(upstream_receipts=receipts)
        server = runner.ReceiptThreadingHTTPServer(("127.0.0.1", 0), runner.upstream_handler(state), receipts)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return receipts, state, server, thread

    def stop_fixture(self, receipts, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        return receipts.finalize(server, thread)

    def request(self, server, transaction="request-one"):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            connection.request("POST", "/private?token=fixture-only", body=b"fixture-only-body",
                               headers={"X-Request-Id": transaction, "Authorization": "Bearer fixture-only"})
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_real_request_receipt_binds_fixture_identity_and_terminal_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            receipts, _, server, thread = self.start_fixture(directory)
            receipts.register("request-one", "allow_without_marker", True)
            try:
                self.assertEqual(self.request(server), 200)
            finally:
                complete = self.stop_fixture(receipts, server, thread)
            self.assertTrue(complete)
            raw = (directory / runner.UPSTREAM_RECEIPTS_NAME).read_bytes()
            events = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual([row["event"] for row in events], ["connection_opened", "request_started",
                             "request_received", "response_write", "request_finished", "connection_closed"])
            request_events = [row for row in events if "transaction_id" in row]
            self.assertTrue(all(row["run_id"] == "fixture-run" and row["transaction_id"] == "request-one"
                                and row["case_id"] == "allow_without_marker" for row in request_events))
            self.assertEqual(request_events[1]["received_body_bytes"], len(b"fixture-only-body"))
            self.assertTrue(request_events[2]["response_write_complete"])
            terminal = json.loads((directory / runner.UPSTREAM_TERMINAL_NAME).read_bytes())
            self.assertEqual(terminal["events_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertTrue(terminal["cleanup_verified"])
            self.assertTrue(terminal["identity_inventory_verified"])
            self.assertFalse(terminal["canonical_evidence"])
            for private in (b"fixture-only", b"Authorization", b"private?token", b"native-traefik-first-chunk"):
                self.assertNotIn(private, raw)

    def test_missing_registered_request_cannot_be_promoted(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts, _, server, thread = self.start_fixture(Path(temporary))
            receipts.register("request-one", "allow_without_marker", True)
            self.assertFalse(self.stop_fixture(receipts, server, thread))
            self.assertEqual(receipts.requests, {})

    def test_duplicate_or_foreign_request_cannot_supply_a_second_receipt(self):
        for variant in ("duplicate", "foreign", "blocked"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                receipts, _, server, thread = self.start_fixture(Path(temporary))
                receipts.register("request-one", "allow_without_marker", variant != "blocked")
                try:
                    if variant == "duplicate":
                        self.assertEqual(self.request(server), 200)
                    self.assertEqual(self.request(server, "foreign" if variant == "foreign" else "request-one"), 400)
                finally:
                    complete = self.stop_fixture(receipts, server, thread)
                self.assertFalse(complete)
                self.assertEqual(len(receipts.requests), 1 if variant == "duplicate" else 0)

    def test_streaming_p2_contact_retains_identity_partial_bytes_and_unattested_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            receipts, _, server, thread = self.start_fixture(directory)
            receipts.register_streaming_rejection("traefik-native-p2-deny", "deny_request_body_marker_403")
            connection = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
            try:
                connection.sendall(b"POST / HTTP/1.1\r\nHost: fixture\r\nX-Request-Id: traefik-native-p2-deny\r\nContent-Length: 26\r\nConnection: close\r\n\r\nn")
                connection.shutdown(socket.SHUT_WR)
                while connection.recv(4096):
                    pass
            finally:
                connection.close()
                event = {**receipts.context, "transaction_id": "traefik-native-p2-deny",
                         "phase": "request_body", "status": "blocked", "requested_action": "deny",
                         "actual_action": "deny", "visible_http_status": 403, "rule_id": "1100101"}
                receipts.confirm_streaming_rejection("traefik-native-p2-deny", 403, event, "1100101")
                complete = self.stop_fixture(receipts, server, thread)
            self.assertTrue(complete)
            self.assertNotIn("blocked_request_reached_upstream", receipts.errors)
            events = [json.loads(line) for line in (directory / runner.UPSTREAM_RECEIPTS_NAME).read_bytes().splitlines()]
            observed = next(row for row in events if row["event"] == "streaming_rejection_received")
            self.assertEqual(observed["transaction_id"], "traefik-native-p2-deny")
            self.assertEqual(observed["case_id"], "deny_request_body_marker_403")
            self.assertEqual(observed["received_body_bytes"], 1)
            self.assertEqual(observed["received_body_sha256"], hashlib.sha256(b"n").hexdigest())
            self.assertEqual(observed["terminal_reason"], "peer_closed")
            self.assertFalse(observed["body_complete"])
            self.assertFalse(observed["deny_order_attested"])
            finished = next(row for row in events if row["event"] == "streaming_rejection_finished")
            self.assertEqual(finished["connection_id"], observed["connection_id"])
            self.assertEqual(finished["response_bytes_written"], 0)
            self.assertTrue(finished["handler_returned"])
            terminal = json.loads((directory / runner.UPSTREAM_TERMINAL_NAME).read_bytes())
            self.assertTrue(terminal["cleanup_verified"])
            self.assertTrue(terminal["identity_inventory_verified"])

    def test_streaming_rejection_cannot_admit_foreign_case_or_duplicate_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts, _, server, thread = self.start_fixture(Path(temporary))
            try:
                with self.assertRaises(RuntimeError):
                    receipts.register_streaming_rejection("request-one", "allow_without_marker")
                receipts.register_streaming_rejection("traefik-native-p2-deny", "deny_request_body_marker_403")
                with self.assertRaises(http.client.RemoteDisconnected):
                    self.request(server, "traefik-native-p2-deny")
                self.assertEqual(self.request(server, "traefik-native-p2-deny"), 400)
            finally:
                complete = self.stop_fixture(receipts, server, thread)
            self.assertFalse(complete)
            self.assertIn("duplicate_request_identity", receipts.errors)
            self.assertIn("invalid_streaming_rejection_body", receipts.errors)

    def test_streaming_rejection_requires_exact_client_and_engine_deny(self):
        for field, value in (("run_id", "foreign-run"), ("transaction_id", "foreign-request"),
                             ("phase", "response_body"), ("actual_action", "allow"),
                             ("visible_http_status", 200), ("rule_id", "1100201"),
                             ("requested_action", "allow"), ("status", "allowed")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                receipts = runner.NativeUpstreamReceipts(Path(temporary), "fixture-run", "a" * 40, "b" * 40)
                receipts.register_streaming_rejection("traefik-native-p2-deny", "deny_request_body_marker_403")
                event = {"run_id": "fixture-run", "transaction_id": "traefik-native-p2-deny",
                         "phase": "request_body", "status": "blocked", "requested_action": "deny",
                         "actual_action": "deny", "visible_http_status": 403, "rule_id": "1100101",
                         "integration_mode": "native-traefik-middleware", field: value}
                try:
                    with self.assertRaises(RuntimeError):
                        receipts.confirm_streaming_rejection("traefik-native-p2-deny", 403, event, "1100101")
                    self.assertIn("streaming_rejection_deny_mismatch", receipts.errors)
                finally:
                    receipts.close_receipt_fd()

    def test_streaming_rejection_invalid_prefix_timeout_or_missing_deny_cannot_pass(self):
        for mutation in ("prefix", "timeout", "missing_deny"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                receipts = runner.NativeUpstreamReceipts(Path(temporary), "fixture-run", "a" * 40, "b" * 40)
                receipts.register_streaming_rejection("traefik-native-p2-deny", "deny_request_body_marker_403")
                transaction = "traefik-native-p2-deny"
                receipts.requests[transaction] = {"identity": {"transaction_id": transaction,
                    "request_id": transaction, "case_id": "deny_request_body_marker_403", "connection_id": "connection-one"},
                    "received": False, "finished": False, "streaming_rejection_observation": True}
                digest = hashlib.sha256(b"wrong" if mutation == "prefix" else b"n").hexdigest()
                try:
                    receipts.streaming_rejection_received(transaction, len(runner.P2_BODY), 1,
                        digest, "read_timeout" if mutation == "timeout" else "peer_closed")
                    receipts.finished(transaction, {"response_status": 0, "response_bytes_written": 0,
                        "response_write_complete": False, "terminal_reason": "streaming_rejection_observed"})
                    self.assertFalse(receipts.request_complete(transaction, receipts.requests[transaction]))
                    if mutation != "missing_deny":
                        self.assertIn("invalid_streaming_rejection_body", receipts.errors)
                    with self.assertRaises(RuntimeError):
                        receipts.streaming_rejection_received(transaction, len(runner.P2_BODY), 1, digest, "peer_closed")
                finally:
                    receipts.close_receipt_fd()

    def test_incomplete_request_body_is_retained_as_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts, _, server, thread = self.start_fixture(Path(temporary))
            receipts.register("request-one", "allow_without_marker", True)
            connection = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
            try:
                connection.sendall(b"POST / HTTP/1.1\r\nHost: fixture\r\nX-Request-Id: request-one\r\nContent-Length: 4\r\nConnection: close\r\n\r\nx")
                connection.shutdown(socket.SHUT_WR)
                while connection.recv(4096):
                    pass
            finally:
                connection.close()
                complete = self.stop_fixture(receipts, server, thread)
            self.assertFalse(complete)
            self.assertIn("incomplete_request_body", receipts.errors)

    def test_premature_fixture_stop_cannot_claim_clean_request_close(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts, _, server, thread = self.start_fixture(Path(temporary))
            receipts.register("request-one", "allow_without_marker", True)
            connection = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
            try:
                connection.sendall(b"POST / HTTP/1.1\r\nHost: fixture\r\nX-Request-Id: request-one\r\nContent-Length: 4\r\n\r\nx")
                deadline = time.monotonic() + 3
                while "request-one" not in receipts.requests and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIn("request-one", receipts.requests)
                self.assertFalse(self.stop_fixture(receipts, server, thread))
                self.assertIn("connection_required_forced_close", receipts.errors)
            finally:
                connection.close()

    def test_context_and_request_registry_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for run_id, parent, framework in (("", "a" * 40, "b" * 40),
                                              ("fixture-run", "wrong", "b" * 40)):
                with self.subTest(run=run_id), self.assertRaises(RuntimeError):
                    runner.NativeUpstreamReceipts(directory, run_id, parent, framework)
            receipts, _, server, thread = self.start_fixture(directory)
            try:
                receipts.register("request-one", "allow_without_marker", True)
                with self.assertRaises(RuntimeError):
                    receipts.register("request-one", "another_case", True)
                for transaction, case_id, allowed in (("foreign\nheader", "allow", True),
                                                       ("request-two", "bad/case", True),
                                                       ("request-two", "allow", 1)):
                    with self.subTest(transaction=transaction), self.assertRaises(RuntimeError):
                        receipts.register(transaction, case_id, allowed)
            finally:
                self.assertFalse(self.stop_fixture(receipts, server, thread))

    def test_incomplete_response_write_cannot_supply_a_pass_terminal(self):
        for reason in ("short_write", "peer_disconnected", "barrier_timeout"):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as temporary:
                receipts, _, server, thread = self.start_fixture(Path(temporary))
                receipts.register("request-one", "allow_without_marker", True)
                failed = {"response_status": 200, "response_bytes_written": 0,
                          "response_write_complete": False, "terminal_reason": reason}
                try:
                    with mock.patch.object(runner, "write_upstream_response_chunks", return_value=failed):
                        with self.assertRaises(http.client.IncompleteRead):
                            self.request(server)
                finally:
                    complete = self.stop_fixture(receipts, server, thread)
                self.assertFalse(complete)
                self.assertTrue(receipts.requests["request-one"]["finished"])
                self.assertFalse(receipts.requests["request-one"]["response_complete"])
                self.assertIn("incomplete_response_write", receipts.errors)

    def test_claimed_completion_with_failure_reason_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts, _, server, thread = self.start_fixture(Path(temporary))
            receipts.register("request-one", "allow_without_marker", True)
            contradictory = {"response_status": 200, "response_bytes_written": 1,
                             "response_write_complete": True, "terminal_reason": "short_write"}
            try:
                with mock.patch.object(runner, "write_upstream_response_chunks", return_value=contradictory):
                    with self.assertRaises(http.client.IncompleteRead):
                        self.request(server)
            finally:
                complete = self.stop_fixture(receipts, server, thread)
            self.assertFalse(complete)
            self.assertIn("incomplete_response_write", receipts.errors)

    def test_short_upstream_write_cannot_claim_full_response(self):
        handler = mock.Mock()
        handler.wfile.write.return_value = 1
        result = runner.write_upstream_response_chunks(handler, runner.UpstreamState(), (b"ab", b"cd"), False)
        self.assertEqual(result["response_bytes_written"], 1)
        self.assertFalse(result["response_write_complete"])
        self.assertEqual(result["terminal_reason"], "short_write")

    def test_setup_abort_closes_descriptor_and_records_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts = runner.NativeUpstreamReceipts(Path(temporary), "fixture-run", "a" * 40, "b" * 40)
            receipts.abort()
            self.assertTrue(receipts.closed)
            terminal = json.loads((Path(temporary) / runner.UPSTREAM_TERMINAL_NAME).read_bytes())
            self.assertEqual(terminal["status"], "FAIL")
            self.assertFalse(terminal["cleanup_verified"])
            with self.assertRaises(RuntimeError):
                receipts.event("request_started")

    def test_upstream_write_failure_reports_only_accepted_bytes(self):
        handler = mock.Mock()
        handler.wfile.write.side_effect = BrokenPipeError()
        result = runner.write_upstream_response_chunks(handler, runner.UpstreamState(), (b"a", b"b"), False)
        self.assertEqual(result["response_bytes_written"], 0)
        self.assertFalse(result["response_write_complete"])
        self.assertEqual(result["terminal_reason"], "peer_disconnected")


if __name__ == "__main__":
    unittest.main()
