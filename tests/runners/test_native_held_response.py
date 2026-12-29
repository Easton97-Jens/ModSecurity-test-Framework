"""Negative controls for the opt-in physical-connection acceptance route."""
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from modsecurity_test_framework.runners import native_held_response_run as run
from modsecurity_test_framework.runners import native_held_wire as wire
from modsecurity_test_framework.runners import native_request_spool_run as spool


class PhysicalConnectionWitnessTests(unittest.TestCase):
    def invoke(self, mode, frames):
        seen, release = mock.Mock(), threading.Event()
        seen.wait.return_value = True
        client = mock.MagicMock()
        with mock.patch.object(wire.socket, "create_connection", return_value=client), \
                mock.patch.object(wire, "read_frame", side_effect=frames):
            try:
                return wire.check(12345, mode, seen, release)
            finally:
                self.assertTrue(release.is_set())

    def test_reset_or_goaway_without_physical_close_is_rejected(self):
        for kind in (3, 7):
            with self.subTest(kind=kind), self.assertRaises(TimeoutError):
                self.invoke("strict", [(kind, 0, 3, b""), socket.timeout("still open")])

    def test_strict_headers_or_data_before_close_are_rejected(self):
        for kind in (0, 1):
            with self.subTest(kind=kind), self.assertRaisesRegex(AssertionError, "leaked"):
                self.invoke("strict", [(kind, 0, 3, b"unexpected"), EOFError()])

    def test_truncated_frame_eof_or_reset_cannot_certify_strict(self):
        head = wire.frame(1, 0, 3, b'ab')[:9]
        variants = ([b'abc', b''], [head, b'a', b''], [head, ConnectionResetError()])
        for chunks in variants:
            client = mock.Mock()
            client.recv.side_effect = chunks
            with self.subTest(chunks=chunks), self.assertRaises(ValueError):
                wire.read_frame(client)

    def test_safe_requires_end_stream_for_neighbour_and_followup(self):
        frames = [(0, 1, 3, wire.MARKER), (0, 0, 1, wire.ORDINARY), (0, 0, 5, wire.ORDINARY)]
        with mock.patch.object(wire.time, 'monotonic', side_effect=[0, 1, 2, 3, 6]), \
                self.assertRaisesRegex(AssertionError, 'physical connection'):
            self.invoke('safe', frames)

    def test_safe_cannot_compare_absent_or_retired_sockets_as_same(self):
        retired = mock.Mock()
        retired.fileno.return_value = -1
        for sock in (None, retired):
            with self.subTest(sock=sock), self.assertRaises(AssertionError):
                run.live_socket(mock.Mock(sock=sock))

    def test_strict_physical_close_is_accepted(self):
        self.assertTrue(self.invoke("strict", [(7, 0, 0, b""), EOFError()])["physical_closed"])

    def test_safe_cannot_reconnect_after_rule(self):
        with self.assertRaisesRegex(AssertionError, "physical connection"):
            self.invoke("safe", [(0, 1, 3, wire.MARKER), EOFError()])

    def test_safe_requires_held_neighbour_and_same_connection_followup(self):
        result = self.invoke("safe", [(0, 1, 3, wire.MARKER), (0, 1, 1, wire.ORDINARY),
                                      (0, 1, 5, wire.ORDINARY)])
        self.assertFalse(result["physical_closed"])

    def test_safe_wrong_body_or_already_completed_neighbour_is_rejected(self):
        frames = ([(0, 1, 3, b"changed")],
                  [(0, 1, 1, wire.ORDINARY), (0, 1, 3, wire.MARKER)])
        for values in frames:
            with self.subTest(values=values), self.assertRaises(AssertionError):
                self.invoke("safe", values)


class HeldEventWitnessTests(unittest.TestCase):
    def event(self, mode, identity="tx-a"):
        return {"transaction_id": identity, "phase": "response_body", "rule_id": run.RULE_ID, "eos_seen": True,
                "response_committed": False, "late_intervention": False, "body_started": False,
                "actual_action": "log_only" if mode == "safe" else "abort_connection",
                "visible_http_status": 200 if mode == "safe" else 0,
                "connection_aborted": mode == "strict"}

    def test_client_close_with_wrong_or_missing_host_event_is_rejected(self):
        for values in ([], [self.event("strict")], [self.event("safe"), self.event("safe")]):
            with self.subTest(values=values):
                self.assertTrue(run.event_problems(values, "strict"))

    def test_committed_or_incomplete_events_cannot_certify_held_policy(self):
        for key, value in (("eos_seen", False), ("response_committed", True),
                           ("body_started", True), ("late_intervention", True),
                           ("visible_http_status", 200), ("connection_aborted", False)):
            events = [self.event("strict"), self.event("strict", "tx-b")]
            events[0][key] = value
            with self.subTest(key=key):
                self.assertTrue(run.event_problems(events, "strict"))

    def test_safe_and_strict_require_two_matching_real_rule_actions(self):
        for mode in ("safe", "strict"):
            with self.subTest(mode=mode):
                self.assertEqual(run.event_problems([self.event(mode), self.event(mode, "tx-b")], mode), [])

    def test_duplicate_or_unmapped_transactions_cannot_replace_h2_witness(self):
        variants = (([self.event('strict'), self.event('strict')], 'tx-a'),
                    ([self.event('strict'), self.event('strict', 'tx-b')], 'missing-h1'))
        for values, identity in variants:
            with self.subTest(values=values):
                self.assertTrue(run.event_problems(values, 'strict', identity))

    def test_interim_continue_eof_is_terminal(self):
        variants = (([b'HTTP/1.1 100 Continue\r\n\r\n'], True),
                    ([b''], False), ([b'HTTP/1.1 100 Continue\r\n', b''], False))
        for chunks, valid in variants:
            client = mock.Mock()
            client.recv.side_effect = chunks
            with self.subTest(valid=valid, chunks=chunks):
                if valid:
                    self.assertTrue(spool.interim_continue(client))
                else:
                    with self.assertRaises(EOFError):
                        spool.interim_continue(client)

    def test_backend_fence_waits_for_own_accepted_connection(self):
        for variant in ('only-fence', 'forbidden-host-before-fence', 'stale-ack'):
            backend = SimpleNamespace(server_port=1234, accepted=5, fence_path='/framework-fence/current')
            client = mock.Mock()
            reply = mock.Mock(status=204)
            reply.getheader.return_value = backend.fence_path if variant != 'stale-ack' else '/framework-fence/old'
            reply.read.return_value = b''

            def acknowledge():
                backend.accepted += 1
                if variant == 'forbidden-host-before-fence':
                    backend.accepted += 1
                return reply

            client.getresponse.side_effect = acknowledge
            with self.subTest(variant=variant), \
                    mock.patch.object(spool.http.client, 'HTTPConnection', return_value=client):
                if variant == 'stale-ack':
                    with self.assertRaises(AssertionError):
                        spool.backend_fence(backend, 5)
                else:
                    self.assertEqual(spool.backend_fence(backend, 5), variant == 'only-fence')
                client.close.assert_called_once()


    def test_phase2_engine_event_cannot_be_used_as_host_action(self):
        event = {"event": "engine_decision", "phase": "request_body", "rule_id": "1998801",
                 "requested_action": "deny", "http_status": 403, "actual_action": "",
                 "visible_http_status": 0, "transport_result": "not_observable", "eos_seen": True}
        self.assertTrue(spool.phase2_event_valid(event))
        for key, value in (("rule_id", "wrong"), ("eos_seen", False), ("actual_action", "deny"),
                           ("visible_http_status", 403), ("transport_result", "http_response")):
            with self.subTest(key=key):
                self.assertFalse(spool.phase2_event_valid({**event, key: value}))


if __name__ == "__main__":
    unittest.main()
