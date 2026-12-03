"""Reject contradictory native lifecycle evidence for both P4 allow adapters."""
from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest

from modsecurity_connector_tests import test_traefik_canonical_collection as fixtures
from modsecurity_test_framework.traefik_sentinel_proof import verify


ADAPTERS = (("traefik_native_h1_v1", "native-traefik-middleware"),
            ("traefik_mrc1_h1_v1", "forwardAuth"))


class TraefikSentinelConflictTest(unittest.TestCase):
    def fixture(self, root, mode):
        row = {"run_id": fixtures.RUN, "source_revision": fixtures.REVISION,
               "case_id": "traefik_phase4_allow_sentinel", "request_id": "native-sentinel",
               "transaction_id": "native-sentinel", "actual_status": 200,
               "integration_mode": mode}
        return row, fixtures.sentinel_fixture(root, row)

    def test_clean_native_completion_and_foreign_failure_stay_distinct(self):
        for _, mode in ADAPTERS:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                row, events = self.fixture(root, mode)
                events.insert(0, {**events[0], "transaction_id": "foreign",
                                  "event": "engine_decision", "status": "blocked",
                                  "requested_action": "deny"})
                original = copy.deepcopy(events)
                witness = verify(row, root, events)
                self.assertEqual(witness["requested_action"], "allow")
                self.assertEqual(witness["transaction_id"], row["transaction_id"])
                self.assertEqual(events, original)

    def test_disruptive_decisions_cannot_be_hidden_by_later_allow_cleanup(self):
        mutations = (
            {"event": "engine_decision", "status": "blocked", "requested_action": "deny"},
            {"event": "engine_decision", "status": "ok", "requested_action": "allow"},
            {"event": "phase4_intervention"},
            {"event": "rule_block"}, {"event": "rule_redirect"},
            {"event": "rule_rate_limit"}, {"event": "enforce"},
            {"event": "host_action", "requested_action": "deny", "actual_action": "log_only"},
            {"event": "host_action", "actual_action": "abort_connection"},
            {"event": "host_action", "action": "reset_stream"},
        )
        for _, mode in ADAPTERS:
            for mutation in mutations:
                for position in (0, 2):
                    with self.subTest(mode=mode, mutation=mutation, position=position), tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        row, events = self.fixture(root, mode)
                        events.insert(position, {**events[0], **mutation})
                        with self.assertRaisesRegex(ValueError, "contradict"):
                            verify(row, root, events)

    def test_terminal_failure_cannot_be_hidden_by_allow_cleanup(self):
        mutations = (
            {"event": "connector_error", "phase": "logging"},
            {"event": "engine_timeout"}, {"event": "engine_unavailable"},
            {"event": "invalid_engine_response"}, {"event": "protocol_error"},
            {"event": "client_cancel"}, {"event": "upstream_disconnect"},
            {"event": "unknown", "status": "error"},
            {"event": "host_action", "connection_aborted": True},
            {"event": "host_action", "cancelled": True},
            {"event": "host_action", "client_disconnected": True},
            {"event": "host_action", "upstream_disconnected": True},
        )
        for _, mode in ADAPTERS:
            for mutation in mutations:
                with self.subTest(mode=mode, mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    row, events = self.fixture(root, mode)
                    events.append({**events[0], **mutation})
                    with self.assertRaisesRegex(ValueError, "contradict"):
                        verify(row, root, events)

    def test_collector_refuses_reproduced_disruptive_allow_witness(self):
        collector_test = fixtures.TraefikCanonicalCollectionTest()
        for profile, mode in ADAPTERS:
            def conflict(events):
                sentinel = next(event for event in events
                                if event.get("transaction_id") == "fixture-traefik_phase4_allow_sentinel")
                return [{**sentinel, "event": "engine_decision", "status": "blocked",
                         "requested_action": "deny"}, *events]
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                with self.assertRaisesRegex(ValueError, "contradict"):
                    collector_test.collect(Path(temporary), profile, mode, conflict)


if __name__ == "__main__":
    unittest.main()
