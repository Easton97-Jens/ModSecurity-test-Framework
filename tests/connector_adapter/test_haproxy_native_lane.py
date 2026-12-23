"""Guards for actual Rust HAProxy source, physical and original-event receipts.

Event rows here are explicitly synthetic validator input, never runtime proof.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from connector_native_tests import haproxy_native as native
from modsecurity_test_framework.event_integrity import event_integrity_hash


class HAProxyBuildReviewTests(unittest.TestCase):
    def setUp(self):
        self.contract = {"version": "3.2.26", "sha256": "a" * 64, "source_url": "https://example.test/release.tar.gz"}
        self.binding = {"connector_rust_source_sha256": "b" * 64}
        self.review = {"schema_version": 1, "version": self.contract["version"],
            "archive_sha256": self.contract["sha256"], "source_url": self.contract["source_url"],
            "rust_source_sha256": self.binding["connector_rust_source_sha256"],
            "builder_sha256": "c" * 64, "c_plugin_copied": False, "source_patched": False,
            "http_executed": False, "clang_args": ["-DUSE_THREAD", "-DUSE_OPENSSL"]}

    def verify(self, review):
        native.verify_review(review, self.binding, self.contract, "c" * 64)

    def test_exact_native_source_and_non_http_build_receipt_is_accepted(self):
        self.verify(self.review)

    def test_changed_source_compiler_input_or_c_plugin_cannot_be_substituted(self):
        for key, value in (("version", "3.2.29"), ("rust_source_sha256", "d" * 64),
                ("builder_sha256", "e" * 64), ("c_plugin_copied", True),
                ("source_patched", True), ("http_executed", True), ("clang_args", ["-DUSE_THREAD"])):
            with self.subTest(key=key):
                review = dict(self.review, **{key: value})
                with self.assertRaises(native.NativeLaneError):
                    self.verify(review)


class HAProxyPhysicalEvidenceTests(unittest.TestCase):
    @staticmethod
    def observed(incomplete=False):
        return {"status": 200, "body": native.PREFIX + native.TAIL,
            "message_framing_complete": not incomplete,
            "first_byte_before_eos": True, "first_prefix_bytes": len(native.PREFIX)}

    def test_complete_safe_and_incomplete_native_limit_are_separate(self):
        for incomplete in (False, True):
            with self.subTest(incomplete=incomplete):
                native.verify_physical(self.observed(incomplete), body=native.PREFIX + native.TAIL,
                    late=True, incomplete=incomplete)

    def test_late_action_requires_observed_prefix_before_eos(self):
        for key, value in (("first_byte_before_eos", False), ("first_prefix_bytes", 0),
                ("body", b"foreign"), ("message_framing_complete", 1), ("status", 500)):
            with self.subTest(key=key):
                observed = dict(self.observed(), **{key: value})
                with self.assertRaises(native.NativeLaneError):
                    native.verify_physical(observed, body=native.PREFIX + native.TAIL, late=True)

    def test_complete_http_cannot_be_promoted_to_terminal_native_limit(self):
        with self.assertRaises(native.NativeLaneError):
            native.verify_physical(self.observed(), body=native.PREFIX + native.TAIL,
                late=True, incomplete=True)

    def test_a_terminal_stop_does_not_require_withheld_payload(self):
        observed = self.observed(True)
        native.verify_physical(observed, body=native.PREFIX + native.TAIL, late=True, incomplete=True)
        observed["body"] = native.PREFIX
        native.verify_physical(observed, body=native.PREFIX + native.TAIL, late=True, incomplete=True)


class HAProxyEventEvidenceTests(unittest.TestCase):
    @staticmethod
    def rows():
        fixture = Path(__file__).resolve().parents[2] / "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        base = json.loads(fixture.read_text())["common"][0]
        base.update(connector="haproxy", integration_mode="spoe-spop-agent", run_id="hpx-fixture",
            transaction_id="hpx-123-1", actual_action="", action="allow", requested_action="allow",
            rule_id="", client_disconnected=False, upstream_disconnected=False,
            connection_aborted=False, status="ok", event="phase_complete", cleanup_reason=None)
        rows = []
        for index, phase in enumerate(("request_headers", "request_body", "response_headers", "response_body", "logging"), 1):
            row = copy.deepcopy(base)
            row.update(phase=phase, sequence=index)
            if phase == "logging":
                row.update(event="transaction_cleanup", cleanup_reason="normal", eos_seen=True)
            rows.append(row)
        return HAProxyEventEvidenceTests.rehash(rows)

    @staticmethod
    def rehash(rows):
        previous = 0
        for row in rows:
            row["previous_event_hash"] = previous
            row["event_hash"] = previous = event_integrity_hash(row, previous)
        return rows

    def verify(self, rows, **overrides):
        expected = {"name": "allow", "phases": ["request_headers", "request_body", "response_headers", "response_body"], "action": None, "rule": None, "visible": 200}
        expected.update(overrides)
        return native.verify_events(rows, run_id="hpx-fixture", host_pid=123,
            expected={"hpx-123-1": expected})

    def test_original_global_projection_and_exactly_one_cleanup_are_required(self):
        self.assertEqual(self.verify(self.rows())[0]["cleanup_count"], 1)

    def test_changed_original_hash_and_missing_cleanup_are_rejected(self):
        rows = self.rows()
        rows[0]["event_hash"] ^= 1
        with self.assertRaises(native.NativeLaneError):
            self.verify(rows)
        with self.assertRaises(native.NativeLaneError):
            self.verify(self.rows()[:-1])

    def test_rehashed_wrong_host_or_run_cannot_substitute_native_provenance(self):
        for key, value in (("transaction_id", "hpx-124-1"), ("run_id", "foreign"),
                ("integration_mode", "c-reference"), ("upstream_disconnected", True)):
            with self.subTest(key=key):
                rows = self.rows()
                for row in rows: row[key] = value
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_rehashed_byte_replay_cannot_substitute_for_original_ingestion(self):
        rows = self.rows()
        for row in rows:
            if row["phase"] == "response_body":
                row.update(body_bytes_seen=6, body_bytes_inspected=6)
        rows = self.rehash(rows)
        self.verify(rows, response_bytes=6)
        for row in rows:
            if row["phase"] == "response_body": row["body_bytes_seen"] = 12
        with self.assertRaises(native.NativeLaneError):
            self.verify(self.rehash(rows), response_bytes=6)

    def test_actual_peer_cancel_requires_matching_typed_cause_flags_and_no_eos(self):
        for cause, flag in (("client_cancel", "client_disconnected"), ("upstream_disconnect", "upstream_disconnected")):
            with self.subTest(cause=cause):
                rows = self.rows()
                for row in rows[-2:]:
                    row.update(status="error", eos_seen=False, **{flag: True})
                rows[-2]["event"] = cause
                rows[-1]["cleanup_reason"] = cause
                self.verify(self.rehash(rows), error=cause, unfinished_response=True)
                rows[-2]["eos_seen"] = True
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows), error=cause, unfinished_response=True)


if __name__ == "__main__":
    unittest.main()
