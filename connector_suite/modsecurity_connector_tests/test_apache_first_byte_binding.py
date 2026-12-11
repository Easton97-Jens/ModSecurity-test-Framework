"""Synthetic Apache first-byte invocation contracts without host attestation."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_test_framework.connector_context import load_source, source_path, test_root
from modsecurity_test_framework.storage import storage_root
from modsecurity_test_framework.runners import case_cli
from modsecurity_connector_tests.test_collect_no_crs_source_helpers import COLLECTOR

WRITER = load_source(source_path("ci/runtime/lifecycle/write-first-byte-source-results.py"))


class ApacheFirstByteRequestBindingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="apache-first-byte-binding-", dir=storage_root(),
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.case = test_root() / "tests/cases/no-crs-baseline/full-lifecycle/phase4_first_byte_before_response_end.yaml"
        self.log = self.root / "phase4.log"
        self.window = self.root / "request-window.json"
        self.status = self.root / "first-byte-status.txt"
        self.evidence = self.root / "first-byte.json"
        self.output = self.root / "source.jsonl"
        self.run_id = "apache-first-byte-run"
        self.revision = "a" * 40
        self.log.write_text("")
        self.status.write_text("200")
        self.snapshot = {
            "evidence_type": "synchronized_first_byte", "evidence_origin": "real_host",
            "promotion_eligible": True, "outcome": "PASS", "body_payload_persisted": False,
            "first_byte_before_response_end": True, "client_first_byte_received": True,
            "first_chunk_size": 17, "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False,
            "upstream_response_finished_at_first_byte": False,
            "no_full_response_buffering": True, "connector_owned_full_response_buffer": False,
            "response_committed": True, "body_bytes_seen": 44, "body_bytes_inspected": 44,
        }
        self.evidence.write_text(json.dumps(self.snapshot))
        self.event = {
            "connector": "apache", "event": "phase4_intervention", "phase": "response_body",
            "transaction_id": "actual-host-transaction", "method": "GET",
            "uri": "/no-crs/full-lifecycle/first-byte", "rule_id": "1100301",
            "http_status": 403, "requested_action": "deny", "actual_action": "log_only",
            "response_committed": True, "body_bytes_seen": 44, "body_bytes_inspected": 44,
        }
        self.bracket = [
            "request-window", "--case", str(self.case), "--event-log", str(self.log),
            "--receipt", str(self.window), "--output-root", str(self.root),
            "--run-id", self.run_id, "--source-revision", self.revision,
        ]
        self.assertEqual(case_cli.main([*self.bracket, "--phase", "begin"]), 0)

    def complete(self, events=None):
        values = [self.event] if events is None else events
        self.log.write_text("".join(json.dumps(event) + "\n" for event in values))
        self.assertEqual(case_cli.main([*self.bracket, "--phase", "end"]), 0)

    def command(self):
        return [
            "--connector", "apache", "--phase4-log", str(self.log),
            "--first-byte-evidence", str(self.evidence), "--output", str(self.output),
            "--request-window", str(self.window), "--client-status-file", str(self.status),
            "--run-id", self.run_id, "--source-revision", self.revision,
        ]

    def invoke(self, command=None):
        with patch.dict(os.environ, VERIFIED_RUN_ROOT=str(self.root)):
            return WRITER.main(self.command() if command is None else command)

    def test_completed_request_reaches_collector_with_original_host_counters(self):
        self.complete()
        self.assertEqual(self.invoke(), 0)
        rows = [json.loads(line) for line in self.output.read_text().splitlines()]
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertEqual(row["transaction_id"], self.event["transaction_id"])
            self.assertEqual(row["request_id"], json.loads(self.window.read_text())["request_id"])
            self.assertEqual(row["run_id"], self.run_id)
            self.assertEqual(row["source_revision"], self.revision)
        expectations = {row["case_id"]: (200, "1100301", 4) for row in rows}
        cases, events = COLLECTOR.case_observations(
            [self.output], "apache", "1100301", expectations, self.root,
        )
        self.assertEqual({row["status"] for row in cases}, {"PASS"})
        self.assertTrue(all(row["transaction_ids"] == [self.event["transaction_id"]] for row in cases))
        self.assertTrue(all(event["body_bytes_seen"] == 44 for event in events))
        self.assertEqual(json.loads(self.log.read_text()), self.event)

    def test_missing_or_incomplete_request_window_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
            self.invoke()
        self.window.unlink()
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse(self.output.exists())

    def test_foreign_run_revision_or_case_receipt_is_rejected(self):
        self.complete()
        original = self.window.read_text()
        for field, value in (
            ("run_id", "other-run"), ("source_revision", "b" * 40),
            ("case_id", "another_case"),
        ):
            with self.subTest(field=field):
                receipt = json.loads(original)
                receipt[field] = value
                self.window.write_text(json.dumps(receipt))
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
                    self.invoke()
        self.assertFalse(self.output.exists())

    def test_missing_multiple_or_foreign_request_transactions_are_rejected(self):
        for events in (
            [],
            [dict(self.event, uri="/another-request")],
            [self.event, dict(self.event, transaction_id="another-transaction")],
        ):
            with self.subTest(events=len(events)):
                self.window.unlink(missing_ok=True)
                self.window.with_name(self.window.name + ".start.json").unlink(missing_ok=True)
                self.log.write_text("")
                self.assertEqual(case_cli.main([*self.bracket, "--phase", "begin"]), 0)
                self.complete(events)
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
                    self.invoke()
        self.assertFalse(self.output.exists())

    def test_actual_client_status_and_rule_must_match(self):
        self.complete([
            dict(self.event, rule_id="1100999"),
            dict(self.event, uri="/another-request", transaction_id="other-request-transaction"),
        ])
        with self.assertRaisesRegex(ValueError, "rule 1100301"):
            self.invoke()
        self.status.write_text("403")
        with self.assertRaisesRegex(ValueError, "status"):
            self.invoke()
        self.assertFalse(self.output.exists())
