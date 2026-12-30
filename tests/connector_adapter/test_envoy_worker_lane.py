"""Guards for separate original worker journals and supervising-parent shutdown."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from connector_native_tests import envoy_native as native
from connector_native_tests import envoy_workers as workers
from modsecurity_test_framework.event_integrity import event_integrity_hash


class WorkerSelectionTests(unittest.TestCase):
    def test_composite_grpc_pool_counts_are_explicitly_selected(self):
        composite = dict(adapter="ext_authz", entry="engvoyext_proc", transport="grpc")
        self.assertIsNone(workers.selection(None, **composite))
        for value in ("2", "1", "8", "auto"):
            self.assertEqual(workers.selection(value, **composite), value)

    def test_explicit_workers_preserve_legacy_default_and_close_other_profiles(self):
        direct = dict(adapter="ext_proc", entry="engvoyext_proc", transport="grpc")
        self.assertIsNone(workers.selection(None, **direct))
        for value in ("1", "2", "8", "auto"):
            self.assertEqual(workers.selection(value, **direct), value)
        for value in ("", "0", "9", "01", " 2", "+2", "2\n", "２", "1" * 5000, 2, True):
            with self.subTest(value=str(value)[:20]), self.assertRaises(native.NativeLaneError):
                workers.selection(value, **direct)
        for arguments in (dict(direct, adapter="unknown"),
                          dict(direct, entry="ext_authz_composite"),
                          dict(direct, transport="http")):
            with self.subTest(arguments=arguments), self.assertRaises(native.NativeLaneError):
                workers.selection("2", **arguments)

    def test_composite_workers_reject_other_entries_transports_and_invalid_counts(self):
        composite = dict(adapter="ext_authz", entry="engvoyext_proc", transport="grpc")
        for value in ("", "0", "9", "01", " 2", "+2", "2\n", "２", "1" * 5000, 2, True):
            with self.subTest(value=str(value)[:20]), self.assertRaises(native.NativeLaneError):
                workers.selection(value, **composite)
        for arguments in (dict(composite, entry="envoy-ext-authz"),
                          dict(composite, entry="ext_authz_composite"),
                          dict(composite, transport="http"),
                          dict(composite, transport="unknown"),
                          dict(composite, adapter="unknown")):
            with self.subTest(arguments=arguments), self.assertRaises(native.NativeLaneError):
                workers.selection("2", **arguments)


class WorkerJournalTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ["TMP_ROOT"], prefix="evwj-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.base = self.root / "events.jsonl"
        self.scenario = {"event_path": str(self.base), "service_pid": 123,
                         "cases": [{"transaction_id": "envoy-123-1"},
                                   {"transaction_id": "envoy-123-2"}],
                         "native_worker_pool": {
                             "requested": "2", "observed_count": 2, "parent_pid": 123,
                             "directory": str(self.root / "pool"), "workers": []}}
        for index, pid in enumerate((1001, 1002)):
            path = Path(str(self.base) + f".worker-{index}-{pid}")
            self.write(path, self.rows(index + 1))
            self.scenario["native_worker_pool"]["workers"].append({
                "slot": index, "pid": pid, "parent_pid": 123, "process_group": 123,
                "start_time_ticks": index + 10, "event_path": str(path),
                "event_identity": workers._identity(path, stat.S_ISREG, 0o600)})

    @staticmethod
    def rows(number):
        fixture = Path(__file__).resolve().parents[2] / \
            "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        base = json.loads(fixture.read_text())["common"][0]
        base.update(connector="envoy", integration_mode="ext_proc", run_id="worker-fixture",
                    transaction_id=f"envoy-123-{number}", action="allow", requested_action="allow",
                    actual_action="none", rule_id="", reason="", http_status=0,
                    response_committed=False, connection_aborted=False,
                    client_disconnected=False, upstream_disconnected=False,
                    cleanup_reason=None, status="ok", event="phase_complete")
        result = []
        for sequence, phase in enumerate(("request_headers", "request_body", "response_headers",
                                           "response_body", "logging"), 1):
            row = dict(base, sequence=sequence, phase=phase)
            if phase == "logging":
                row.update(event="transaction_cleanup", cleanup_reason="normal", eos_seen=True)
            result.append(row)
        return WorkerJournalTests.rehash(result)

    @staticmethod
    def rehash(rows):
        previous = 0
        for row in rows:
            row["previous_event_hash"] = previous
            row["event_hash"] = previous = event_integrity_hash(row, previous)
        return rows

    @staticmethod
    def write(path, rows):
        with Path(path).open("wb") as destination:
            destination.write(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
        Path(path).chmod(0o600)

    def path(self, slot):
        return Path(self.scenario["native_worker_pool"]["workers"][slot]["event_path"])

    def verify(self):
        return workers.verify_events(self.scenario, "worker-fixture", adapter="ext_proc",
                                     verifier=native.verify_events)

    def test_independent_original_chains_keep_bytes_and_actual_worker_associations(self):
        before = [self.path(index).read_bytes() for index in range(2)]
        observed = self.verify()
        self.assertEqual(observed["transactions"], 2)
        self.assertEqual(observed["events"], 10)
        self.assertEqual(observed["cleanup_reasons"], {"normal": 2})
        self.assertEqual(observed["transaction_workers"], {"envoy-123-1": 1001, "envoy-123-2": 1002})
        self.assertEqual(len(observed["worker_event_sources"]), 2)
        self.assertFalse(self.base.exists())
        self.assertEqual(before, [self.path(index).read_bytes() for index in range(2)])
        self.assertEqual(len(workers.read_rows(self.scenario)), 10)

    def test_composite_journals_use_the_same_owner_and_integrity_checks(self):
        for slot in range(2):
            rows = self.rows(slot + 1)
            for row in rows:
                row["integration_mode"] = "ext_authz"
            self.write(self.path(slot), self.rehash(rows))
        before = [self.path(slot).read_bytes() for slot in range(2)]
        result = workers.verify_events(self.scenario, "worker-fixture", adapter="ext_authz",
                                       verifier=native.verify_events)
        self.assertEqual(result["transactions"], 2)
        self.assertEqual(result["events"], 10)
        self.assertEqual(result["cleanup_reasons"], {"normal": 2})
        self.assertEqual(result["transaction_workers"], {"envoy-123-1": 1001, "envoy-123-2": 1002})
        self.assertEqual(before, [self.path(slot).read_bytes() for slot in range(2)])
        with self.assertRaisesRegex(native.NativeLaneError, "source/case/owner"):
            self.verify()

    def test_idle_slot_does_not_invent_a_transaction_or_native_execution(self):
        self.write(self.path(1), [])
        self.scenario["cases"].pop()
        result = self.verify()
        self.assertEqual(result["transactions"], 1)
        self.assertEqual(result["worker_event_sources"][1]["event_evidence"]["transactions"], 0)
        self.assertEqual(result["worker_event_sources"][1]["transaction_ids"], [])

    def test_legacy_journal_still_uses_original_verifier_result(self):
        del self.scenario["native_worker_pool"]
        self.scenario["cases"].pop()
        self.write(self.base, self.rows(1))
        self.assertEqual(self.verify(), native.verify_events(
            self.rows(1), "worker-fixture", 123, self.scenario["cases"]))

    def test_changed_original_fields_fail_independent_hash_recomputation(self):
        changed = self.rows(1)
        changed[0]["http_status"] = 451
        self.write(self.path(0), changed)
        with self.assertRaisesRegex(native.NativeLaneError, "integrity"):
            self.verify()

    def test_individually_valid_branch_cannot_replace_the_continuous_file_chain(self):
        changed = self.rows(1)
        changed[1]["previous_event_hash"] = 0
        changed[1]["event_hash"] = event_integrity_hash(changed[1], 0)
        self.write(self.path(0), changed)
        with self.assertRaisesRegex(native.NativeLaneError, "continuous"):
            self.verify()

    def test_one_transaction_cannot_appear_in_two_workers(self):
        self.write(self.path(1), self.rehash(self.rows(2) + self.rows(1)))
        with self.assertRaisesRegex(native.NativeLaneError, "crossed"):
            self.verify()

    def test_no_missing_or_duplicate_case_can_be_hidden_by_partitioning(self):
        for cases in ([], self.scenario["cases"][:1], self.scenario["cases"] * 2):
            with self.subTest(cases=len(cases)):
                original = self.scenario["cases"]
                self.scenario["cases"] = cases
                with self.assertRaises(native.NativeLaneError):
                    self.verify()
                self.scenario["cases"] = original

    def test_selected_transaction_missing_from_all_sources_is_rejected(self):
        self.write(self.path(1), [])
        with self.assertRaisesRegex(native.NativeLaneError, "missing original"):
            self.verify()

    def test_wrong_rule_cleanup_or_parent_cannot_pass_after_rehash(self):
        for key, value in (("cleanup_reason", "transaction_error"),
                           ("transaction_id", "envoy-456-1")):
            changed = self.rows(1)
            changed[-1][key] = value
            self.write(self.path(0), self.rehash(changed))
            with self.subTest(key=key), self.assertRaises(native.NativeLaneError):
                self.verify()

    def test_shared_bound_is_aggregate_across_original_journals(self):
        for index in range(2):
            self.path(index).write_bytes(b"{}\n" * 4)
        with mock.patch.object(workers, "MAX_EVENT_BYTES", 20), \
                self.assertRaisesRegex(native.NativeLaneError, "shared bound"):
            workers.event_sources(self.scenario)

    def test_unknown_journal_or_legacy_base_cannot_join_a_worker_pool(self):
        for path in (self.base, Path(str(self.base) + ".worker-2-999")):
            self.write(path, [])
            with self.subTest(path=path.name), self.assertRaises(native.NativeLaneError):
                self.verify()
            path.unlink()

    def test_missing_replaced_symlink_or_public_journal_is_rejected(self):
        path = self.path(0)
        saved = self.root / "original"
        path.rename(saved)
        with self.assertRaises(native.NativeLaneError):
            self.verify()
        self.write(path, self.rows(1))
        with self.assertRaisesRegex(native.NativeLaneError, "replaced"):
            self.verify()
        path.unlink()
        path.symlink_to(saved)
        with self.assertRaises(native.NativeLaneError):
            self.verify()
        path.unlink()
        saved.rename(path)
        path.chmod(0o644)
        with self.assertRaises(native.NativeLaneError):
            self.verify()

    def test_partial_or_duplicate_worker_descriptors_are_rejected_before_io(self):
        original = copy.deepcopy(self.scenario["native_worker_pool"])
        for fault in ("empty", "count", "pid", "slot", "parent", "birth", "selection"):
            pool = copy.deepcopy(original)
            if fault == "empty":
                pool["workers"] = []
            elif fault == "count":
                pool["observed_count"] = 1
            elif fault == "selection":
                pool["requested"] = None
            else:
                key, value = {"pid": ("pid", 1001), "slot": ("slot", 0),
                              "parent": ("parent_pid", 456), "birth": ("start_time_ticks", 0)}[fault]
                pool["workers"][1][key] = value
            self.scenario["native_worker_pool"] = pool
            with self.subTest(fault=fault), self.assertRaises(native.NativeLaneError):
                self.verify()

    def test_journal_path_must_retain_original_slot_pid_and_scenario(self):
        self.scenario["native_worker_pool"]["workers"].reverse()
        with self.assertRaises(native.NativeLaneError):
            self.verify()
        self.scenario["native_worker_pool"]["workers"].reverse()
        self.scenario["service_pid"] = 456
        with self.assertRaisesRegex(native.NativeLaneError, "another scenario"):
            self.verify()

    def test_invalid_json_and_non_event_records_are_rejected(self):
        for raw in (b"{\n", b"[]\n", b"null\n", b"\xff\n"):
            self.path(0).write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(native.NativeLaneError):
                self.verify()

    def test_shutdown_checks_original_process_birth_and_product_endpoint_removal(self):
        pool = self.scenario["native_worker_pool"]
        with mock.patch.object(workers, "_birth", return_value=10), \
                self.assertRaisesRegex(native.NativeLaneError, "survived"):
            workers.verify_workers_gone(pool)
        directory = Path(pool["directory"])
        directory.mkdir(mode=0o700)
        with mock.patch.object(workers, "_birth", side_effect=FileNotFoundError), \
                self.assertRaisesRegex(native.NativeLaneError, "endpoints survived"):
            workers.verify_workers_gone(pool)
        directory.rmdir()
        with mock.patch.object(workers, "_birth", return_value=9999):
            workers.verify_workers_gone(pool)
        self.assertTrue(pool["removed_after_graceful_shutdown"])


class SupervisorShutdownTests(unittest.TestCase):
    def lane(self):
        lane = object.__new__(native.Lane)
        lane.engine_workers = "2"
        lane.receipt = {"cleanup": {}}
        process = mock.Mock(pid=123, returncode=0)
        process.poll.return_value = None
        lane.service = process
        return lane, process

    def test_managed_service_signals_only_its_supervisor_and_keeps_five_second_grace(self):
        lane, process = self.lane()
        with mock.patch.object(native.os, "kill") as kill, \
                mock.patch.object(native.os, "killpg") as killpg, \
                mock.patch.object(native.active, "_process_group_exists", return_value=False):
            lane.stop(process, "service")
        kill.assert_called_once_with(123, signal.SIGTERM)
        killpg.assert_not_called()
        process.wait.assert_called_once_with(timeout=5)
        self.assertFalse(lane.receipt["cleanup"]["service"]["forced_shutdown"])

    def test_forced_group_fallback_remains_a_failed_qualification(self):
        lane, process = self.lane()
        process.wait.side_effect = subprocess.TimeoutExpired("service", 5)
        with mock.patch.object(native.os, "kill"), \
                mock.patch.object(native.active, "_terminate_process_group") as terminate, \
                mock.patch.object(native.active, "_process_group_exists", return_value=False), \
                self.assertRaises(native.NativeLaneError):
            lane.stop(process, "service")
        terminate.assert_called_once_with(process)
        self.assertTrue(lane.receipt["cleanup"]["service"]["forced_shutdown"])

    def test_legacy_service_retains_existing_process_group_signal(self):
        lane, process = self.lane()
        lane.engine_workers = None
        with mock.patch.object(native.os, "kill") as kill, \
                mock.patch.object(native.os, "killpg") as killpg, \
                mock.patch.object(native.active, "_process_group_exists", return_value=False):
            lane.stop(process, "service")
        kill.assert_not_called()
        killpg.assert_called_once_with(123, signal.SIGTERM)


if __name__ == "__main__":
    unittest.main()
