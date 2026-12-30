"""Source-only original lighttpd catalogue controls; no native host proof."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import http.client
import json
import io
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from connector_native_tests import lighttpd_catalog as catalog
from connector_native_tests.native_common import NativeLaneError
from modsecurity_test_framework.event_integrity import event_integrity_hash
from modsecurity_test_framework.runners import runner_core as core

FRAMEWORK = Path(__file__).resolve().parents[2]
CASES = tuple(Path("tests/cases/no-crs-baseline") / (name + ".yaml") for name in (
    "deny_header_marker_403", "deny_with_alternative_status"))
P2 = Path("tests/cases/no-crs-baseline/deny_request_body_marker_403.yaml")


def arguments(route, paths=CASES):
    result = ["--route", route, "--lighttpd-build-review", "/not-opened",
              "--lighttpd-build-review-sha256", "0" * 64, "--modsecurity-version", "3.0.19"]
    for path in paths:
        result.extend(("--case", str(path)))
    return result


class LighttpdCatalogueSelectionTests(unittest.TestCase):
    def test_public_entrypoint_passes_unchanged_two_original_cases_to_each_selected_route(self):
        for route in ("stock", "patched"):
            with self.subTest(route=route), mock.patch.dict(os.environ, ON_DEMAND_TESTS="1"), \
                    mock.patch.object(catalog.ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK)), \
                    mock.patch.object(catalog, "run_lane", return_value=0) as runner:
                self.assertEqual(catalog.main(arguments(route)), 0)
            self.assertEqual([case.document for case in runner.call_args.kwargs.get("selected", [])],
                             [core.load_case(FRAMEWORK / path) for path in CASES])
            self.assertEqual(runner.call_args.args[0].route, route)

    def test_buffered_p2_refusal_happens_before_either_native_runner(self):
        for route in ("stock", "patched"):
            with self.subTest(route=route), mock.patch.dict(os.environ, ON_DEMAND_TESTS="1"), \
                    mock.patch.object(catalog.ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK)), \
                    mock.patch.object(catalog, "run_lane", return_value=0) as runner, \
                    redirect_stderr(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as caught:
                    catalog.main(arguments(route, (P2,)))
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("buffered", output.getvalue())
                runner.assert_not_called()


class Wire:
    def __init__(self, response):
        self.response = response
        self.sent = bytearray()

    def sendall(self, value):
        self.sent.extend(value)

    def makefile(self, _mode):
        return io.BytesIO(self.response)

    def close(self):
        pass


def original_rows(selected, route="stock", pid=123):
    """Explicit synthetic Common fixture, not runtime evidence."""
    fixture = FRAMEWORK / "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
    template = json.loads(fixture.read_text())["common"][0]
    identity = "lighttpd-1" if route == "stock" else f"lighttpd-{pid}-1"
    action = "rate_limit" if route == "stock" and selected.expect["status"] == 429 else "deny"
    rows = []
    for sequence, event in enumerate(("engine_decision", "phase1_intervention", "transaction_cleanup"), 1):
        cleanup = event == "transaction_cleanup"
        outcome = event == "phase1_intervention"
        row = dict(template, connector="lighttpd", integration_mode=
            "stock-lighttpd-sidecar" if route == "stock" else "patched-native-lighttpd",
            run_id="original-unit", transaction_id=identity, event=event,
            phase="logging" if cleanup else "request_headers", sequence=sequence,
            uri="" if cleanup else selected.document["request"]["path"],
            method="" if cleanup else selected.document["request"]["method"],
            rule_id=str(selected.expect["rule_id"]), http_status=0 if cleanup else selected.expect["status"],
            actual_action=action if outcome else "", visible_http_status=selected.expect["status"] if outcome else 0,
            transport_result="http_status" if outcome else "", response_committed=False,
            connection_aborted=False, client_disconnected=False, upstream_disconnected=False,
            cleanup_reason="normal" if cleanup else None, status="ok" if cleanup else "blocked")
        rows.append(row)
    return rehash(rows)


def rehash(rows):
    previous = 0
    for row in rows:
        row["previous_event_hash"] = previous
        row["event_hash"] = previous = event_integrity_hash(row, previous)
    return rows


class LighttpdOriginalInputTests(unittest.TestCase):
    def setUp(self):
        self.selected = catalog.selection(list(CASES), FRAMEWORK)

    def test_exact_preamble_rules_and_audit_paths_are_materialized_privately(self):
        for selected in self.selected:
            with self.subTest(case=selected.case_id), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                rules, audit = catalog.materialize_rules(selected, FRAMEWORK, root)
                expected = selected.document["rules"].replace("@@AUDIT_LOG@@", str(audit))
                expected = expected.replace("@@AUDIT_LOG_DIR@@", str(root / "audit"))
                self.assertEqual(rules.read_text(), (FRAMEWORK / "tests/rules/no-crs-baseline.conf").read_text() + expected)
                self.assertEqual(rules.stat().st_mode & 0o777, 0o600)
                self.assertEqual(audit.stat().st_mode & 0o777, 0o600)
                self.assertEqual(audit.read_bytes(), b"")
                self.assertEqual((root / "audit").stat().st_mode & 0o777, 0o700)

    def test_original_request_bytes_have_no_fixture_id_or_extra_header(self):
        factory = http.client.HTTPConnection
        for selected in self.selected:
            with self.subTest(case=selected.case_id):
                wire = Wire(f"HTTP/1.1 {selected.expect['status']} Decision\r\nContent-Length: 0\r\n\r\n".encode())
                client = factory("127.0.0.1", 1)
                client.sock = wire
                with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
                    result = catalog.request(1, selected)
                head, body = bytes(wire.sent).split(b"\r\n\r\n", 1)
                lines = io.BytesIO(head + b"\r\n\r\n")
                self.assertEqual(lines.readline().decode().strip(), f"GET {selected.document['request']['path']} HTTP/1.1")
                self.assertEqual(list(http.client.parse_headers(lines).items()),
                    [*core.request_header_entries(selected.document), ("Host", "example.test")])
                self.assertEqual(body, core.request_body_bytes(selected.document))
                self.assertEqual(result["status"], selected.expect["status"])
                self.assertFalse(result["truncated"])
                self.assertIsNone(result["identity"])

    def test_declared_framing_truncation_survives_the_original_client_reader(self):
        wire = Wire(b"HTTP/1.1 403 Decision\r\nContent-Length: 9\r\n\r\nshort")
        client = http.client.HTTPConnection("127.0.0.1", 1)
        client.sock = wire
        with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
            result = catalog.request(1, self.selected[0])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["body"], b"short")

    def test_changed_original_source_is_refused_before_any_materialized_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            framework = Path(temporary)
            for path in CASES:
                target = framework / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((FRAMEWORK / path).read_bytes())
            selected = catalog.selection(list(CASES), framework)
            target = framework / CASES[0]
            target.write_bytes(target.read_bytes() + b"\n# changed\n")
            output = framework / "output"
            output.mkdir(mode=0o700)
            with self.assertRaisesRegex(NativeLaneError, "changed"):
                catalog.materialize_rules(selected[0], FRAMEWORK, output)
            self.assertEqual(list(output.iterdir()), [])

    def test_missing_duplicate_or_unrelated_selection_is_refused(self):
        for paths in ([CASES[0]], [CASES[0], CASES[0]], [*CASES, P2]):
            with self.subTest(paths=paths), self.assertRaises(NativeLaneError):
                catalog.selection(paths, FRAMEWORK)


class LighttpdOriginalEventTests(unittest.TestCase):
    def setUp(self):
        self.selected = catalog.selection(list(CASES), FRAMEWORK)

    def test_each_profile_binds_its_actual_id_action_and_one_normal_cleanup(self):
        for route in ("stock", "patched"):
            for case in self.selected:
                with self.subTest(route=route, case=case.case_id):
                    rows = original_rows(case, route)
                    identity, result = catalog.case_events(case, rows, route=route,
                        run_id="original-unit", host_pid=123, response_identity="lighttpd-123-1")
                    self.assertEqual(identity, "lighttpd-1" if route == "stock" else "lighttpd-123-1")
                    self.assertEqual(result["case"], case.case_id)
                    self.assertEqual(result["cleanup_count"], 1)
                    self.assertEqual(result["original_event_count"], 3)

    def test_missing_repeated_cleanup_and_foreign_integrity_never_qualify(self):
        case = self.selected[0]
        for route in ("stock", "patched"):
            rows = original_rows(case, route)
            incomplete = rows[:-1]
            repeated = deepcopy(rows)
            repeated.append(dict(repeated[-1], sequence=4))
            repeated = rehash(repeated)
            bad_hash = deepcopy(rows)
            bad_hash[0]["event_hash"] ^= 1
            for invalid in (incomplete, repeated, bad_hash):
                with self.subTest(route=route), self.assertRaises(NativeLaneError):
                    catalog.case_events(case, invalid, route=route, run_id="original-unit",
                        host_pid=123, response_identity="lighttpd-123-1")

    def test_rehashed_wrong_original_method_path_profile_or_run_is_still_refused(self):
        case = self.selected[0]
        for route in ("stock", "patched"):
            for field, value in (("method", "POST"), ("uri", "/different"),
                                 ("integration_mode", "other-lighttpd-profile"), ("run_id", "other-run")):
                rows = original_rows(case, route)
                rows[0][field] = value
                with self.subTest(route=route, field=field), self.assertRaises(NativeLaneError):
                    catalog.case_events(case, rehash(rows), route=route, run_id="original-unit",
                        host_pid=123, response_identity="lighttpd-123-1")

    def test_unrelated_response_or_extra_transaction_cannot_replace_the_native_owner(self):
        case = self.selected[0]
        with self.assertRaises(NativeLaneError):
            catalog.case_events(case, original_rows(case, "patched"), route="patched",
                run_id="original-unit", host_pid=123, response_identity="lighttpd-999-1")
        rows = original_rows(case)
        rows[0]["transaction_id"] = "lighttpd-2"
        with self.assertRaises(NativeLaneError):
            catalog.case_events(case, rehash(rows), route="stock", run_id="original-unit", host_pid=123)

    def test_correct_status_and_events_do_not_replace_the_original_audit_assertion(self):
        case = self.selected[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lane = object.__new__(catalog.StockLane)
            lane.directory = root
            lane.inputs = {}
            lane.receipt = {"checks": [], "scenarios": []}
            rows = original_rows(case)
            for row in rows:
                row["run_id"] = root.name
            rows = rehash(rows)
            catalog.private_bytes(root / "events.jsonl", b"".join(json.dumps(row).encode() + b"\n" for row in rows))
            audit = root / "audit.log"
            catalog.private_bytes(audit, b"unrelated audit entry\n")
            response = {"status": 403, "body": b"", "truncated": False, "transport": "http_status", "identity": None}
            with mock.patch.object(catalog, "request", return_value=response):
                _, check = lane.original_response(case, root, 1)
            with self.assertRaisesRegex(NativeLaneError, "original failed"):
                lane.original_finish(case, check, root, audit, pid=123, route="stock", mapped={}, teardown={})
            self.assertEqual(check["status"], "FAIL")
            self.assertTrue(any("audit log field" in error for error in check["errors"]), check["errors"])


class LighttpdOriginalLifecycleTests(unittest.TestCase):
    def test_stock_executes_one_original_case_per_separate_one_shot_service(self):
        selected = catalog.selection(list(CASES), FRAMEWORK)
        with tempfile.TemporaryDirectory() as temporary:
            lane = object.__new__(catalog.StockLane)
            lane.directory = Path(temporary)
            lane.context = SimpleNamespace(tests=FRAMEWORK)
            lane.inputs = {}
            lane.receipt = {"artifacts": {}, "checks": [], "scenarios": [], "hosts": [{}], "cleanup": {}}
            lane.selected = selected
            lane.prepare_native_host = mock.Mock()
            host = SimpleNamespace(pid=100)
            lane.start_host = mock.Mock(return_value=(host, 8000, lane.directory / "access.log"))
            timeline = []
            services = []
            def start(name, config, _upstream):
                process = SimpleNamespace(pid=123 + len(services))
                services.append(process)
                timeline.append(("start", process.pid))
                snapshot = config.parent / "snapshot.json"
                catalog.private_bytes(snapshot, b"{}")
                return process, process.pid, snapshot, name, {"pid": process.pid}
            lane.start_service = mock.Mock(side_effect=start)
            def response(case, _root, port):
                timeline.append(("request", port))
                return {}, {"observed": {"identity": None}, "name": case.case_id}
            lane.original_response = mock.Mock(side_effect=response)
            lane.snapshot = mock.Mock(return_value={})
            def stop(name, process):
                timeline.append(("stop", process.pid))
                lane.receipt["cleanup"][name] = {"exit_code": 0}
            lane.stop = mock.Mock(side_effect=stop)
            def finish(case, *_args, **_kwargs):
                lane.receipt["scenarios"].append({"name": case.case_id})
                return "lighttpd-1"
            lane.original_finish = mock.Mock(side_effect=finish)
            lane.host_maps = mock.Mock(return_value={})
            with mock.patch.object(catalog, "_loaded_artifacts", side_effect=lambda pid, _: {"pid": pid}), \
                    mock.patch.object(catalog.stock, "verify_snapshot") as snapshot:
                self.assertEqual(lane.execute(), 0)
            self.assertEqual(timeline, [("start", 123), ("request", 123), ("stop", 123),
                                        ("start", 124), ("request", 124), ("stop", 124), ("stop", 100)])
            self.assertEqual(lane.original_response.call_count, 2)
            self.assertEqual([call.kwargs["contract_action"] for call in snapshot.call_args_list], ["deny", "rate_limit"])
            self.assertEqual([call.kwargs["identity"] for call in snapshot.call_args_list], ["lighttpd-1", "lighttpd-1"])
            for call in lane.start_service.call_args_list:
                text = call.args[1].read_text()
                self.assertIn("request_body_mode=streaming\nresponse_body_mode=streaming", text)
                self.assertNotIn("transaction_id=", text)

    def test_actual_runner_retains_failure_cleanup_and_never_finalizes_failed_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = SimpleNamespace(directory=Path(temporary), receipt={"status": "NOT_RUN"},
                execute=mock.Mock(side_effect=NativeLaneError("synthetic original failure")),
                cleanup=mock.Mock(), verify_final=mock.Mock())
            with redirect_stdout(io.StringIO()):
                code = catalog.run_lane(SimpleNamespace(route="stock"), selected=(), lane_factory=lambda *_args, **_kwargs: lane)
            self.assertEqual(code, 1)
            lane.cleanup.assert_called_once_with()
            lane.verify_final.assert_not_called()
            saved = json.loads((lane.directory / "summary.json").read_text())
            self.assertEqual(saved, {"status": "FAIL", "reason": "NativeLaneError", "exit_code": 1})

    def test_successful_execution_cannot_hide_a_cleanup_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = SimpleNamespace(directory=Path(temporary), receipt={"status": "NOT_RUN"},
                execute=mock.Mock(return_value=0), cleanup=mock.Mock(side_effect=NativeLaneError("owned source survived")),
                verify_final=mock.Mock())
            with redirect_stdout(io.StringIO()):
                code = catalog.run_lane(SimpleNamespace(route="patched"), selected=(), lane_factory=lambda *_args, **_kwargs: lane)
            self.assertEqual(code, 1)
            lane.verify_final.assert_not_called()
            self.assertEqual(lane.receipt["status"], "FAIL")

    def test_backend_or_origin_dispatch_prevents_final_catalogue_acceptance(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = object.__new__(catalog.StockLane)
            path = Path(temporary) / "access.log"
            path.write_text("unexpected original request\n")
            lane.access_paths = [path]
            with self.assertRaisesRegex(NativeLaneError, "backend"):
                lane.verify_final()


class LighttpdStockSnapshotExpectationTests(unittest.TestCase):
    def execute_with_snapshots(self, root, *, wrong_429_decision=False):
        """Synthetic boundary fixtures; real execute, reader and strict verifier."""
        lane = object.__new__(catalog.StockLane)
        lane.directory = root
        lane.context = SimpleNamespace(tests=FRAMEWORK)
        lane.inputs = {}
        lane.receipt = {"artifacts": {}, "checks": [], "scenarios": [], "hosts": [{}], "cleanup": {}}
        lane.selected = catalog.selection(list(CASES), FRAMEWORK)
        lane.prepare_native_host = mock.Mock()
        lane.start_host = mock.Mock(return_value=(SimpleNamespace(pid=100), 8000, root / "access.log"))
        services = []

        def start(name, config, _upstream):
            selected = next(case for case in lane.selected if case.case_id == config.parent.name)
            alternative = selected.expect["status"] == 429
            process = SimpleNamespace(pid=123 + len(services))
            services.append(process)
            binding = "snapshot-unit:" + name
            snapshot = config.parent / "snapshot.json"
            record = {
                "schema_version": 2, "connector": "lighttpd",
                "connector_profile": "lighttpd-stock-sidecar",
                "integration_mode": "traffic-owning-sidecar", "transport_version": "HTTP/1.1",
                "phase_observation": "runtime_snapshot_after_cleanup",
                "transaction_id_sha256": catalog.stock.sha256(b"lighttpd-1"),
                "receipt_binding_sha256": catalog.stock.sha256(binding.encode()),
                "cleanup_status": "complete", "cleanup_complete": True,
                "payloads_persisted": False, "opaque_handles_persisted": False,
                "observed_phase_sequence": ["P1"], "request_body_bytes": 0,
                "response_body_bytes": 0, "receipt_kind": "non_allow", "error_class": "none",
                "engine_decision": "rate_limit" if alternative and not wrong_429_decision else "block",
                "contract_action": "rate_limit" if alternative else "deny",
            }
            catalog.private_bytes(snapshot, json.dumps(record).encode())
            return process, process.pid, snapshot, binding, {"pid": process.pid}

        lane.start_service = mock.Mock(side_effect=start)
        lane.original_response = mock.Mock(return_value=({}, {"observed": {"identity": None}}))

        def stop(name, _process):
            lane.receipt["cleanup"][name] = {"exit_code": 0}

        lane.stop = mock.Mock(side_effect=stop)

        def finish(case, *_args, **_kwargs):
            lane.receipt["scenarios"].append({"name": case.case_id})
            return "lighttpd-1"

        lane.original_finish = mock.Mock(side_effect=finish)
        lane.host_maps = mock.Mock(return_value={})
        with mock.patch.object(catalog, "_loaded_artifacts", side_effect=lambda pid, _: {"pid": pid}), \
                mock.patch.object(catalog.stock, "verify_snapshot", wraps=catalog.stock.verify_snapshot) as verified:
            self.assertEqual(lane.execute(), 0)
        self.assertEqual(lane.original_response.call_count, 2)
        self.assertEqual(len(services), 2)
        return verified.call_args_list

    def test_real_stock_execute_accepts_original_403_block_and_429_rate_limit_snapshots(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = self.execute_with_snapshots(Path(temporary))
        self.assertEqual([call.kwargs["decision"] for call in calls], ["block", "rate_limit"])
        self.assertEqual([call.kwargs["contract_action"] for call in calls], ["deny", "rate_limit"])

    def test_real_stock_execute_still_rejects_wrong_429_block_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(NativeLaneError, "live receipt differs"):
                self.execute_with_snapshots(Path(temporary), wrong_429_decision=True)


if __name__ == "__main__":
    unittest.main()
