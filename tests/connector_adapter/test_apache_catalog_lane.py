"""Functional guards for selected unchanged Apache cases; no native host proof."""
from __future__ import annotations

from contextlib import redirect_stderr
from copy import deepcopy
import argparse
import http.client
import hashlib
import importlib
import io
import json
import os
import re
import shlex
from pathlib import Path
from types import SimpleNamespace
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import urlsplit

from connector_native_tests import apache_native, catalog_cases
from connector_native_tests.native_common import NativeLane, NativeLaneError, _artifact
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.event_integrity import event_integrity_hash
from modsecurity_test_framework.runners import runner_core as core
from tests.connector_adapter import test_nginx_native_lane as nginx_tests


FRAMEWORK = Path(__file__).resolve().parents[2]
CASES = tuple(Path("tests/cases/no-crs-baseline") / (name + ".yaml") for name in (
    "deny_header_marker_403", "deny_with_alternative_status", "deny_request_body_marker_403"))
SINGLETONS = (
    Path("tests/cases/response/body/response_body_pass.yaml"),
    Path("tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml"),
)


def event_rows(selected, *, extra=False, run_id="native-fixture"):
    template = nginx_tests.NativeNginxEventTests.rows()[0]
    rows, previous = [], 0
    requests = [("/allow", "GET", None)] + [
        (case.document["request"]["path"], case.document["request"]["method"], case)
        for case in selected]
    if extra:
        requests.append(("/extra", "GET", None))
    for number, (path, method, case) in enumerate(requests, 1):
        disruptive = case is not None and case.expect.get("intervention") in {"deny", "block", "redirect"}
        if not disruptive:
            events = [("phase_complete", phase, False) for phase in
                      ("request_headers", "request_body", "response_headers", "response_body")]
        else:
            phase = {"phase1": "request_headers", "phase2": "request_body",
                     "phase3": "response_headers", "phase4": "response_body"}[case.phase]
            preceding = {"phase1": (), "phase2": ("request_headers",),
                         "phase3": ("request_headers", "request_body"),
                         "phase4": ("request_headers", "request_body", "response_headers")}[case.phase]
            events = [("phase_complete", previous_phase, False) for previous_phase in preceding]
            events += [("engine_decision", phase, True), (case.phase + "_intervention", phase, True)]
        events.append(("transaction_cleanup", "logging", disruptive))
        for sequence, (event, phase, has_rule) in enumerate(events, 1):
            cleanup = event == "transaction_cleanup"
            row = deepcopy(template)
            row.update(connector="apache", integration_mode="native-httpd-module",
                       transaction_id=f"httpd-123-{number}", run_id=run_id,
                       phase=phase, sequence=sequence, previous_event_hash=previous,
                       uri="" if cleanup else path, method="" if cleanup else method,
                       event=event, status="blocked" if has_rule and not cleanup else "ok",
                       eos_seen=True, cleanup_reason="normal" if cleanup else "",
                       rule_id=str(case.expect["rule_id"]) if has_rule else "",
                       http_status=case.expect["status"] if has_rule and not cleanup else 0)
            if case is not None and case.phase == "phase2" and event in {"engine_decision", "phase2_intervention"}:
                outcome = event == "phase2_intervention"
                row.update(body_bytes_seen=len(core.request_body_bytes(case.document)), body_bytes_inspected=0,
                           body_truncated=False, body_limit_outcome=None, headers_sent=False,
                           body_started=False, response_committed=False, requested_action="deny",
                           actual_action="deny" if outcome else "",
                           visible_http_status=case.expect["status"] if outcome else 0,
                           transport_result="http_status" if outcome else "", connection_aborted=False)
            if case is not None and case.phase == "phase4" and phase == "response_body":
                row.update(body_bytes_seen=len(core.response_body(case.document).encode()),
                           body_bytes_inspected=len(core.response_body(case.document).encode()),
                           original_http_status=200, body_truncated=False, body_limit_outcome=None,
                           headers_sent=False, body_started=False, response_committed=False,
                           requested_action="deny" if has_rule else "allow",
                           actual_action="deny" if event == "phase4_intervention" else "",
                           visible_http_status=403 if event == "phase4_intervention" else 0,
                           transport_result="http_status" if event == "phase4_intervention" else "",
                           connection_aborted=False)
            row["event_hash"] = event_integrity_hash(row, previous)
            previous = row["event_hash"]
            rows.append(row)
    return rows


class ApacheCatalogueTests(unittest.TestCase):
    def setUp(self):
        self.catalog = importlib.import_module("connector_native_tests.apache_catalog")
        self.selected = catalog_cases.load_cases(list(CASES), FRAMEWORK)

    def fixture_lane(self, directory, selected=None):
        root = Path(directory)
        lane = object.__new__(self.catalog.Lane)
        lane.directory = root / "private"
        lane.directory.mkdir(mode=0o700)
        lane.worker_root = root / "workers"
        lane.worker_root.mkdir(mode=0o755)
        state = lane.worker_root / "state"
        state.mkdir(mode=0o700)
        lane.context = SimpleNamespace(tests=FRAMEWORK)
        lane.selected, lane.inputs = self.selected if selected is None else selected, {}
        lane.receipt = {"checks": [], "cleanup": {}}
        lane.process = None
        lane.mpm = "prefork"
        return lane, state

    def test_original_phase3_proxy_expands_original_uri_exactly_once(self):
        path = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        selected = self.catalog.selection([path], FRAMEWORK)
        original_uri = selected[0].document["request"]["path"]
        with tempfile.TemporaryDirectory() as directory:
            lane, _ = self.fixture_lane(directory, selected)
            lane.backend = SimpleNamespace(server_port=8123)
            directive, pattern, backend = shlex.split(lane.additional_proxy_configuration())
            self.assertEqual(directive, "ProxyPassMatch")
            match = re.fullmatch(pattern, original_uri)
            self.assertIsNotNone(match)
            # Apache appends the original URI when the target has no regex
            # substitution; the retained native404 exposed a duplicated path.
            references = re.findall(r"\$([1-9][0-9]*)", backend)
            if references:
                origin = re.sub(r"\$([1-9][0-9]*)",
                                lambda item: match.group(int(item.group(1))), backend)
            else:
                origin = backend + original_uri
            self.assertEqual(urlsplit(origin).path, original_uri)
            self.assertEqual(urlsplit(origin).netloc, "127.0.0.1:8123")
            selected[0].verify_unchanged()

    def test_original_phase3_preamble_metadata_binds_actual_rule_materialization(self):
        path = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        selected = self.catalog.selection([path], FRAMEWORK)
        with tempfile.TemporaryDirectory() as directory:
            lane, state = self.fixture_lane(directory, selected)
            rules = lane.directory / "rules.conf"
            lane.write_primary_rules(rules, state=state,
                worker=SimpleNamespace(pw_uid=os.getuid()),
                group=SimpleNamespace(gr_gid=os.getgid()))
            preamble = FRAMEWORK / "tests/rules/no-crs-baseline.conf"
            effective = preamble.read_bytes() + selected[0].document["rules"].encode()
            self.assertEqual(rules.read_bytes(), effective)
            materialized = lane.receipt["rules_materialization"]
            self.assertEqual(materialized["rules_preamble"], _artifact(preamble))
            self.assertEqual(materialized["rules_preamble"]["sha256"],
                             hashlib.sha256(preamble.read_bytes()).hexdigest())
            self.assertEqual(materialized["rules_path"], str(rules))
            self.assertEqual(materialized["rules_sha256"], hashlib.sha256(effective).hexdigest())
            self.assertIsNone(materialized["audit_log_file"])
            self.assertIsNone(materialized["audit_log_dir"])
            selected[0].verify_unchanged()

    def test_original_phase3_singleton_materializes_unchanged_rule_path_and_headers(self):
        path = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        original = core.load_case(FRAMEWORK / path)
        selected = self.catalog.selection([path], FRAMEWORK)
        self.assertEqual(selected[0].document, original)
        self.assertEqual(selected[0].expect, original["expect"])
        self.assertEqual(selected[0].phase, "phase3")
        self.assertEqual(selected[0].expect["rule_id"], 1100201)
        self.assertEqual(selected[0].expect["status"], 403)
        with tempfile.TemporaryDirectory() as directory:
            lane, state = self.fixture_lane(directory, selected)
            rules = lane.directory / "rules.conf"
            lane.write_primary_rules(rules, state=state,
                worker=SimpleNamespace(pw_uid=os.getuid()),
                group=SimpleNamespace(gr_gid=os.getgid()))
            preamble = (FRAMEWORK / "tests/rules/no-crs-baseline.conf").read_text()
            self.assertEqual(rules.read_text(), preamble + original["rules"])
            self.assertIsNone(lane.audit_file)
            lane.backend = SimpleNamespace(server_port=8123)
            self.assertEqual(lane.additional_proxy_configuration(),
                'ProxyPassMatch "^(/no-crs/response-header)$" '
                'http://127.0.0.1:8123$1\n')
            backend = apache_native.ThreadingHTTPServer(("127.0.0.1", 0), lane.backend_handler())
            backend.timeout = 2
            thread = threading.Thread(target=backend.handle_request)
            thread.start()
            client = http.client.HTTPConnection("127.0.0.1", backend.server_port, timeout=3)
            try:
                client.request(original["request"]["method"], original["request"]["path"])
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("X-Modsec-Upstream"), "block")
                self.assertEqual(response.getheader("Content-Length"),
                                 str(len(core.response_body(original).encode())))
                self.assertEqual(response.read(64 * 1024 + 1), core.response_body(original).encode())
            finally:
                client.close()
                backend.server_close()
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive())
            self.assertEqual(lane.receipt["backend_requests"],
                [{"method": "GET", "path": "/no-crs/response-header"}])
            selected[0].verify_unchanged()

    def test_original_phase3_selection_and_cli_keep_body_and_mixed_cases_closed(self):
        phase3 = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        self.assertEqual(self.catalog.selection([phase3], FRAMEWORK)[0].phase, "phase3")
        unsupported = [(CASES[2],),
            (Path("tests/cases/no-crs-baseline/deny_response_body_marker_403.yaml"),),
            (phase3, CASES[2]), (phase3, SINGLETONS[0]), (*CASES, phase3)]
        for paths in unsupported:
            with self.subTest(paths=paths), self.assertRaises(NativeLaneError):
                self.catalog.selection(list(paths), FRAMEWORK)
        args = ["--apache-prefix", "/fixture/apache", "--worker-parent", "/fixture/workers",
                "--case", str(phase3)]
        with mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}), \
                mock.patch.object(ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK)), \
                mock.patch.object(apache_native, "run_lane", return_value=77) as run:
            self.assertEqual(self.catalog.main(args), 77)
            self.assertIs(run.call_args.kwargs["lane_factory"], self.catalog.Lane)
        with mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "0"}), \
                mock.patch.object(apache_native, "run_lane") as run, \
                redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.catalog.main(args)
        run.assert_not_called()

    def phase3_result(self, directory):
        path = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        selected = self.catalog.selection([path], FRAMEWORK)
        lane = self.prepared_result(directory, selected)
        lane.receipt["backend_requests"] = [dict(selected[0].document["request"])]
        return lane

    def test_original_phase3_finalizer_keeps_one_origin_and_readiness_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            lane = self.phase3_result(directory)
            with mock.patch.object(NativeLane, "bindings"):
                lane.verify_final()
            self.assertEqual(lane.receipt["status"], "PASS")
            self.assertEqual(lane.receipt["backend_requests"],
                             [{"method": "GET", "path": "/no-crs/response-header"}])
            self.assertEqual(lane.receipt["event_evidence"]["transactions"], 2)
            self.assertEqual(lane.receipt["event_evidence"]["original_case_transactions"], 1)
            self.assertEqual(lane.receipt["event_evidence"]["extra_readiness_transactions"], 1)
            self.assertEqual(lane.receipt["readiness"]["native_transaction_id"], "httpd-123-1")
            self.assertEqual(lane.receipt["checks"][0]["transaction_id"], "httpd-123-2")
            self.assertNotIn("audit_rule_id", lane.receipt["checks"][0])

    def test_original_phase3_finalizer_refuses_origin_and_native_observation_substitution(self):
        for fault in ("missing-origin", "extra-origin", "wrong-origin", "phase", "rule", "status",
                      "client-status", "framing", "cleanup", "worker", "hash"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                lane = self.phase3_result(directory)
                path = lane.directory / "events.jsonl"
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                if fault == "missing-origin":
                    lane.receipt["backend_requests"] = []
                elif fault == "extra-origin":
                    lane.receipt["backend_requests"] *= 2
                elif fault == "wrong-origin":
                    lane.receipt["backend_requests"] = [{"method": "GET", "path": "/"}]
                elif fault == "client-status":
                    lane.receipt["checks"][0]["observed"]["status"] = 200
                elif fault == "framing":
                    lane.receipt["checks"][0]["observed"]["truncated"] = True
                elif fault == "cleanup":
                    rows[-1]["cleanup_reason"] = "timeout"
                elif fault == "worker":
                    lane.receipt["workers"] = [{"pid": 999, "thread_ids": [999]}]
                else:
                    decision = next(row for row in rows if row["event"] == "engine_decision")
                    if fault == "phase":
                        decision["phase"] = "request_body"
                    elif fault == "rule":
                        decision["rule_id"] = "1100001"
                    elif fault == "status":
                        decision["http_status"] = 200
                    else:
                        decision["event_hash"] ^= 1
                if fault != "hash":
                    previous = 0
                    for row in rows:
                        row["previous_event_hash"] = previous
                        row["event_hash"] = event_integrity_hash(row, previous)
                        previous = row["event_hash"]
                path.write_text("\n".join(json.dumps(row) for row in rows))
                with mock.patch.object(NativeLane, "bindings"), self.assertRaises(NativeLaneError):
                    lane.verify_final()

    def test_exact_original_selection_retains_all_inputs_and_assertions(self):
        selected = self.catalog.selection(list(CASES), FRAMEWORK)
        for case, path in zip(selected, CASES, strict=True):
            original = core.load_case(FRAMEWORK / path)
            self.assertEqual(case.document, original)
            self.assertEqual(case.expect, original["expect"])
        with self.assertRaises(NativeLaneError):
            self.catalog.selection([CASES[0]], FRAMEWORK)
        with self.assertRaises(NativeLaneError):
            self.catalog.selection([*CASES[:2], Path("tests/cases/no-crs-baseline/allow_without_marker.yaml")], FRAMEWORK)

    def test_allowed_singletons_retain_original_documents_and_cannot_be_combined(self):
        for path in SINGLETONS:
            with self.subTest(case=path):
                selected = self.catalog.selection([path], FRAMEWORK)
                self.assertEqual(len(selected), 1)
                self.assertEqual(selected[0].document, core.load_case(FRAMEWORK / path))
                self.assertEqual(selected[0].expect, selected[0].document["expect"])
        for paths in (list(SINGLETONS), [*CASES, SINGLETONS[0]]):
            with self.subTest(paths=paths), self.assertRaises(NativeLaneError):
                self.catalog.selection(paths, FRAMEWORK)

    def test_rules_and_audit_use_existing_worker_state_without_exposing_private_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            lane, state = self.fixture_lane(directory)
            rules = lane.directory / "rules.conf"
            worker = SimpleNamespace(pw_uid=os.getuid())
            group = SimpleNamespace(gr_gid=os.getgid())
            render = core.write_rules_file
            def render_missing_audit(*args, **kwargs):
                self.assertFalse(Path(kwargs["audit_log_file"]).exists())
                return render(*args, **kwargs)
            with mock.patch.object(core, "write_rules_file", side_effect=render_missing_audit) as materialize:
                lane.write_primary_rules(rules, state=state, worker=worker, group=group)
            self.assertEqual(materialize.call_count, 1)
            self.assertEqual(lane.audit_file, state / "audit.log")
            self.assertTrue(lane.audit_file.is_file())
            self.assertEqual(lane.audit_file.read_bytes(), b"")
            self.assertEqual(lane.audit_file.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(lane.audit_file, lane.inputs)
            self.assertTrue((state / "audit").is_dir())
            preamble = (FRAMEWORK / "tests/rules/no-crs-baseline.conf").read_text()
            local = self.selected[0].document["rules"].replace("@@AUDIT_LOG@@", str(lane.audit_file))
            local = local.replace("@@AUDIT_LOG_DIR@@", str(state / "audit"))
            self.assertEqual(rules.read_bytes(), (preamble + local).encode())
            self.assertEqual(rules.stat().st_mode & 0o777, 0o600)
            self.assertEqual(lane.directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual((state / "audit").stat().st_mode & 0o777, 0o700)
            self.assertFalse((lane.worker_root / "catalogue-rules.conf").exists())
            for case in self.selected:
                case.verify_unchanged()

    def test_original_paths_are_materialized_without_rewriting_request_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            lane, _ = self.fixture_lane(directory)
            docroot = lane.worker_root / "www"
            docroot.mkdir()
            lane.populate_document_root(docroot)
            for case in self.selected:
                path = docroot / case.document["request"]["path"].lstrip("/")
                self.assertEqual(path.read_bytes(), core.response_body(case.document).encode())
                case.verify_unchanged()

    def test_singleton_materializes_only_original_rules_without_preamble_or_audit(self):
        for path in SINGLETONS:
            with self.subTest(case=path), tempfile.TemporaryDirectory() as directory:
                selected = catalog_cases.load_cases([path], FRAMEWORK)
                lane, state = self.fixture_lane(directory, selected)
                rules = lane.directory / "rules.conf"
                lane.write_primary_rules(rules, state=state,
                    worker=SimpleNamespace(pw_uid=os.getuid()),
                    group=SimpleNamespace(gr_gid=os.getgid()))
                self.assertEqual(rules.read_bytes(), selected[0].document["rules"].encode())
                self.assertIsNone(lane.audit_file)
                self.assertEqual(list(state.iterdir()), [])
                selected[0].verify_unchanged()

    def test_requests_keep_original_method_headers_path_and_body(self):
        for case in [*self.selected, *catalog_cases.load_cases(list(SINGLETONS), FRAMEWORK)]:
            with self.subTest(case=case.case_id), mock.patch.object(
                    self.catalog, "_request", return_value={"status": case.expect["status"]}) as request:
                self.catalog.request(1234, case)
                body = core.request_body_bytes(case.document)
                request.assert_called_once_with(1234, case.document["request"]["path"],
                    method=case.document["request"]["method"],
                    headers=core.request_headers(case.document), body=body or None)

    def test_singleton_keeps_static_readiness_without_writing_the_root_request_path(self):
        for path in SINGLETONS:
            with self.subTest(case=path), tempfile.TemporaryDirectory() as directory:
                lane, _ = self.fixture_lane(directory, self.catalog.selection([path], FRAMEWORK))
                docroot = lane.worker_root / "www"
                docroot.mkdir()
                (docroot / "allow").write_bytes(b"ordinary-response\n")
                lane.populate_document_root(docroot)
                self.assertEqual([p.name for p in docroot.iterdir()], ["allow"])
                self.assertEqual((docroot / "allow").read_bytes(), b"ordinary-response\n")

    def backend_exchange(self, lane, *, method="GET", path="/", body=None, headers=None):
        backend = apache_native.ThreadingHTTPServer(("127.0.0.1", 0), lane.backend_handler())
        backend.timeout = 2
        thread = threading.Thread(target=backend.handle_request)
        thread.start()
        client = http.client.HTTPConnection("127.0.0.1", backend.server_port, timeout=3)
        try:
            client.request(method, path, body=body, headers=headers or {})
            response = client.getresponse()
            return {"status": response.status, "body": response.read(64 * 1024 + 1),
                    "content_type": response.getheader("Content-Type"),
                    "content_length": response.getheader("Content-Length")}
        finally:
            client.close()
            backend.server_close()
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())

    def test_singleton_backend_serves_original_bytes_with_one_actual_get_and_length(self):
        for path in SINGLETONS:
            with self.subTest(case=path), tempfile.TemporaryDirectory() as directory:
                selected = self.catalog.selection([path], FRAMEWORK)
                lane, _ = self.fixture_lane(directory, selected)
                response = self.backend_exchange(lane, headers=core.request_headers(selected[0].document))
                expected = core.response_body(selected[0].document).encode()
                self.assertEqual(response, {"status": 200, "body": expected,
                    "content_type": "text/plain", "content_length": str(len(expected))})
                self.assertEqual(lane.receipt["backend_requests"], [{"method": "GET", "path": "/"}])
                selected[0].verify_unchanged()

    def test_baseline_backend_preserves_original_echo_post_behavior(self):
        with tempfile.TemporaryDirectory() as directory:
            lane, _ = self.fixture_lane(directory)
            payload = b"unchanged default echo bytes"
            response = self.backend_exchange(lane, method="POST", body=payload)
            self.assertEqual(response, {"status": 200, "body": payload,
                "content_type": "text/plain", "content_length": str(len(payload))})

    def test_native_groups_keep_readiness_separate_from_three_original_cases(self):
        groups, cases, readiness = self.catalog.case_groups(
            self.selected, event_rows(self.selected), "native-fixture", {123})
        self.assertEqual(len(groups), 4)
        self.assertEqual(set(cases), {case.case_id for case in self.selected})
        self.assertEqual(readiness, "httpd-123-1")
        self.assertNotIn(readiness, cases.values())

    def test_extra_transaction_and_missing_original_cannot_be_hidden_as_readiness(self):
        with self.assertRaises(NativeLaneError):
            self.catalog.case_groups(self.selected, event_rows(self.selected, extra=True),
                                     "native-fixture", {123})
        with self.assertRaises(NativeLaneError):
            self.catalog.case_groups(self.selected, event_rows(self.selected)[:-4],
                                     "native-fixture", {123})

    def test_shared_native_hash_worker_and_normal_cleanup_checks_remain_effective(self):
        original = event_rows(self.selected)
        changed = deepcopy(original)
        changed[0]["uri"] = "/substituted"
        for rows, workers in ((changed, {123}), (original, {456}), (original[:-1], {123})):
            with self.subTest(workers=workers), self.assertRaises(NativeLaneError):
                self.catalog.case_groups(self.selected, rows, "native-fixture", workers)

    def test_original_audit_rule_phase_status_and_framing_assertions_are_executed(self):
        for case in self.selected:
            with self.subTest(case=case.case_id), tempfile.TemporaryDirectory() as directory:
                body, audit = Path(directory) / "body", Path(directory) / "audit"
                body.write_bytes(b"actual client bytes")
                audit.write_text(f"{case.expect['rule_id']} {case.expect['audit_log']['message']}")
                response = {"status": case.expect["status"], "body": body.read_bytes(), "truncated": False}
                phase = {"phase1": "request_headers", "phase2": "request_body"}[case.phase]
                decision = {"event": "engine_decision", "phase": phase,
                            "rule_id": str(case.expect["rule_id"]), "http_status": case.expect["status"]}
                self.assertEqual(catalog_cases.assert_observation(case, response,
                    body_file=body, audit_file=audit, rows=[decision]), [])
                for bad in (dict(decision, rule_id="992001"), dict(decision, phase="response_body"),
                            dict(decision, http_status=200)):
                    self.assertTrue(catalog_cases.assert_observation(case, response,
                        body_file=body, audit_file=audit, rows=[bad]))
                self.assertTrue(catalog_cases.assert_observation(case, dict(response, truncated=True),
                    body_file=body, audit_file=audit, rows=[decision]))
                audit.write_text("unrelated audit entry")
                self.assertTrue(catalog_cases.assert_observation(case, response,
                    body_file=body, audit_file=audit, rows=[decision]))

    def test_cleanup_stops_host_before_retaining_audit_and_removing_worker_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            lane, state = self.fixture_lane(directory)
            lane.audit_file = state / "audit.log"
            lane.audit_file.write_bytes(b"actual audit entry\n")
            lane.audit_file.chmod(0o600)
            def stopped(instance):
                self.assertIsNone(instance.worker_root)
                self.assertTrue(lane.audit_file.exists())
                instance.receipt["cleanup"].update(master_exit_code=0, process_group_gone=True)
            with mock.patch.object(apache_native.Lane, "cleanup", stopped):
                lane.cleanup()
            self.assertEqual((lane.directory / "audit.log").read_bytes(), b"actual audit entry\n")
            self.assertTrue(lane.receipt["cleanup"]["worker_projection_removed"])
            self.assertFalse(lane.worker_root.exists())

    def test_failed_host_cleanup_preserves_worker_projection_for_diagnosis(self):
        with tempfile.TemporaryDirectory() as directory:
            lane, _ = self.fixture_lane(directory)
            root = lane.worker_root
            with mock.patch.object(apache_native.Lane, "cleanup", side_effect=OSError("stop failed")):
                with self.assertRaises(OSError):
                    lane.cleanup()
            self.assertEqual(lane.worker_root, root)
            self.assertTrue(root.exists())

    def prepared_result(self, directory, selected=None):
        lane, _ = self.fixture_lane(directory, selected)
        lane.receipt.update(artifacts={}, compiler_tools={},
                            workers=[{"pid": 123, "thread_ids": [123, 124]},
                                     {"pid": 456, "thread_ids": [456, 457]}])
        lane.receipt["cleanup"].update(master_exit_code=0, echo_backend_stopped=True,
                                       process_group_gone=True, worker_projection_removed=True)
        tool = lane.directory / "unit-artifact"
        tool.write_bytes(b"bounded unit artifact; never executed")
        lane.receipt["artifacts"]["module"] = _artifact(tool)
        lane.receipt["compiler_tools"]["rustc"] = _artifact(tool)
        if len(lane.selected) == 3:
            lane.receipt["backend_requests"] = []
            audit = lane.directory / "audit.log"
            audit.write_text("\n".join(f"{case.expect['rule_id']} {case.expect['audit_log']['message']}"
                                      for case in lane.selected))
            audit.chmod(0o600)
            lane.receipt["audit_output"] = {"retained": _artifact(audit)}
        else:
            lane.receipt["backend_requests"] = [{"method": "GET", "path": "/"}]
        rows = event_rows(lane.selected, run_id=lane.directory.name)
        (lane.directory / "events.jsonl").write_text("\n".join(json.dumps(row) for row in rows))
        (lane.directory / "events.jsonl").chmod(0o600)
        lane.receipt["readiness"] = {"status": 200, "body_length": 18,
            "request": {"client_port": 45000, "method": "GET", "path": "/allow"}}
        access = ["123\t123\t124\thttpd-123-1\t45000\tGET\t/allow\t200\t18\n"]
        for index, case in enumerate(lane.selected):
            path = lane.directory / f"body-{index}"
            path.write_bytes(core.response_body(case.document).encode() if len(lane.selected) == 1
                             else b"actual observed unit bytes")
            lane.receipt["checks"].append({"name": case.case_id, "catalogue": case.binding(),
                "body_path": str(path), "observed": {"status": case.expect["status"],
                "body": path.read_bytes(), "body_length": path.stat().st_size,
                "request": {"client_port": 45001 + index, "method": case.document["request"]["method"],
                            "path": case.document["request"]["path"]},
                "truncated": False}, "status": "NOT_VERIFIED"})
            access.append(f"123\t123\t124\thttpd-123-{index + 2}\t{45001 + index}\t"
                f"{case.document['request']['method']}\t{case.document['request']['path']}\t"
                f"{case.expect['status']}\t{path.stat().st_size}\n")
        (lane.directory / "requests.log").write_text("".join(access))
        (lane.directory / "requests.log").chmod(0o600)
        return lane

    def test_singleton_finalizer_keeps_two_native_transactions_and_no_invented_audit_rule(self):
        for path in SINGLETONS:
            with self.subTest(case=path), tempfile.TemporaryDirectory() as directory:
                selected = self.catalog.selection([path], FRAMEWORK)
                lane = self.prepared_result(directory, selected)
                with mock.patch.object(NativeLane, "bindings"):
                    lane.verify_final()
                self.assertEqual(lane.receipt["status"], "PASS")
                self.assertEqual(lane.receipt["event_evidence"]["transactions"], 2)
                self.assertEqual(lane.receipt["event_evidence"]["original_case_transactions"], 1)
                self.assertEqual(lane.receipt["readiness"]["native_transaction_id"], "httpd-123-1")
                check = lane.receipt["checks"][0]
                self.assertEqual(check["transaction_id"], "httpd-123-2")
                self.assertEqual(check["catalogue"]["expect"], selected[0].document["expect"])
                self.assertNotIn("audit_rule_id", check)
                self.assertNotIn("audit_artifact", check)
                self.assertNotIn("audit_output", lane.receipt)
                self.assertFalse((lane.directory / "audit.log").exists())

    def test_singleton_cannot_pass_missing_or_duplicate_backend_request(self):
        for requests in ([], [{"method": "GET", "path": "/"}] * 2):
            with self.subTest(requests=requests), tempfile.TemporaryDirectory() as directory:
                lane = self.prepared_result(directory, self.catalog.selection([SINGLETONS[0]], FRAMEWORK))
                lane.receipt["backend_requests"] = requests
                with mock.patch.object(NativeLane, "bindings"), self.assertRaises(NativeLaneError):
                    lane.verify_final()

    def test_singleton_original_body_status_framing_and_no_intervention_assertions_remain_effective(self):
        for path in SINGLETONS:
            with self.subTest(case=path), tempfile.TemporaryDirectory() as directory:
                case = self.catalog.selection([path], FRAMEWORK)[0]
                body = Path(directory) / "body"
                body.write_bytes(core.response_body(case.document).encode())
                response = {"status": 200, "body": body.read_bytes(), "truncated": False}
                self.assertEqual(catalog_cases.assert_observation(case, response,
                    body_file=body, audit_file=None, rows=[]), [])
                for bad_response, rows in ((dict(response, status=403), []),
                        (dict(response, truncated=True), []),
                        (response, [{"event": "engine_decision"}])):
                    self.assertTrue(catalog_cases.assert_observation(case, bad_response,
                        body_file=body, audit_file=None, rows=rows))
                body.write_bytes(b"unexpected body without the original marker")
                self.assertTrue(catalog_cases.assert_observation(case,
                    dict(response, body=body.read_bytes()), body_file=body, audit_file=None, rows=[]))

    def test_finalizer_consumes_original_outputs_and_reports_only_executing_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            lane = self.prepared_result(directory)
            with mock.patch.object(NativeLane, "bindings"):
                lane.verify_final()
            self.assertEqual(lane.receipt["status"], "PASS")
            self.assertEqual(lane.receipt["event_evidence"]["observed_worker_pids"], [123, 456])
            self.assertEqual(lane.receipt["event_evidence"]["original_case_executing_worker_pids"], [123])
            self.assertEqual(lane.receipt["event_evidence"]["extra_readiness_transactions"], 1)
            self.assertTrue(all(check["status"] == "PASS" for check in lane.receipt["checks"]))

    def test_finalizer_cannot_pass_correct_native_events_with_wrong_actual_client_status(self):
        with tempfile.TemporaryDirectory() as directory:
            lane = self.prepared_result(directory)
            lane.receipt["checks"][0]["observed"]["status"] = 200
            with mock.patch.object(NativeLane, "bindings"), self.assertRaises(NativeLaneError):
                lane.verify_final()
            self.assertEqual(lane.receipt["checks"][0]["status"], "FAIL")

    def test_cli_on_demand_and_selection_are_checked_before_lane_factory(self):
        arguments = ["--apache-prefix", "/fixture/apache", "--worker-parent", "/fixture/workers"]
        arguments += [item for path in CASES for item in ("--case", str(path))]
        for admission, paths in (("0", arguments), ("1", arguments[:-2])):
            with self.subTest(admission=admission), mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": admission}), \
                    mock.patch.object(ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK)), \
                    mock.patch.object(apache_native, "run_lane") as run, redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as failure:
                self.catalog.main(paths)
            self.assertEqual(failure.exception.code, 2)
            run.assert_not_called()

    def test_cli_passes_selected_originals_to_existing_cleanup_factory(self):
        for paths in (CASES, (SINGLETONS[0],), (SINGLETONS[1],)):
            arguments = ["--apache-prefix", "/fixture/apache", "--worker-parent", "/fixture/workers"]
            arguments += [item for path in paths for item in ("--case", str(path))]
            with self.subTest(paths=paths), mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}), \
                    mock.patch.object(ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK)), \
                    mock.patch.object(apache_native, "run_lane", return_value=77) as run:
                self.assertEqual(self.catalog.main(arguments), 77)
            self.assertEqual(run.call_args.kwargs, {"lane_factory": self.catalog.Lane})
            self.assertEqual(run.call_args.args[0].case, list(paths))


    def rewrite_original_p2_events(self, lane, changes, *, event=None):
        path = lane.directory / "events.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        previous = {}
        for row in rows:
            if row.get("rule_id") == "1100101" and row.get("event") in {"engine_decision", "phase2_intervention"} \
                    and (event is None or row["event"] == event):
                row.update(changes)
            pid = row["transaction_id"].split("-")[1]
            row["previous_event_hash"] = previous.get(pid, 0)
            row["event_hash"] = previous[pid] = event_integrity_hash(row, row["previous_event_hash"])
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        path.chmod(0o600)
        return rows

    def test_original_p2_full_offered_body_eos_retention_and_compatibility_counter(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = self.prepared_result(temporary)
            rows = self.rewrite_original_p2_events(lane, {})
            selected = next(case for case in lane.selected if case.phase == "phase2")
            self.assertEqual(len(core.request_body_bytes(selected.document)), 26)
            p2 = [row for row in rows if row.get("rule_id") == "1100101"
                  and row["event"] in {"engine_decision", "phase2_intervention"}]
            self.assertEqual(len(p2), 2)
            self.assertTrue(all(row["body_bytes_seen"] == 26 and row["body_bytes_inspected"] == 0
                                and row["eos_seen"] is True and row["body_truncated"] is False for row in p2))
            with mock.patch.object(lane, "verify_runtime_artifacts"):
                lane.verify_final()
            self.assertEqual(lane.receipt["status"], "PASS")
            self.assertEqual(lane.receipt["backend_requests"], [])
            selected.verify_unchanged()

    def test_original_p2_rehashed_partial_missing_eos_or_commit_cannot_pass(self):
        for changes in ({"body_bytes_seen": 25}, {"body_bytes_seen": 27}, {"body_bytes_inspected": 26},
                        {"eos_seen": False}, {"body_truncated": True}, {"body_limit_outcome": "process_partial"},
                        {"headers_sent": True}, {"body_started": True}, {"response_committed": True}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as temporary:
                lane = self.prepared_result(temporary)
                self.rewrite_original_p2_events(lane, changes)
                with mock.patch.object(lane, "verify_runtime_artifacts"), self.assertRaises(NativeLaneError):
                    lane.verify_final()
                p2 = next(check for check in lane.receipt["checks"] if check["name"] == "deny_request_body_marker_403")
                self.assertEqual(p2["status"], "FAIL")

    def test_original_p2_actual_deny_outcome_cannot_be_substituted(self):
        for changes in ({"actual_action": "log_only"}, {"visible_http_status": 0},
                        {"transport_result": "log_only"}, {"rule_id": "1100001"},
                        {"phase": "request_headers"}, {"connection_aborted": True}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as temporary:
                lane = self.prepared_result(temporary)
                self.rewrite_original_p2_events(lane, changes, event="phase2_intervention")
                with mock.patch.object(lane, "verify_runtime_artifacts"), self.assertRaises(NativeLaneError):
                    lane.verify_final()

    def test_original_baseline_trio_cannot_hide_an_echo_origin_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = self.prepared_result(temporary)
            lane.receipt["backend_requests"] = [{"method": "POST", "path": "/no-crs/request-body"}]
            with mock.patch.object(lane, "verify_runtime_artifacts"), self.assertRaisesRegex(NativeLaneError, "origin"):
                lane.verify_final()

    def original_p4_case(self):
        path = FRAMEWORK / "tests/cases/no-crs-baseline/deny_response_body_marker_403.yaml"
        document = dict(core.load_case(path))
        options = {"origin_response_content_type": True} if "origin_response_content_type" in catalog_cases.CatalogCase.__dataclass_fields__ else {}
        return catalog_cases.CatalogCase(path, document, _artifact(path), core.runtime_case_id(document, path),
                                        core.effective_expect(document), "phase4", **options)

    def buffered_result(self, directory, *, allow=False):
        selected = catalog_cases.load_cases([SINGLETONS[0]], FRAMEWORK) if allow else [self.original_p4_case()]
        lane = self.prepared_result(directory, selected)
        Path(lane.receipt["checks"][0]["body_path"]).chmod(0o600)
        lane.buffered_p4, lane.backend = True, SimpleNamespace(server_port=8123)
        case, payload = selected[0], core.response_body(selected[0].document).encode()
        lane.additional_proxy_configuration()
        lane.receipt["backend_requests"] = [dict(case.document["request"])]
        lane.receipt["backend_responses"] = [{"method": "GET", "path": case.document["request"]["path"],
            "status": 200, "content_type": case.document["response"].get("content_type", "text/plain"),
            "content_length": len(payload), "body_sha256": hashlib.sha256(payload).hexdigest(), "bytes_written": len(payload)}]
        if not allow:
            audit = lane.directory / "audit.log"
            audit.write_text("1100301 no-crs phase-4 intervention probe\n")
            audit.chmod(0o600)
            lane.receipt["audit_output"] = {"retained": _artifact(audit)}
            self.buffered_client_body(lane, b"<html>403</html>\n")
        return lane

    def buffered_client_body(self, lane, payload):
        check = lane.receipt["checks"][0]
        Path(check["body_path"]).write_bytes(payload)
        check["observed"].update(body=payload, body_length=len(payload))
        access = lane.directory / "requests.log"
        lines = access.read_text().splitlines()
        lines[-1] = lines[-1].rsplit("\t", 1)[0] + "\t" + str(len(payload))
        access.write_text("\n".join(lines) + "\n")

    def rewrite_p4(self, lane, changes):
        path = lane.directory / "events.jsonl"
        rows, previous = [json.loads(line) for line in path.read_text().splitlines()], {}
        for row in rows:
            if row["transaction_id"] == "httpd-123-2" and row["phase"] == "response_body":
                row.update(changes)
            pid = row["transaction_id"].split("-")[1]
            row["previous_event_hash"] = previous.get(pid, 0)
            row["event_hash"] = previous[pid] = event_integrity_hash(row, row["previous_event_hash"])
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return rows

    def test_buffered_p4_explicit_cli_and_default_closed_response_binding(self):
        case = self.original_p4_case()
        args = SimpleNamespace(case=[case.path], buffered_p4=True)
        with mock.patch.object(argparse.ArgumentParser, "parse_args", return_value=args), mock.patch.object(ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK)), mock.patch.object(apache_native, "run_lane", return_value=77), redirect_stderr(io.StringIO()):
            try:
                code = self.catalog.main([])
            except SystemExit as error:
                code = error.code
            self.assertEqual(code, 77, "explicit buffered original must reach the complete materializer")
        with self.assertRaises(NativeLaneError):
            self.catalog.selection([case.path], FRAMEWORK)
        self.assertIs(case.binding().get("origin_response_content_type"), True)
        self.assertEqual(case.binding().get("response_sha256"), catalog_cases._digest(case.document["response"]))

    def test_buffered_p4_materializer_retains_original_rules_audit_origin_and_scope(self):
        case = self.original_p4_case()
        with tempfile.TemporaryDirectory() as temporary:
            lane, state = self.fixture_lane(temporary, [case])
            lane.buffered_p4, lane.backend = True, SimpleNamespace(server_port=8123)
            rules = lane.directory / "rules.conf"
            lane.write_primary_rules(rules, state=state, worker=SimpleNamespace(pw_uid=os.getuid()), group=SimpleNamespace(gr_gid=os.getgid()))
            expected = (FRAMEWORK / "tests/rules/no-crs-baseline.conf").read_text() + case.document["rules"].replace("@@AUDIT_LOG@@", str(state / "audit.log")).replace("@@AUDIT_LOG_DIR@@", str(state / "audit"))
            self.assertEqual(rules.read_text(), expected)
            self.assertEqual(lane.audit_file, state / "audit.log")
            config = lane.additional_proxy_configuration()
            self.assertIn('modsecurity_response_body_mode buffered', config)
            self.assertIn('modsecurity_response_capture_limit 65536', config)
            self.assertIn('<LocationMatch "^/no-crs/response-body$">', config)
            self.assertEqual(self.backend_exchange(lane, path=case.document["request"]["path"]), {"status": 200, "body": b"no-crs-response-body-marker", "content_type": "text/plain", "content_length": "27"})
            self.assertEqual(lane.receipt["backend_responses"][0]["bytes_written"], 27)
        case.verify_unchanged()

    def test_buffered_p4_finalizer_requires_complete_precommit_denial(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = self.buffered_result(temporary)
            with mock.patch.object(NativeLane, "bindings"):
                lane.verify_final()
            self.assertEqual(lane.receipt["checks"][0]["audit_rule_id"], 1100301)
            with mock.patch.dict(lane.receipt, backend_responses=[]), mock.patch.object(NativeLane, "bindings"), self.assertRaises(NativeLaneError):
                lane.verify_final()
        changes = [("body_bytes_seen",26),("body_bytes_seen",28),("body_bytes_inspected",26),("eos_seen",False),("body_truncated",True),("body_limit_outcome","process_partial"),("headers_sent",True),("body_started",True),("response_committed",True),("actual_action","log_only"),("visible_http_status",0),("transport_result","log_only"),("connection_aborted",True)]
        for key, value in changes:
            with self.subTest(field=key, value=value), tempfile.TemporaryDirectory() as temporary:
                lane = self.buffered_result(temporary)
                rows = self.rewrite_p4(lane, {key:value})
                groups, cases, _ = self.catalog.case_groups(lane.selected, rows, lane.directory.name, {123,456})
                with self.assertRaises(NativeLaneError):
                    lane.verify_catalogue(groups, cases, lane.directory / "audit.log")

    def test_buffered_original_allow_replays_exact_bytes_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            lane = self.buffered_result(temporary, allow=True)
            with mock.patch.object(NativeLane, "bindings"):
                lane.verify_final()
            self.assertEqual(lane.receipt["event_evidence"]["transactions"], 2)
            self.buffered_client_body(lane, core.response_body(lane.selected[0].document).encode()*2)
            with mock.patch.object(NativeLane, "bindings"), self.assertRaises(NativeLaneError):
                lane.verify_final()


if __name__ == "__main__":
    unittest.main()
