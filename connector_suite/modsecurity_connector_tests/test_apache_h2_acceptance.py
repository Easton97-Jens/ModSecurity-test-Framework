"""Reader corruption controls; host qualification remains a separate real run."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import load_source, test_root

RUNNER = load_source(test_root() / "connector_suite/adapters/apache/harness/apache_h2_acceptance.py")


class ApacheH2AcceptanceTests(unittest.TestCase):
    def test_selected_framework_source_hashes_outside_artifact_storage(self):
        source = test_root() / "connector_suite/adapters/apache/harness/apache_h2_acceptance.py"
        expected = RUNNER.hashlib.sha256(source.read_bytes()).hexdigest()
        self.assertEqual(RUNNER.source_digest(source), expected)

    def test_source_hash_rejects_foreign_sibling_and_traversal_paths(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-source-boundary-") as temporary:
            root = Path(temporary)
            framework = root / "framework"
            framework.mkdir()
            sibling = root / "framework-other"
            sibling.mkdir()
            foreign = sibling / "runner.py"
            foreign.write_bytes(b"foreign source\n")
            with mock.patch.object(RUNNER, "FRAMEWORK", framework):
                for path in (foreign, framework / ".." / sibling.name / foreign.name):
                    with self.subTest(path=path), self.assertRaises(ValueError):
                        RUNNER.source_digest(path)

    def test_source_hash_rejects_symlink_components_and_hardlinks(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-source-links-") as temporary:
            root = Path(temporary)
            source = root / "real" / "runner.py"
            source.parent.mkdir()
            source.write_bytes(b"selected source\n")
            leaf = root / "leaf.py"
            leaf.symlink_to(source)
            directory = root / "linked-directory"
            directory.symlink_to(source.parent, target_is_directory=True)
            hardlink = root / "hardlink.py"
            os.link(source, hardlink)
            with mock.patch.object(RUNNER, "FRAMEWORK", root):
                for path in (leaf, directory / source.name, hardlink):
                    with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                        RUNNER.source_digest(path)

    def test_source_hash_admission_does_not_expand_artifact_access(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-source-write-") as temporary:
            root = Path(temporary)
            framework, storage = root / "framework", root / "storage"
            framework.mkdir()
            storage.mkdir()
            source = framework / "runner.py"
            source.write_bytes(b"selected source\n")
            artifact = storage / "evidence.json"
            with mock.patch.object(RUNNER, "FRAMEWORK", framework), \
                    mock.patch.object(RUNNER.HOST.BASE, "AUTHORIZED_STORAGE_ROOT", storage):
                self.assertEqual(RUNNER.source_digest(source), RUNNER.hashlib.sha256(source.read_bytes()).hexdigest())
                with self.assertRaises(ValueError):
                    RUNNER.digest(source)
                with self.assertRaises(ValueError):
                    RUNNER.write_json(framework / "evidence.json", {"status": "PASS"})
                self.assertFalse((framework / "evidence.json").exists())
                RUNNER.write_json(artifact, {"status": "PASS"})
                self.assertEqual(RUNNER.digest(artifact), RUNNER.hashlib.sha256(artifact.read_bytes()).hexdigest())

    def test_upstream_writer_preserves_consumed_post_entity(self):
        handler = object.__new__(RUNNER.PostHandler)
        handler.server = SimpleNamespace(apache_scenario="allow")
        rows = (
            {"method": "POST", "request_bytes": len(RUNNER.ALLOW_REQUEST_BODY),
             "request_sha256": RUNNER.hashlib.sha256(RUNNER.ALLOW_REQUEST_BODY).hexdigest(),
             "request_eos": True},
            {"method": "GET", "request_bytes": 0, "request_eos": True},
        )
        with mock.patch.object(RUNNER.DRIVER.Handler, "write_response", autospec=True) as writer:
            for row in rows:
                with self.subTest(method=row["method"]):
                    expected = dict(row)
                    handler.write_response("target", row)
                    self.assertEqual(row, expected)
                    self.assertFalse(hasattr(handler, "request_entity"))
            self.assertEqual(writer.call_count, len(rows))

    def test_distinct_header_and_uri_rules_and_allowed_post(self):
        self.assertIn('REQUEST_URI', RUNNER.rules("phase1"))
        self.assertNotIn('REQUEST_HEADERS:X-Modsec-P1', RUNNER.rules("phase1"))
        self.assertIn('REQUEST_HEADERS:X-Modsec-P1', RUNNER.rules("phase1_header"))
        self.assertIn('id:1100001,phase:1,deny,status:403', RUNNER.rules("phase1_header"))
        self.assertEqual(RUNNER.rules("phase2"), RUNNER.rules("phase2_allow"))
        with tempfile.TemporaryDirectory(prefix="apache-post-") as root:
            output = Path(root)
            paths = {"target": "/target"}
            row = {"arrivals": 1, "method": "POST", "request_bytes": len(RUNNER.ALLOW_REQUEST_BODY),
                   "request_sha256": RUNNER.hashlib.sha256(RUNNER.ALLOW_REQUEST_BODY).hexdigest(),
                   "request_eos": True}
            start = {"event": "request_started", "name": "target", "method": "POST",
                     "upload_bytes": len(RUNNER.ALLOW_REQUEST_BODY)}
            def validate(value, request):
                (output / "upstream.json").write_text(json.dumps({"paths": {"/target": value}}))
                RUNNER.validate_request_entity(output, paths, [request], "phase2_allow")
            validate(row, start)
            for key, wrong in (("arrivals", 2), ("method", "GET"), ("request_bytes", 0),
                               ("request_sha256", "0" * 64), ("request_eos", False)):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    validate(dict(row, **{key: wrong}), start)
            for key, wrong in (("method", "GET"), ("upload_bytes", 0)):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    validate(row, dict(start, **{key: wrong}))

    def test_allowed_controls_reject_disruptive_rules(self):
        with tempfile.TemporaryDirectory(prefix="apache-controls-") as root:
            output = Path(root)
            paths, completed, values = self.fixture(output)
            values["native-events.jsonl"].append(dict(values["native-events.jsonl"][0], rule_id="1100001"))
            self.write(output, values)
            with self.assertRaisesRegex(ValueError, "allowed stream matched"):
                RUNNER.validate_native(output, paths, completed, "phase1")

    def test_limit_rules_and_native_engine_provenance(self):
        with tempfile.TemporaryDirectory(prefix="apache-limit-") as root:
            output = Path(root)
            paths = {"target": "/target"}
            for scenario in sorted(RUNNER.LIMIT_SCENARIOS):
                with self.subTest(scenario=scenario):
                    count = 7 if scenario == "limit_under" else 8
                    messages = [f"Appending response body: {count} bytes. Limit set to: 8", "Starting phase RESPONSE_BODY."]
                    events = []
                    if scenario == "limit_partial":
                        messages += ["Response body limit is marked to process partial", '(Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.',
                                     'Target value: "first-by" (Variable: RESPONSE_BODY)', 'Rule returned 0.']
                    if scenario == "limit_reject":
                        messages += ["Response body limit is marked to reject"]
                        events = [{"transaction_id": "/target", "event": "body_limit", "phase": "response_body", "rule_id": "", "body_limit_outcome": "reject",
                                   "response_committed": True, "actual_action": "abort_connection", "requested_action": "deny", "http_status": 403}]
                    debug = "".join(f"[native-id] [/target] [9] {line}\n" for line in messages)
                    (output / "engine-debug.log").write_text(debug)
                    (output / "native-events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
                    proof = RUNNER.validate_engine_limit(output, paths, scenario)
                    self.assertEqual(proof["limit_bytes"], 8)
                    self.assertIn("SecResponseBodyLimit 8", RUNNER.rules(scenario))
                    (output / "engine-debug.log").write_text(debug.replace("[/target]", "[/foreign]"))
                    with self.assertRaises(ValueError):
                        RUNNER.validate_engine_limit(output, paths, scenario)

    def test_native_limit_rejects_wrong_phase_rule_and_target_contradictions(self):
        limit = {"transaction_id": "/target", "event": "body_limit", "phase": "response_body", "rule_id": "",
                 "body_limit_outcome": "reject", "response_committed": True, "actual_action": "abort_connection",
                 "requested_action": "deny", "http_status": 403}
        marker = {"event": "rule_match", "rule_id": "1199101", "phase": "request_headers",
                  "requested_action": "allow", "actual_action": "allow"}
        RUNNER.validate_limit_native_events([marker, limit], [limit])
        for key, wrong in (("phase", 2), ("phase", "request_body"), ("phase", "response_headers"),
                           ("phase", None), ("rule_id", "1199204"), ("rule_id", None), ("rule_id", 0)):
            with self.subTest(key=key, wrong=wrong), self.assertRaises(ValueError):
                changed = dict(limit, **{key: wrong})
                RUNNER.validate_limit_native_events([changed], [changed])
        for changed in (dict(marker, rule_id="1199204"), dict(marker, phase="response_body"),
                        dict(marker, actual_action="log_only"), dict(marker, requested_action="deny"),
                        dict(marker, event="phase4_intervention"), dict(marker, event="connector_error"),
                        {"event": "rule_match", "rule_id": "1199204", "phase": "response_body",
                         "requested_action": "deny", "actual_action": "log_only"}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                RUNNER.validate_limit_native_events([marker, limit, changed], [limit])
        with tempfile.TemporaryDirectory(prefix="apache-limit-conflict-") as root:
            output = Path(root)
            messages = ["Appending response body: 7 bytes. Limit set to: 8", "Starting phase RESPONSE_BODY.",
                        "Response body limit is marked to reject"]
            (output / "engine-debug.log").write_text("".join(f"[native-id] [/target] [9] {line}\n" for line in messages))
            def verify(events):
                (output / "native-events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
                RUNNER.validate_engine_limit(output, {"target": "/target"}, "limit_reject")
            verify([limit])
            for changed in (dict(limit, phase=2), dict(limit, rule_id="1199204")):
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    verify([changed])
            with self.assertRaises(ValueError):
                verify([limit, dict(limit, actual_action="log_only")])

    def test_curl_denies_keep_original_completion_requirement(self):
        completed = {"target": {"status": 403, "transport_end": "end_stream", "curl_code": 18}}
        for scenario in ("phase1", "phase2", "phase3"):
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                RUNNER.validate_target_outcome(completed, None, [], scenario)
        RUNNER.validate_target_outcome(completed, None, [], "phase1_header")
        completed["target"]["transport_end"] = "reset"
        with self.assertRaises(ValueError):
            RUNNER.validate_target_outcome(completed, None, [], "phase1_header")

    def client_fixture(self):
        paths = {name: f"/apache-h2/client/{name}" for name in ("target", "peer", "followup")}
        rows = []
        for name, stream in (("peer", 1), ("target", 3), ("followup", 5)):
            start, end = (10, 12) if name == "followup" else (1, 7)
            rows.extend([
                {"name": name, "event": "request_started", "path": paths[name],
                 "monotonic_ns": start * 10**9},
                {"name": name, "event": "debug_observation", "stream_id": stream,
                 "conn_id": 0, "monotonic_ns": start * 10**9 + 1,
                 "observation": f"[HTTP/2] [{stream}] OPENED stream for https://127.0.0.1:443" + paths[name]},
                {"name": name, "event": "completed", "stream_id": stream,
                 "conn_id": -1 if name == "target" else 0, "http_version": 3,
                 "curl_code": 0, "status": 200, "monotonic_ns": end * 10**9},
            ])
        rows.append({"name": "peer", "event": "debug_observation", "alpn": "h2",
                     "monotonic_ns": 10**9 + 2})
        return paths, rows

    def test_client_keeps_detached_completion_and_uses_observed_stream_connection(self):
        paths, rows = self.client_fixture()
        original = copy.deepcopy(rows)
        completed, reset = RUNNER.client_completions(rows, paths, "streaming")
        self.assertEqual(completed["target"]["conn_id"], -1)
        self.assertEqual(completed["target"]["stream_id"], 3)
        self.assertEqual(rows, original)
        self.assertIsNone(reset)

    def test_client_rejects_missing_or_foreign_detached_stream_observations(self):
        for mutation in ("missing", "duplicate", "foreign_stream", "negative_connection",
                         "late", "before_start", "completion_stream", "peer_connection",
                         "followup_connection", "h1", "duplicate_completion", "peer_status"):
            with self.subTest(mutation=mutation):
                paths, rows = self.client_fixture()
                opening = next(row for row in rows if row["name"] == "target"
                               and row["event"] == "debug_observation")
                completed = {row["name"]: row for row in rows if row["event"] == "completed"}
                if mutation == "missing":
                    rows.remove(opening)
                elif mutation == "duplicate":
                    rows.insert(rows.index(opening), dict(opening))
                elif mutation == "foreign_stream":
                    opening["stream_id"] = 7
                elif mutation == "negative_connection":
                    opening["conn_id"] = -1
                elif mutation == "late":
                    opening["monotonic_ns"] = completed["target"]["monotonic_ns"]
                elif mutation == "before_start":
                    opening["monotonic_ns"] = 1
                elif mutation == "completion_stream":
                    completed["target"]["stream_id"] = 7
                elif mutation == "peer_connection":
                    completed["peer"]["conn_id"] = 1
                elif mutation == "followup_connection":
                    completed["followup"]["conn_id"] = 1
                elif mutation == "h1":
                    completed["target"]["http_version"] = 2
                elif mutation == "duplicate_completion":
                    rows.append(dict(completed["target"]))
                else:
                    completed["peer"]["status"] = 403
                with self.assertRaises(ValueError):
                    RUNNER.client_completions(rows, paths, "streaming")

    def fixture(self, output):
        paths = {name: f"/apache-h2/unit/{name}" for name in ("target", "peer", "followup")}
        completed = {name: {"stream_id": stream} for name, stream in (("target", 3), ("peer", 1), ("followup", 5))}
        for name, item in completed.items():
            item["status"] = 403 if name == "target" else 200
        cleanup = [{"uri": path, "transaction_id": path, "stream_id": completed[name]["stream_id"],
                    "stream_tag": "19000-0-" + str(completed[name]["stream_id"]),
                    "connection_id": 19, "context_seen": True, "native_context_cleared": True,
                    "monotonic_ns": 1000 + completed[name]["stream_id"]}
                   for name, path in paths.items()]
        access = [{"uri": path, "protocol": "HTTP/2.0", "stream_id": str(completed[name]["stream_id"]),
                   "stream_tag": "19000-0-" + str(completed[name]["stream_id"]), "status": completed[name]["status"]}
                  for name, path in paths.items()]
        native = [{"transaction_id": paths[name], "rule_id": str(1199100 + phase)}
                  for name in ("peer", "followup") for phase in range(1, 5)]
        native.append({"transaction_id": paths["target"], "rule_id": "1199201", "requested_action": "deny", "actual_action": "deny"})
        for item in native:
            item.update(connector="apache", integration_mode="native-httpd-module", uri=item["transaction_id"])
        values = {"native-events.jsonl": native, "native-cleanup.jsonl": cleanup, "access.jsonl": access}
        (output / "error.log").write_text("\n".join(
            f'[id "{1199100 + phase}"] [uri "{paths[name]}"] [unique_id "{paths[name]}"]'
            for name in ("peer", "followup") for phase in (3, 4)) + "\n")
        self.write(output, values)
        return paths, completed, values

    def write(self, output, values):
        for name, rows in values.items():
            (output / name).write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_reader_accepts_complete_independent_native_binding(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-reader-") as directory:
            output = Path(directory)
            paths, completed, _values = self.fixture(output)
            proof = RUNNER.validate_native(output, paths, completed, "phase1")
            self.assertEqual(proof["native_cleanup_count"], 3)

    def test_reader_rejects_missing_duplicate_wrong_stream_and_foreign_cleanup(self):
        for mutation in ("missing", "duplicate", "wrong_stream", "foreign_tx", "not_cleared", "never_seen"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix="apache-h2-corrupt-") as directory:
                output = Path(directory)
                paths, completed, baseline = self.fixture(output)
                values = copy.deepcopy(baseline)
                rows = values["native-cleanup.jsonl"]
                if mutation == "missing":
                    rows.pop()
                elif mutation == "duplicate":
                    rows.append(dict(rows[0]))
                elif mutation == "wrong_stream":
                    rows[0]["stream_id"] = 7
                elif mutation == "foreign_tx":
                    rows[0]["transaction_id"] = "/foreign/transaction"
                elif mutation == "not_cleared":
                    rows[0]["native_context_cleared"] = False
                else:
                    rows[0]["context_seen"] = False
                self.write(output, values)
                with self.assertRaises(ValueError):
                    RUNNER.validate_native(output, paths, completed, "phase1")

    def test_reader_rejects_native_h1_fallback_rule_and_connection_misbinding(self):
        for mutation in ("h1", "rule", "connection", "foreign_event"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix="apache-h2-binding-") as directory:
                output = Path(directory)
                paths, completed, values = self.fixture(output)
                if mutation == "h1":
                    values["access.jsonl"][0]["protocol"] = "HTTP/1.1"
                elif mutation == "rule":
                    values["native-events.jsonl"][-1]["rule_id"] = "1199202"
                elif mutation == "connection":
                    values["native-cleanup.jsonl"][1]["stream_tag"] = "19000-9-1"
                    values["access.jsonl"][1]["stream_tag"] = "19000-9-1"
                else:
                    values["native-events.jsonl"][0]["transaction_id"] = "/foreign"
                self.write(output, values)
                with self.assertRaises(ValueError):
                    RUNNER.validate_native(output, paths, completed, "phase1")

    def test_partial_json_and_zero_native_records_fail(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-partial-") as directory:
            output = Path(directory)
            paths, completed, _values = self.fixture(output)
            (output / "native-events.jsonl").write_bytes(b'{"incomplete":')
            with self.assertRaises(ValueError):
                RUNNER.validate_native(output, paths, completed, "phase1")
            (output / "native-events.jsonl").write_bytes(b"")
            with self.assertRaises(ValueError):
                RUNNER.validate_native(output, paths, completed, "phase1")

    def test_native_response_phase_marker_requires_exact_rule_and_transaction(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-phase-log-") as directory:
            output = Path(directory)
            paths, completed, _values = self.fixture(output)
            original = (output / "error.log").read_text()
            for corrupted in ("", original.replace(paths["peer"], "/foreign"),
                              original + original, original.replace('1199104', '1199109')):
                (output / "error.log").write_text(corrupted)
                with self.subTest(log=corrupted), self.assertRaises(ValueError):
                    RUNNER.validate_native(output, paths, completed, "phase1")

    def test_bundle_rejects_changed_file_before_semantic_evaluation(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-integrity-") as directory:
            output = Path(directory)
            (output / "client.jsonl").write_text("{}\n")
            (output / "receipt.json").write_text(json.dumps({"case_id": "apache_h2_allow", "sha256": {"client.jsonl": "0" * 64}}))
            with self.assertRaisesRegex(ValueError, "digest"):
                RUNNER.validate_bundle(output, "apache_h2_allow", {})

    def test_detached_completion_uses_the_connection_observed_when_the_stream_opened(self):
        paths = {name: f"/apache-h2/unit/{name}" for name in ("target", "peer", "followup")}
        rows = []
        for name, start, end, stream in (
            ("target", 20, 60, 3), ("peer", 10, 80, 1), ("followup", 90, 120, 5),
        ):
            rows.extend((
                {"event": "request_started", "name": name, "path": paths[name], "monotonic_ns": start},
                {"event": "debug_observation", "name": name, "stream_id": stream, "conn_id": 0,
                 "monotonic_ns": start + 1, "observation": f"[HTTP/2] [{stream}] OPENED stream"},
                {"event": "completed", "name": name, "stream_id": stream, "http_version": 3,
                 "conn_id": -1 if name == "target" else 0, "status": 200, "curl_code": 0,
                 "monotonic_ns": end},
            ))
        rows.append({"event": "debug_observation", "name": "peer", "alpn": "h2", "monotonic_ns": 11})
        rows.sort(key=lambda row: row["monotonic_ns"])

        completed, reset = RUNNER.client_completions(rows, paths, "streaming")
        self.assertEqual(completed["target"]["conn_id"], -1)
        self.assertIsNone(reset)

        peer_opening = next(row for row in rows if row.get("stream_id") == 1 and row["event"] == "debug_observation")
        peer_opening["conn_id"] = 1
        with self.assertRaisesRegex(ValueError, "connection observation mismatch"):
            RUNNER.client_completions(rows, paths, "streaming")

    def test_native_peer_cleanup_cannot_precede_observed_reset(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-barrier-") as directory:
            output = Path(directory)
            paths, _completed, values = self.fixture(output)
            reset = {"monotonic_ns": 500}
            RUNNER.validate_cleanup_barrier(output, paths, "strict", [], reset)
            values["native-cleanup.jsonl"][1]["monotonic_ns"] = 400
            self.write(output, values)
            with self.assertRaisesRegex(ValueError, "preceded"):
                RUNNER.validate_cleanup_barrier(output, paths, "strict", [], reset)

    def test_client_release_request_waits_for_real_matching_native_cleanup(self):
        gate = RUNNER.CleanupGate()
        gate.set()
        self.assertTrue(gate.requested.is_set())
        self.assertFalse(gate.is_set())
        backend = SimpleNamespace(lock=threading.Lock(), peer_release=gate, target_stream=3,
                                  proof={"native_cleanup_gate": {}})
        target = {"transaction_id": "/target", "stream_id": 3, "context_seen": True,
                  "native_context_cleared": True, "monotonic_ns": 10}
        for field, wrong in (("transaction_id", "/foreign"), ("stream_id", 7),
                             ("context_seen", False), ("native_context_cleared", False)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                RUNNER.allow_peer_after_cleanup(backend, dict(target, **{field: wrong}), {"target": "/target"})
            self.assertFalse(gate.is_set())
        RUNNER.allow_peer_after_cleanup(backend, target, {"target": "/target"})
        self.assertTrue(gate.is_set())

    def test_late_forced_or_foreign_cleanup_cannot_qualify_live_peer(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-live-gate-") as directory:
            output = Path(directory)
            paths, _completed, _values = self.fixture(output)
            baseline = {"released": True, "forced": False, "error": None, "target_stream": 3,
                        "target_cleanup_ns": 1003, "peer_released_ns": 1010}
            rows = [{"name": name, "event": event, "monotonic_ns": timestamp} for name, event, timestamp in (
                ("peer", "first_data", 1020), ("peer", "completed", 1030), ("followup", "request_started", 1040))]
            (output / "upstream.json").write_text(json.dumps({"native_cleanup_gate": baseline}))
            RUNNER.validate_live_cleanup_gate(output, paths, rows)
            for field, wrong in (("released", False), ("forced", True), ("error", "bad"),
                                 ("target_stream", 7), ("target_cleanup_ns", 1004), ("peer_released_ns", 1035)):
                (output / "upstream.json").write_text(json.dumps({"native_cleanup_gate": dict(baseline, **{field: wrong})}))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    RUNNER.validate_live_cleanup_gate(output, paths, rows)

    def test_same_final_peer_data_frame_can_supply_first_byte_and_completion(self):
        with tempfile.TemporaryDirectory(prefix="apache-h2-final-frame-") as directory:
            output = Path(directory)
            paths, _completed, _values = self.fixture(output)
            baseline = {"released": True, "forced": False, "error": None, "target_stream": 3,
                        "target_cleanup_ns": 1003, "peer_released_ns": 1010}
            frame = {"name": "peer", "direction": "received", "type": 0, "flags": 1,
                     "stream_id": 1, "size": 26, "entity_bytes": 26, "monotonic_ns": 1020}
            rows = [dict(frame, event="first_data", bytes=26), dict(frame, event="completed"),
                    {"name": "followup", "event": "request_started", "monotonic_ns": 1040}]
            (output / "upstream.json").write_text(json.dumps({"native_cleanup_gate": baseline}))
            RUNNER.validate_live_cleanup_gate(output, paths, rows)
            for field, wrong in (("direction", "sent"), ("type", 1), ("flags", 0),
                                 ("stream_id", 5), ("size", 25), ("entity_bytes", 25),
                                 ("monotonic_ns", 1019)):
                corrupted = copy.deepcopy(rows)
                corrupted[1][field] = wrong
                with self.subTest(field=field), self.assertRaises(ValueError):
                    RUNNER.validate_live_cleanup_gate(output, paths, corrupted)
            # Equal timestamps alone do not establish one real received frame.
            synthetic = [{key: value for key, value in row.items() if key not in frame or key in
                          {"name", "monotonic_ns"}} for row in rows]
            with self.assertRaises(ValueError):
                RUNNER.validate_live_cleanup_gate(output, paths, synthetic)
            for release in (1003, 1020):
                (output / "upstream.json").write_text(json.dumps({"native_cleanup_gate":
                    dict(baseline, peer_released_ns=release)}))
                with self.subTest(release=release), self.assertRaises(ValueError):
                    RUNNER.validate_live_cleanup_gate(output, paths, rows)
            (output / "upstream.json").write_text(json.dumps({"native_cleanup_gate": baseline}))
            rows[2]["monotonic_ns"] = 1020
            with self.assertRaises(ValueError):
                RUNNER.validate_live_cleanup_gate(output, paths, rows)


if __name__ == "__main__":
    unittest.main()
