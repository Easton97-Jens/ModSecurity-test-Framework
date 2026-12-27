"""Original observer copies survive collector/finalizer round trips honestly."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, redirect_stdout, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework import haproxy_spop_h1_admission as admission
from modsecurity_test_framework.connector_context import connector_root, load_source, test_root
from modsecurity_connector_tests import test_haproxy_spop_h1_admission as fixtures

PROOF = fixtures.PROOF
BASELINE = load_source(test_root() / "ci/checks/catalog/no_crs_baseline.py")
COLLECTOR = load_source(test_root() / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py")


class H1ObserverRetentionTests(unittest.TestCase):
    @contextmanager
    def original(self, root):
        producer = root / "producer"
        producer.mkdir(mode=0o700)
        helper = fixtures.H1ReceiptAdmissionTests()
        _, selected, receipt, originals = helper.make_originals(producer)
        ids = {"parent_sha": BASELINE.git_value(connector_root(), "rev-parse", "HEAD"),
               "framework_sha": BASELINE.git_value(test_root(), "rev-parse", "HEAD"),
               "mrts_sha": BASELINE.git_value(test_root(), "rev-parse", "HEAD:tools/MRTS"),
               "parent_framework_gitlink": BASELINE.git_value(connector_root(), "rev-parse", "HEAD:modules/ModSecurity-test-Framework")}
        selected["source_identities"] = ids
        # Native build trees are separate from disposable runtime evidence, as on host.
        builds = root / "native-builds"
        builds.mkdir(mode=0o700)
        for name in ("haproxy", "spoa"):
            path = builds / (name + ".json")
            path.write_bytes(fixtures.encoded({"test_build_admission": name}))
            selected["build_manifests"][name] = {"path": str(path), "sha256": PROOF.PREPARED.digest(path)}
        receipt["admission"] = selected
        sha = helper.seal(producer, receipt, originals)

        def pair(_parent, _framework, haproxy, spoa):
            manifests = {}
            for name, path in (("haproxy", haproxy), ("spoa", spoa)):
                observed = PROOF.PREPARED.digest(path)
                self.assertEqual(observed, selected["build_manifests"][name]["sha256"])
                manifests[name] = {"path": str(path), "sha256": observed}
            return {**selected, "build_manifests": manifests}

        # Synthetic build/source admission only; every copied receipt and wire remains real-shaped.
        with mock.patch.object(admission, "load_source", return_value=PROOF), \
                mock.patch.object(PROOF.PREPARED, "validate_observer_pair", side_effect=pair), \
                mock.patch.object(PROOF.evidence, "source_identities", return_value=ids), \
                mock.patch.object(BASELINE, "git_worktree_clean", return_value=True):
            yield producer, sha, receipt, originals

    def collect(self, root, producer, sha):
        raw = root / "raw"
        raw.mkdir(mode=0o700)
        args = argparse.Namespace(connector="haproxy", stage_rc=0, framework_root=test_root(),
                                  source_result=[], source_results_jsonl=[], source_events=[],
                                  output=raw / "source-result.json", spop_h1_observer_receipt=producer / "h1-observer.json",
                                  spop_h1_observer_sha256=sha, spop_h1_observer_profile=admission.SELECTION_PROFILE)
        payload = {"connector": "haproxy", "connector_commit": PROOF.evidence.source_identities(connector_root(), test_root())["parent_sha"],
                   "framework_commit": PROOF.evidence.source_identities(connector_root(), test_root())["framework_sha"],
                   "run_id": "unit-h1-observer", "status": "NOT_EXECUTED", "started": False, "requests_sent": False,
                   "cases": [], "event_records": [], "allowed_request_status": None, "blocked_request_status": None}
        payload["spop_h1_observer_receipt"] = COLLECTOR.collected_spop_h1_observer(args, root, payload)
        args.output.write_text(json.dumps(payload))
        return args.output, payload

    def test_collector_and_canonical_validate_all_reopen_retained_originals(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.original(root) as (producer, sha, _, _):
                source, payload = self.collect(root, producer, sha)
                shutil.rmtree(producer)
                raw_projection = admission.validate_transported_receipt(payload["spop_h1_observer_receipt"],
                                                                        parent=connector_root(), framework=test_root())
                self.assertEqual(raw_projection["status"], "PASS")
                capability = connector_root() / "connectors/haproxy/capabilities.json"
                canonical = root / "canonical"
                common = ["--connector-root", str(connector_root()), "--capabilities", str(capability)]
                diagnostics = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                    self.assertEqual(BASELINE.main(["init", "--connector", "haproxy", "--run-dir", str(canonical),
                                                    "--run-id", "unit-h1-observer", *common]), 0)
                    self.assertEqual(BASELINE.main(["finalize", "--run-dir", str(canonical), "--stage-rc", "0",
                                                    "--source-result", str(source), *common]), 0)
                    self.assertEqual(BASELINE.main(["validate", "--evidence-root", str(canonical), "--connector", "haproxy",
                                                    "--check", "all", *common]), 0, diagnostics.getvalue())
                result = json.loads((canonical / "result.json").read_text())
                self.assertEqual(result["status"], "NOT_EXECUTED")
                self.assertEqual(result["cases_passed"], 0)
                self.assertEqual(result["spop_h1_observer_receipt"]["canonical_import"], "PASS")
                copied = json.loads((canonical / "inventory/spop-h1-observer/admission.json").read_text())
                self.assertEqual(copied["pending_obligations"], {})
                shutil.rmtree(source.parent)
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(BASELINE.main(["validate", "--evidence-root", str(canonical), "--connector", "haproxy",
                                                    "--check", "all", *common]), 0)
                retained = canonical / "inventory/spop-h1-observer/phase4_safe/cleanup.json"
                broken = json.loads(retained.read_text())
                broken["listeners_closed"] = False
                retained.write_text(json.dumps(broken))
                self.assertTrue(BASELINE.spop_h1_observer_retention_errors(canonical, result, [payload]))
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(BASELINE.main(["validate", "--evidence-root", str(canonical), "--connector", "haproxy",
                                                    "--check", "all", *common]), 1)

    def test_named_canonical_eight_cases_reopen_originals_and_reject_forged_mapping(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.original(root) as (producer, sha, _, _):
                source, _ = self.collect(root, producer, sha)
                capability = BASELINE.load_json(connector_root() / "connectors/haproxy/capabilities.json")
                capability["integration_mode"] = BASELINE.SPOP_H1_INTEGRATION_MODE
                catalog = BASELINE.load_catalog()
                for case in BASELINE.catalog_cases(catalog):
                    if case["case_id"] in BASELINE.SPOP_H1_CASE_IDS:
                        for name in case["required_capabilities"]:
                            capability["capabilities"][name] = {"state": "configured_not_exercised",
                                "reason": "Unit fixture for the separately selected original native H1 proof."}
                cap_path = root / "native-h1-capabilities.json"
                cap_path.write_text(json.dumps(capability))
                canonical = root / "canonical"
                common = ["--connector-root", str(connector_root()), "--capabilities", str(cap_path)]
                diagnostics = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                    self.assertEqual(BASELINE.main(["init", "--connector", "haproxy", "--run-dir", str(canonical),
                        "--run-id", "unit-h1-observer", "--selection-profile", BASELINE.SPOP_H1_SELECTION_PROFILE,
                        "--host-profile", BASELINE.SPOP_H1_HOST_PROFILE, "--downstream-protocol", "http1",
                        "--host-version", "3.2.0-unit", "--libmodsecurity-version", "3.0.14-unit", *common]), 0,
                        diagnostics.getvalue())
                    self.assertEqual(BASELINE.main(["finalize", "--run-dir", str(canonical), "--stage-rc", "0",
                        "--source-result", str(source), *common]), 0, diagnostics.getvalue())
                    self.assertEqual(BASELINE.main(["validate", "--evidence-root", str(canonical), "--connector", "haproxy",
                        "--check", "all", *common]), 0, diagnostics.getvalue())
                result = BASELINE.load_json(canonical / "result.json")
                self.assertEqual((result["status"], result["cases_passed"], result["cases_not_executed"]), ("PASS", 8, 0))
                records_path = canonical / BASELINE.CASE_RESULTS_FILE_NAME
                records = BASELINE.read_jsonl(records_path)
                self.assertEqual({row["case_id"] for row in records}, BASELINE.SPOP_H1_CASE_IDS)
                self.assertEqual(BASELINE.read_jsonl(canonical / BASELINE.EVENTS_FILE_NAME), [])
                strict = next(row for row in records if row["case_id"] == "phase4_deny_after_commit_abort_strict")
                self.assertEqual(strict["observed_event_fields"], [])
                original = deepcopy(records)
                strict["spop_h1_evidence_mapping"]["verified_evidence_fields"]["native_terminal_action"] = False
                BASELINE.write_jsonl(records_path, records)
                self.assertTrue(BASELINE.spop_h1_case_record_errors(strict,
                    next(case for case in BASELINE.catalog_cases(catalog) if case["case_id"] == strict["case_id"]), canonical))
                self.assertTrue(BASELINE.spop_h1_observer_retention_errors(canonical, result, [BASELINE.load_json(source)]))
                BASELINE.write_jsonl(records_path, original)
                shutil.rmtree(producer)
                shutil.rmtree(source.parent)
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(BASELINE.main(["validate", "--evidence-root", str(canonical), "--connector", "haproxy",
                        "--check", "all", *common]), 0)

    def test_resealed_copies_cannot_accept_changed_owner_cleanup_or_projection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.original(root) as (producer, sha, _, _):
                _, payload = self.collect(root, producer, sha)
                reference = payload["spop_h1_observer_receipt"]
                bundle = Path(reference["bundle_root"])
                original_receipt = json.loads((bundle / "h1-observer.json").read_text())
                original_raw = {name: (bundle / "phase4_safe" / name).read_bytes() for name in PROOF.LEAVES}
                cleanup = json.loads(original_raw["cleanup.json"])
                cleanup["socket_removed"] = False
                decisions = [json.loads(row) for row in original_raw["decision.jsonl"].splitlines()]
                decisions[1]["rule_id"] = "1100999"
                sensitive_request = original_raw["request-0.bin"].replace(b"\r\n\r\n", b"\r\nCookie: synthetic-unit-control\r\n\r\n", 1)
                sensitive_client = json.loads(original_raw["client.json"])
                sensitive_client["requests"][0]["request_sha256"] = PROOF.digest(sensitive_request)
                controls = [{"request-0.bin": sensitive_request, "client.json": fixtures.encoded(sensitive_client)},
                            {"agent.log": original_raw["agent.log"].replace(b"lease=11", b"lease=12", 1)},
                            {"agent.log": original_raw["agent.log"].replace(b"handle_sha256=" + b"1" * 64, b"handle_sha256=" + b"3" * 64, 1)},
                            {"agent.log": original_raw["agent.log"].replace(b"00000001-0000", b"00000009-0000", 1)},
                            {"decision.jsonl": b"".join(fixtures.encoded(row) for row in decisions)},
                            {"cleanup.json": fixtures.encoded(cleanup)}]
                for index, changed in enumerate(controls):
                    receipt = deepcopy(original_receipt)
                    for name, raw in {**original_raw, **changed}.items():
                        (bundle / "phase4_safe" / name).write_bytes(raw)
                        receipt["cases"]["phase4_safe"][name] = PROOF.digest(raw)
                    (bundle / "h1-observer.json").write_bytes(fixtures.encoded(receipt))
                    resealed = {**reference, "receipt_sha256": PROOF.PREPARED.digest(bundle / "h1-observer.json")}
                    with self.subTest(control=index), self.assertRaises(ValueError):
                        admission.validate_transported_receipt(resealed, parent=connector_root(), framework=test_root())
                for name, raw in original_raw.items():
                    (bundle / "phase4_safe" / name).write_bytes(raw)
                (bundle / "h1-observer.json").write_bytes(fixtures.encoded(original_receipt))
                manifest = bundle / "build/haproxy.json"
                original_manifest = manifest.read_bytes()
                manifest.write_bytes(b"{}")
                with self.assertRaisesRegex(ValueError, "retained H1 build manifest changed"):
                    admission.validate_transported_receipt(reference, parent=connector_root(), framework=test_root())
                manifest.write_bytes(original_manifest)
                for changed in ({"run_id": "foreign"}, {"source_identities": {"parent_sha": "c" * 40}},
                                {"canonical_import": "NOT_EXECUTED"}, {"extra": True}):
                    with self.subTest(reference=changed), self.assertRaises(ValueError):
                        admission.validate_transported_receipt({**reference, **changed}, parent=connector_root(), framework=test_root())
                projection = json.loads((bundle / "admission.json").read_text())
                projection["status"] = "NOT_EXECUTED"
                (bundle / "admission.json").write_text(json.dumps(projection))
                with self.assertRaisesRegex(ValueError, "projection differs"):
                    admission.validate_transported_receipt(reference, parent=connector_root(), framework=test_root())

    def test_closed_schema_and_source_authority_forbid_aliases_or_promotions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.original(root) as (producer, sha, _, _):
                _, payload = self.collect(root, producer, sha)
                reference = payload["spop_h1_observer_receipt"]
                self.assertEqual(BASELINE.spop_h1_observer_schema_errors(reference), [])
                for changed in ({"status": "NOT_EXECUTED"}, {"canonical_import": "NOT_EXECUTED"}, {"extra": True},
                                {"selection_profile": "native-htx-filter"}, {"bundle_root": "../foreign"}):
                    with self.subTest(changed=changed):
                        self.assertTrue(BASELINE.spop_h1_observer_schema_errors({**reference, **changed}))
                (root / "canonical/inventory").mkdir(parents=True)
                with self.assertRaisesRegex(ValueError, "source authority"):
                    admission.retain_transported_receipt(reference, root / "canonical/inventory/spop-h1-observer",
                        parent=connector_root(), framework=test_root(), allowed_source_root=root / "foreign")
                for changed in ({"cases": [{"case_id": "allow_without_marker", "status": "PASS"}]},
                                {"started": True}, {"status": "PASS"}, {"event_records": [{"phase": 4}]}):
                    with self.subTest(changed=changed), self.assertRaises(BASELINE.ContractError):
                        BASELINE.require_spop_h1_transport_payload({**payload, **changed})


if __name__ == "__main__":
    unittest.main()
