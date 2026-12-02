import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from modsecurity_connector_ci.lib.apache_off_proof import BODY, DENY_BODY, PREFIX, deny_witness, digest, interrupted_client_observation, sentinel_witness, verify, verify_ingress


class ApacheOffProofTests(unittest.TestCase):
    def off_contract(self):
        path = Path(__file__).resolve().parents[2] / "ci/checks/catalog/no_crs_baseline.py"
        spec = importlib.util.spec_from_file_location("off_binding_contract", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def projected_binding_record(self, root, deny):
        proof = self.proof(root, deny)
        if deny:
            path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
            spec = importlib.util.spec_from_file_location("off_binding_collector", path)
            collector = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(collector)
            (root / "apache-off-proof.json").write_text(json.dumps(proof))
            row = dict(case_id=proof["case_id"], run_id="run", status="PASS", actual_status=200,
                       audit_log_path=str(root / "audit"), source_revision="a" * 40,
                       transaction_id="tx", request_id="request-" + "1" * 32)
            observations, _ = collector.case_row_observations(
                row, "apache", {proof["case_id"]: (200, "1100301", 4)}, root, [], None)
            projected = observations[0]["apache_off_proof"]
        else:
            projected = self.project_sentinel(proof, root)
        contract = self.off_contract()
        case = next(case for case in contract.catalog_cases(contract.load_catalog())
                    if case["case_id"] == proof["case_id"])
        record = dict(case, connector="apache", live_executed=True, status="PASS", actual_status=200,
                      run_id="run", source_revision="a" * 40, integration_mode="native-httpd-module",
                      apache_off_proof=projected, observed_rule_ids=[])
        if deny:
            record.update(requested_action="deny", actual_action="deny", late_intervention_mode="off",
                          response_committed=True, transaction_ids=["tx"])
        return contract, case, record

    def test_projected_off_proofs_pass_protocol_binding_and_completeness(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for deny in (False, True):
                contract, case, record = self.projected_binding_record(root, deny)
                with self.subTest(deny=deny):
                    contract.bind_case_protocol_provenance(
                        [record], dict(run_id="run", integration_mode="native-httpd-module"),
                        {case["case_id"]: case}, [], "native-httpd-module")
                    self.assertEqual(record["status"], "PASS", record.get("reason"))
                    self.assertEqual(contract.pass_case_completeness_errors(
                        record, [], "apache", "native-httpd-module"), [])
                    normalized = dict(case, connector="apache")
                    contract.copy_optional_case_receipts(record, normalized)
                    self.assertEqual(normalized["source_revision"], "a" * 40)

    def test_off_protocol_binding_rejects_identity_artifact_and_protocol_corruption(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for deny in (False, True):
                for mutation in ("run", "source", "proof", "hash", "h2", "catalog_h2", "mode", "status"):
                    contract, case, record = self.projected_binding_record(root, deny)
                    case = copy.deepcopy(case)
                    if mutation == "run":
                        record["run_id"] = "another-run"
                    elif mutation == "source":
                        record["source_revision"] = "b" * 40
                    elif mutation == "proof":
                        record["apache_off_proof"]["run_id"] = "another-run"
                    elif mutation == "hash":
                        record["apache_off_proof"]["hashes"]["client_entity_artifact"] = "0" * 64
                    elif mutation == "h2":
                        record["negotiated_protocol"] = "h2"
                    elif mutation == "catalog_h2":
                        case["request"]["protocol_profile"] = "h2"
                    elif mutation == "mode":
                        record["integration_mode"] = "synthetic"
                    else:
                        record["actual_status"] = 403
                    with self.subTest(deny=deny, mutation=mutation):
                        if mutation != "catalog_h2":
                            self.assertTrue(contract.pass_case_completeness_errors(
                                record, [], "apache", "native-httpd-module"))
                        contract.bind_case_protocol_provenance(
                            [record], dict(run_id="run", integration_mode="native-httpd-module"),
                            {case["case_id"]: case}, [], "native-httpd-module")
                        self.assertEqual(record["status"], "FAIL")

    def test_off_finalize_rejects_another_canonical_source(self):
        contract = self.off_contract()
        cases = {case["case_id"]: case for case in contract.catalog_cases(contract.load_catalog())}
        context = SimpleNamespace(connector="apache", case_by_id=cases,
                                  manifest=dict(connector_commit="a" * 40), run_dir=Path.cwd(),
                                  event_integration_mode="native-httpd-module")
        for case_id in ("apache_phase4_off_sentinel", "apache_phase4_off_deny"):
            for identity_field in ("case_id", "case", "name"):
                raw = {identity_field: case_id, "source_revision": "b" * 40}
                with self.subTest(case_id=case_id, identity_field=identity_field), self.assertRaisesRegex(
                        contract.ContractError, "Apache off proof source differs"):
                    contract.normalized_finalize_case_record(context, raw, [])

    def test_off_finalize_accepts_each_identity_alias_from_the_canonical_source(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            for deny in (False, True):
                contract, case, record = self.projected_binding_record(Path(temp), deny)
                context = SimpleNamespace(connector="apache", case_by_id={case["case_id"]: case},
                                          manifest=dict(connector_commit="a" * 40), run_dir=Path(temp),
                                          event_integration_mode="native-httpd-module")
                for identity_field in ("case_id", "case", "name"):
                    raw = dict(record)
                    raw[identity_field] = raw.pop("case_id")
                    with self.subTest(deny=deny, identity_field=identity_field):
                        normalized = contract.normalized_finalize_case_record(context, raw, [])
                        self.assertEqual(normalized["case_id"], case["case_id"])
                        self.assertEqual(normalized["status"], "PASS", normalized.get("reason"))

    def test_off_status_consistency_rejects_another_canonical_run_or_source(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            contract, _, record = self.projected_binding_record(Path(temp), True)
            result, _ = contract.status_record_facts([record])
            result.update(run_id="run", connector_commit="a" * 40)
            self.assertEqual(contract.status_record_consistency_errors(result, [record])[0], [])
            for field, value in (("run_id", "another-run"), ("connector_commit", "b" * 40)):
                with self.subTest(field=field):
                    errors, _ = contract.status_record_consistency_errors(dict(result, **{field: value}), [record])
                    self.assertIn("Apache off proof differs from the canonical run or source revision", errors)

    def test_off_completeness_rejects_native_decision_and_catalog_contradictions(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            for deny in (False, True):
                contract, _, original = self.projected_binding_record(Path(temp), deny)
                mutations = [("expected_rule_id", 999), ("phase", 1)]
                if deny:
                    mutations.extend((("late_intervention_mode", "strict"), ("actual_action", "log_only"),
                                      ("response_committed", False), ("transaction_ids", ["wrong-tx"])))
                for field, value in mutations:
                    with self.subTest(deny=deny, field=field):
                        record = dict(original, **{field: value})
                        self.assertTrue(contract.pass_case_completeness_errors(
                            record, [], "apache", "native-httpd-module"))
                if deny:
                    self.assertEqual(contract.client_case_identity_errors(original, "off"), [])
                    for field in ("request_id", "transaction_id", "runtime_verified", "evidence_identity"):
                        with self.subTest(forbidden_field=field):
                            self.assertTrue(contract.client_case_identity_errors(dict(original, **{field: "foreign"}), "off"))

    def test_off_binding_and_completeness_reject_late_target_event(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            contract, case, record = self.projected_binding_record(Path(temp), False)
            events = [dict(uri=record["apache_off_proof"]["uri"], transaction_id="other-tx")]
            self.assertTrue(contract.pass_case_completeness_errors(
                record, events, "apache", "native-httpd-module"))
            contract.bind_case_protocol_provenance(
                [record], dict(run_id="run", integration_mode="native-httpd-module"),
                {case["case_id"]: case}, events, "native-httpd-module")
            self.assertEqual(record["status"], "FAIL")

    def project_sentinel(self, proof, root):
        negative = sentinel_witness(proof, authority=root)
        projected = copy.deepcopy(proof)
        projected.update(projection_version=1, projection_producer="apache_off_collector_v1",
                         original_hashes=dict(audit=proof["hashes"]["audit"],
                                              phase4=negative["source_sha256"]))
        audit = dict(evidence_type="redacted_apache_off_audit", case_id=proof["case_id"],
                     run_id=proof["run_id"], uri=proof["uri"], rule_id="1100399",
                     transaction_id=negative["transaction_id"], source_sha256=proof["hashes"]["audit"])
        for name, payload in (("audit", audit), ("phase4", negative)):
            raw = json.dumps(payload).encode()
            path = root / (name + "-projection")
            path.write_bytes(raw)
            projected["files"][name] = str(path)
            projected["hashes"][name] = digest(raw)
        for field in ("files", "hashes"):
            projected[field]["client_entity_artifact"] = projected[field].pop("body")
        return projected

    def test_sentinel_rejects_target_intervention_before_projection(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for same_transaction in (False, True):
                proof = self.proof(root)
                event = dict(uri="/other" if same_transaction else proof["uri"],
                             transaction_id="tx" if same_transaction else "other-tx",
                             actual_action="log_only", late_intervention_mode="safe")
                raw = json.dumps(event).encode()
                Path(proof["files"]["phase4"]).write_bytes(raw)
                proof["hashes"]["phase4"] = digest(raw)
                window = json.loads((root / "request-window.json").read_bytes())
                window.update(end_offset=len(raw), interval_sha256=digest(raw))
                (root / "request-window.json").write_text(json.dumps(window))
                with self.subTest(same_transaction=same_transaction), self.assertRaisesRegex(ValueError, "target intervention"):
                    verify_ingress(proof, audit_path=root / "audit", case_id=proof["case_id"],
                                   run_id="run", authority=root)

    def test_sentinel_rejects_target_event_after_window_and_other_source_revision(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root)
            projected = self.project_sentinel(proof, root)
            for candidate, projected_flag in ((proof, False), (projected, True)):
                with self.subTest(projected=projected_flag), self.assertRaisesRegex(ValueError, "another source revision"):
                    verify(candidate, case_id=proof["case_id"], run_id="run", authority=root,
                           allow_collector_projection=projected_flag, source_revision="b" * 40)
            raw = json.dumps(dict(uri=proof["uri"], transaction_id="tx")).encode()
            (root / "phase4.log").write_bytes(raw)
            proof["hashes"]["phase4"] = digest(raw)
            # The original zero-length request window still validates; the
            # late native target event must nevertheless block the proof.
            with self.assertRaisesRegex(ValueError, "target intervention"):
                verify_ingress(proof, audit_path=root / "audit", case_id=proof["case_id"],
                               run_id="run", authority=root)

    def test_sentinel_projection_retains_negative_witness_after_log_scrub(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for corruption in ("window", "anchor", "event_log", "target", "witness", "missing"):
                proof = self.proof(root)
                projected = self.project_sentinel(proof, root)
                (root / "audit").write_bytes(b"scrubbed")
                (root / "phase4.log").write_bytes(b"scrubbed")
                verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                       allow_collector_projection=True)
                if corruption in {"window", "anchor", "event_log"}:
                    name = "request-window.json.start.json" if corruption == "anchor" else "request-window.json"
                    path = root / name
                    payload = json.loads(path.read_bytes())
                    payload["event_log" if corruption == "event_log" else "request_id"] = "/elsewhere" if corruption == "event_log" else "request-" + "2" * 32
                    path.write_text(json.dumps(payload))
                elif corruption == "missing":
                    projected["files"].pop("phase4")
                    projected["hashes"].pop("phase4")
                else:
                    path = Path(projected["files"]["phase4"])
                    payload = json.loads(path.read_bytes())
                    if corruption == "target":
                        payload["event_bindings"] = [dict(uri_sha256=digest(proof["uri"].encode()),
                                                          transaction_sha256=digest(b"other-tx"))]
                    else:
                        payload["source_sha256"] = "0" * 64
                    raw = json.dumps(payload).encode()
                    path.write_bytes(raw)
                    projected["hashes"]["phase4"] = digest(raw)
                with self.subTest(corruption=corruption), self.assertRaises(ValueError):
                    verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                           allow_collector_projection=True)

    def test_sentinel_allows_unrelated_events_and_lazy_empty_log(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root)
            raw = json.dumps(dict(uri="/other", transaction_id="other-tx")).encode()
            Path(proof["files"]["phase4"]).write_bytes(raw)
            proof["hashes"]["phase4"] = digest(raw)
            window = json.loads((root / "request-window.json").read_bytes())
            window.update(end_offset=len(raw), interval_sha256=digest(raw))
            (root / "request-window.json").write_text(json.dumps(window))
            projected = self.project_sentinel(proof, root)
            verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                   allow_collector_projection=True)
            proof = self.proof(root)
            Path(proof["files"].pop("phase4")).unlink()
            proof["hashes"].pop("phase4")
            verify_ingress(proof, audit_path=root / "audit", case_id=proof["case_id"],
                           run_id="run", authority=root)

    def test_sentinel_finalizer_rejects_events_conflicting_with_negative_witness(self):
        module_path = Path(__file__).resolve().parents[2] / "ci/checks/catalog/no_crs_baseline.py"
        spec = importlib.util.spec_from_file_location("off_sentinel_finalizer", module_path)
        contract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(contract)
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root)
            projected = self.project_sentinel(proof, root)
            record = dict(case_id=proof["case_id"], run_id="run", connector="apache", live_executed=True,
                          apache_off_proof=projected, expected_result="apache_off_sentinel", source_revision="a" * 40)
            self.assertEqual(contract.phase4_pass_errors(record, None), [])
            self.assertTrue(contract.phase4_pass_errors(dict(record, source_revision="b" * 40), None))
            unrelated = dict(uri="/other", transaction_id="other-tx", actual_action="log_only")
            self.assertEqual(contract.phase4_pass_errors(record, None, events=[unrelated]), [])
            for event in (dict(unrelated, uri=proof["uri"]), dict(unrelated, transaction_id="tx")):
                with self.subTest(event=event):
                    self.assertTrue(contract.phase4_pass_errors(record, None, events=[event]))
                    self.assertTrue(contract.phase4_pass_errors(record, event))

    def test_collector_preserves_sentinel_negative_witness_and_rejects_raw_contradiction(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        spec = importlib.util.spec_from_file_location("off_sentinel_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root)
            (root / "apache-off-proof.json").write_text(json.dumps(proof))
            row = dict(case_id=proof["case_id"], run_id="run", status="PASS", actual_status=200,
                       audit_log_path=str(root / "audit"), source_revision="a" * 40)
            with self.assertRaisesRegex(ValueError, "another source revision"):
                collector.case_row_observations(
                    dict(row, source_revision="b" * 40), "apache",
                    {proof["case_id"]: (200, "1100399", 4)}, root, [], None)
            observations, _ = collector.case_row_observations(
                row, "apache", {proof["case_id"]: (200, "1100399", 4)}, root, [], None)
            projected = observations[0]["apache_off_proof"]
            self.assertIn("phase4", projected["files"])
            (root / "audit").write_bytes(b"scrubbed")
            (root / "phase4.log").write_bytes(b"scrubbed")
            verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                   allow_collector_projection=True)
            proof = self.proof(root)
            raw = json.dumps(dict(uri=proof["uri"], transaction_id="tx", actual_action="log_only",
                                  late_intervention_mode="safe")).encode()
            (root / "phase4.log").write_bytes(raw)
            proof["hashes"]["phase4"] = digest(raw)
            (root / "apache-off-proof.json").write_text(json.dumps(proof))
            window = json.loads((root / "request-window.json").read_bytes())
            window.update(end_offset=len(raw), interval_sha256=digest(raw))
            (root / "request-window.json").write_text(json.dumps(window))
            with self.assertRaisesRegex(ValueError, "target intervention"):
                collector.case_row_observations(
                    row, "apache", {proof["case_id"]: (200, "1100399", 4)}, root, [], None)

    def test_deny_rejects_ambiguous_native_decisions_before_and_after_projection(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for projected in (False, True):
                for mutation in ("duplicate", "safe", "other_rule", "other_uri"):
                    proof = self.proof(root, True)
                    event = json.loads((root / "phase4").read_bytes())
                    extra = dict(event)
                    if mutation != "duplicate":
                        extra.update(actual_action="log_only", late_intervention_mode="safe",
                                     reason="response_already_committed")
                    if mutation == "other_rule":
                        extra["rule_id"] = "2190404"
                    if mutation == "other_uri":
                        extra["uri"] = "/other"
                    events = [event, extra]
                    if projected:
                        original = {name: proof["hashes"][name] for name in ("audit", "phase4")}
                        audit = dict(evidence_type="redacted_apache_off_audit", case_id=proof["case_id"],
                                     run_id="run", uri=proof["uri"], rule_id="1100301",
                                     source_sha256=original["audit"], transaction_id="tx")
                        raw = json.dumps(audit).encode()
                        (root / "audit").write_bytes(raw)
                        proof["hashes"]["audit"] = digest(raw)
                        proof.update(projection_version=1, projection_producer="apache_off_collector_v1",
                                     original_hashes=original)
                        for field in ("files", "hashes"):
                            proof[field]["client_entity_artifact"] = proof[field].pop("body")
                        for item in events:
                            item["source_sha256"] = original["phase4"]
                    raw = "\n".join(json.dumps(item) for item in events).encode()
                    (root / "phase4").write_bytes(raw)
                    proof["hashes"]["phase4"] = digest(raw)
                    with self.subTest(projected=projected, mutation=mutation):
                        with self.assertRaises(ValueError):
                            verify(proof, case_id=proof["case_id"], run_id="run", authority=root,
                                   allow_collector_projection=projected)
                        if not projected:
                            with self.assertRaises(ValueError):
                                verify_ingress(proof, audit_path=root / "audit",
                                               case_id=proof["case_id"], run_id="run", authority=root)

    def test_deny_allows_unrelated_transactions_without_losing_target(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root, True)
            event = json.loads((root / "phase4").read_bytes())
            unrelated = dict(event, transaction_id="other-tx", uri="/other", actual_action="log_only",
                             late_intervention_mode="safe")
            raw = "\n".join(json.dumps(item) for item in (unrelated, event)).encode()
            (root / "phase4").write_bytes(raw)
            proof["hashes"]["phase4"] = digest(raw)
            window = json.loads((root / "request-window.json").read_bytes())
            window.update(end_offset=len(raw), interval_sha256=digest(raw))
            (root / "request-window.json").write_text(json.dumps(window))
            proof["native_request_witness"] = deny_witness(proof, authority=root)
            verify_ingress(proof, audit_path=root / "audit", case_id=proof["case_id"],
                           run_id="run", authority=root)

    def test_raw_and_projected_proofs_reject_unreviewed_payload_fields(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for field in ("request_body", "response_body", "secret"):
                proof = self.proof(root)
                proof[field] = "unreviewed"
                with self.subTest(top_level=field), self.assertRaises(ValueError):
                    verify_ingress(proof, audit_path=root / "audit",
                                   case_id=proof["case_id"], run_id="run", authority=root)
                for mapping in ("files", "hashes"):
                    proof = self.proof(root)
                    proof[mapping][field] = str(root / "body") if mapping == "files" else digest(BODY)
                    with self.subTest(mapping=mapping, field=field), self.assertRaises(ValueError):
                        verify_ingress(proof, audit_path=root / "audit",
                                       case_id=proof["case_id"], run_id="run", authority=root)
                proof = self.proof(root)
                proof["files"][field] = str(root / "body")
                proof["hashes"][field] = digest(BODY)
                with self.subTest(both_maps=field), self.assertRaises(ValueError):
                    verify_ingress(proof, audit_path=root / "audit",
                                   case_id=proof["case_id"], run_id="run", authority=root)

    def test_explicit_authority_is_portable_and_rejects_symlink_roots(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root, True)
            with self.assertRaisesRegex(ValueError, "explicit source authority"):
                verify(proof, case_id=proof["case_id"], run_id="run")
            link = root / "root-link"
            link.symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink ancestor"):
                verify_ingress(proof, audit_path=root / "audit", case_id=proof["case_id"],
                               run_id="run", authority=link)
            scope = root / "scope"
            scope.mkdir()
            escaped = self.proof(scope)
            (root / "outside-body").write_bytes(BODY)
            escaped["files"]["body"] = str(scope / ".." / "outside-body")
            with self.assertRaisesRegex(ValueError, "escaped authority"):
                verify_ingress(escaped, audit_path=scope / "audit",
                               case_id=escaped["case_id"], run_id="run", authority=scope)
            portable = root / "ci-job/private-runtime"
            portable.mkdir(parents=True)
            portable_proof = self.proof(portable, True)
            verify_ingress(portable_proof, audit_path=portable / "audit", case_id=portable_proof["case_id"],
                           run_id="run", authority=portable)

    def test_raw_proof_rejects_substituted_metadata_and_readiness(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for tx in ({}, [], "bad\ncontrol", "x" * 257):
                proof = self.proof(root, True)
                event = json.loads((root / "phase4").read_bytes())
                event["transaction_id"] = tx
                raw = json.dumps(event).encode()
                (root / "phase4").write_bytes(raw)
                proof["hashes"]["phase4"] = digest(raw)
                with self.subTest(transaction=tx), self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            proof = self.proof(root)
            (root / "body").write_bytes(PREFIX + b"no-crs-response-body-marker")
            proof["hashes"]["body"] = digest((root / "body").read_bytes())
            with self.assertRaises(ValueError):
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            proof = self.proof(root)
            with self.assertRaisesRegex(ValueError, "substituted"):
                verify_ingress(proof, audit_path=root / "substitute", case_id=proof["case_id"],
                               run_id="run", authority=root)
            (root / "followup_body").write_bytes(b"forged")
            proof["hashes"]["followup_body"] = digest(b"forged")
            proof["expected_followup_sha256"] = digest(b"forged")
            with self.assertRaises(ValueError):
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            for audit in (
                    b'---tx---A--\nGET /apache-phase4/off-sentinel-extra HTTP/1.1\n[id "1100399"]',
                    b'---tx---A--\nGET /unrelated HTTP/1.1\nX-Target: /apache-phase4/off-sentinel\n[id "1100399"]'):
                proof = self.proof(root)
                (root / "audit").write_bytes(audit)
                proof["hashes"]["audit"] = digest(audit)
                with self.subTest(audit=audit), self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="run", authority=root)

    def test_connector_selection_is_closed_and_off_proof_is_mandatory(self):
        module_path = Path(__file__).resolve().parents[2] / "ci/checks/catalog/no_crs_baseline.py"
        spec = importlib.util.spec_from_file_location("off_catalog_contract", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        catalog = module.load_catalog()
        framework = Path(__file__).resolve().parents[2]
        collector_path = framework / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        collector_spec = importlib.util.spec_from_file_location("off_catalog_collector", collector_path)
        collector = importlib.util.module_from_spec(collector_spec)
        collector_spec.loader.exec_module(collector)
        catalog_root = framework / "tests/cases/no-crs-baseline"
        cases = [c for c in module.catalog_cases(catalog) if c["case_id"].startswith("apache_phase4_off_")]
        self.assertEqual(len(cases), 2)
        for case in cases:
            runner = collector.catalog_runner_case_path(catalog_root, case["runner_case"])
            self.assertEqual(runner.name, case["case_id"] + ".yaml")
            self.assertTrue(runner.is_relative_to(catalog_root))
            with self.assertRaises(ValueError):
                collector.catalog_runner_case_path(catalog_root, "../connector-specific/apache/" + runner.name)
            from tests.runners.runner_core import discover_case_files
            from tests.runners.case_roots import infer_report_scope
            self.assertEqual(infer_report_scope(runner), "apache")
            with patch.dict(os.environ, FORCE_ALL_CASES="1"):
                self.assertEqual(discover_case_files(
                    framework, "apache", "all", test_case=case["case_id"],
                    framework_root=framework), [runner])
                for other_connector in ("nginx", "haproxy", "envoy", "traefik", "lighttpd"):
                    self.assertEqual(discover_case_files(
                        framework, other_connector, "all", test_case=case["case_id"],
                        framework_root=framework), [])
            caps = {name: True for name in case["required_capabilities"]}
            self.assertEqual(module.select_catalog_case(case, caps, "http1", "apache")["selection_status"], "SELECTED")
            for connector in ("nginx", "haproxy", "envoy", "traefik", "lighttpd"):
                self.assertEqual(module.select_catalog_case(case, caps, "http1", connector)["selection_status"], "NOT_APPLICABLE")
            record = dict(case, connector="apache", live_executed=True, run_id="run")
            self.assertTrue(module.phase4_pass_errors(record, None))

    def test_deny_measures_every_allowed_entity_prefix_without_claiming_truncation(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for length in range(len(PREFIX), len(DENY_BODY) + 1):
                proof = self.proof(root, deny=True)
                body = DENY_BODY[:length]
                self.add_client_measurement(proof, root, body)
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
                self.assertEqual(proof["client_observation"]["received_entity_bytes"], length)
                self.assertEqual(proof["client_observation"]["entity_complete"], body == DENY_BODY)
                self.assertFalse(proof["client_observation"]["transport_complete"])

    def add_client_measurement(self, proof, root, body, client_exit=18):
        payloads = {"body": body, "client_exit": str(client_exit).encode(),
                    "response_headers": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                    "client_error": b"curl: (18) transfer closed with outstanding read data remaining\n"}
        for name, raw in payloads.items():
            path = root / name
            path.write_bytes(raw)
            proof["files"][name], proof["hashes"][name] = str(path), digest(raw)
        proof["client_observation"] = interrupted_client_observation(body, client_exit)

    def test_measured_deny_rejects_body_completion_and_transport_corruption(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            mutations = {"body": DENY_BODY + b"extra", "prefix": b"wrong" + DENY_BODY[len(PREFIX):],
                         "short": PREFIX[:-1], "client_exit": b"0", "unrelated_exit": b"7",
                         "response_headers": b"HTTP/1.1 200 OK\r\nContent-Length: 44\r\n",
                         "client_error": b"unrelated error"}
            for name, payload in mutations.items():
                proof = self.proof(root, deny=True)
                self.add_client_measurement(proof, root, DENY_BODY)
                field = "body" if name in {"prefix", "short"} else "client_exit" if name == "unrelated_exit" else name
                Path(proof["files"][field]).write_bytes(payload)
                proof["hashes"][field] = digest(payload)
                with self.subTest(mutation=name), self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            proof = self.proof(root, deny=True)
            self.add_client_measurement(proof, root, DENY_BODY)
            proof["client_observation"]["received_entity_bytes"] = len(PREFIX)
            with self.assertRaisesRegex(ValueError, "observation differs"):
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            proof.pop("client_observation")
            with self.assertRaisesRegex(ValueError, "requires original transport observation"):
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            proof = self.proof(root, deny=True)
            proof.pop("client_observation")
            for name in ("response_headers", "client_error"):
                proof["files"].pop(name)
                proof["hashes"].pop(name)
            with self.assertRaisesRegex(ValueError, "requires original transport observation"):
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)

    def test_full_entity_reset_and_collector_projection_keep_measurement(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        spec = importlib.util.spec_from_file_location("late_entity_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root, deny=True)
            self.add_client_measurement(proof, root, DENY_BODY, client_exit=56)
            diagnostic = b"curl: (56) Recv failure: Connection reset by peer\n"
            (root / "client_error").write_bytes(diagnostic)
            proof["hashes"]["client_error"] = digest(diagnostic)
            verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            (root / "apache-off-proof.json").write_text(json.dumps(proof))
            projected = collector.collected_apache_off_proof(
                {"run_id": "run", "transaction_id": "tx", "request_id": "request-" + "1" * 32},
                "apache", proof["case_id"], root, root / "audit")
            self.assertEqual(projected["client_observation"], proof["client_observation"])
            verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                   allow_collector_projection=True)
            from tests.no_crs.test_no_crs_baseline import no_crs
            schema = json.loads((Path(__file__).resolve().parents[2] /
                                 "tests/schemas/no-crs-baseline/case-result.schema.json").read_text())
            self.assertEqual(no_crs.json_schema_errors(projected, schema["properties"]["apache_off_proof"]), [])

    def test_canonical_entity_metadata_passes_redaction_and_reopens_original_bytes(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        spec = importlib.util.spec_from_file_location("entity_metadata_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        from tests.no_crs.test_no_crs_baseline import no_crs
        schema = json.loads((Path(__file__).resolve().parents[2] /
                             "tests/schemas/no-crs-baseline/case-result.schema.json").read_text())
        for deny in (False, True):
            with self.subTest(deny=deny), tempfile.TemporaryDirectory(
                    dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
                root = Path(temp)
                raw = self.proof(root, deny=deny)
                (root / "apache-off-proof.json").write_text(json.dumps(raw))
                projected = collector.collected_apache_off_proof(
                    {"run_id": "run", "transaction_id": "tx", "request_id": "request-" + "1" * 32},
                    "apache", raw["case_id"], root, root / "audit")
                source = {"connector": "apache", "cases": [{"apache_off_proof": projected}]}
                no_crs.validate_source_payload(source, {"connector": "apache"}, "source-result.json")
                self.assertEqual(no_crs.json_schema_errors(
                    projected, schema["properties"]["apache_off_proof"]), [])
                for field in ("files", "hashes"):
                    self.assertNotIn("body", projected[field])
                    self.assertEqual(projected[field]["client_entity_artifact"], raw[field]["body"])
                for mutation in ("old", "dual", "missing", "unknown", "mismatch", "hash"):
                    candidate = copy.deepcopy(projected)
                    for field in ("files", "hashes"):
                        if mutation in {"old", "dual"}:
                            candidate[field]["body"] = candidate[field]["client_entity_artifact"]
                        if mutation in {"old", "missing"}:
                            candidate[field].pop("client_entity_artifact")
                        if mutation == "unknown":
                            candidate[field]["unexpected_entity"] = candidate[field].pop("client_entity_artifact")
                    if mutation == "mismatch":
                        candidate["hashes"].pop("client_entity_artifact")
                    if mutation == "hash":
                        candidate["hashes"]["client_entity_artifact"] = "0" * 64
                    with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                        verify(candidate, case_id=raw["case_id"], run_id="run", authority=root,
                               allow_collector_projection=True)
                    if mutation in {"old", "dual", "missing", "unknown", "mismatch"}:
                        self.assertTrue(no_crs.json_schema_errors(
                            candidate, schema["properties"]["apache_off_proof"]))
                    if mutation in {"old", "dual"}:
                        with self.assertRaises(no_crs.ContractError):
                            no_crs.validate_source_payload(
                                {"cases": [{"apache_off_proof": candidate}]}, {}, "source-result.json")
                aliased_raw = copy.deepcopy(raw)
                for field in ("files", "hashes"):
                    aliased_raw[field]["client_entity_artifact"] = aliased_raw[field].pop("body")
                with self.assertRaises(ValueError):
                    verify_ingress(aliased_raw, audit_path=root / "audit", case_id=raw["case_id"],
                                   run_id="run", authority=root)
                Path(projected["files"]["client_entity_artifact"]).write_bytes(b"forged entity")
                for refresh_hash in (False, True):
                    if refresh_hash:
                        projected["hashes"]["client_entity_artifact"] = digest(b"forged entity")
                    with self.subTest(refresh_hash=refresh_hash), self.assertRaises(ValueError):
                        verify(projected, case_id=raw["case_id"], run_id="run", authority=root,
                               allow_collector_projection=True)

    def test_failed_off_case_without_proof_remains_canonical_failure(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        spec = importlib.util.spec_from_file_location("failed_off_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root, deny=True)
            row = dict(case_id=proof["case_id"], run_id="run", status="FAIL", actual_status=200,
                       audit_log_path=str(root / "audit"), source_revision="a" * 40)
            expected = {proof["case_id"]: (200, "1100301", 4)}
            observations, _ = collector.case_row_observations(row, "apache", expected, root, [], None)
            self.assertEqual(observations[0]["status"], "FAIL")
            self.assertNotIn("apache_off_proof", observations[0])
            with self.assertRaises(FileNotFoundError):
                collector.case_row_observations(dict(row, status="PASS"), "apache", expected, root, [], None)

    def test_deny_binds_native_transaction_to_window_before_and_after_projection(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        spec = importlib.util.spec_from_file_location("audit_bound_off_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for projected in (False, True):
                proof = self.proof(root, deny=True)
                if projected:
                    (root / "apache-off-proof.json").write_text(json.dumps(proof))
                    proof = collector.collected_apache_off_proof(
                        {"run_id": "run", "transaction_id": "tx", "request_id": "request-" + "1" * 32},
                        "apache", proof["case_id"], root, root / "audit")
                    audit = json.loads(Path(proof["files"]["audit"]).read_bytes())
                    self.assertEqual(audit["transaction_id"], "tx")
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root,
                       allow_collector_projection=projected)
                event = json.loads(Path(proof["files"]["phase4"]).read_bytes())
                event["transaction_id"] = "different-tx"
                raw = json.dumps(event).encode()
                Path(proof["files"]["phase4"]).write_bytes(raw)
                proof["hashes"]["phase4"] = digest(raw)
                with self.subTest(projected=projected), self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="run", authority=root,
                           allow_collector_projection=projected)

    def test_deny_rejects_missing_ambiguous_or_repeated_audit_transactions(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for mutation in ("missing", "ambiguous", "duplicate-block", "duplicate-request"):
                proof = self.proof(root, deny=True)
                raw = Path(proof["files"]["audit"]).read_bytes()
                if mutation == "missing":
                    raw = raw.replace(b'[unique_id "tx"]', b'')
                elif mutation == "ambiguous":
                    raw += b'[unique_id "other-tx"]\n'
                elif mutation == "duplicate-block":
                    raw += raw.replace(b'---tx---A--', b'---other---A--')
                elif mutation == "duplicate-request":
                    raw += ("GET " + proof["uri"] + " HTTP/1.1\n").encode()
                Path(proof["files"]["audit"]).write_bytes(raw)
                proof["hashes"]["audit"] = digest(raw)
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="run", authority=root)

    def test_deny_keeps_independent_audit_id_and_requires_row_window_identity(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        spec = importlib.util.spec_from_file_location("window_bound_off_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root, deny=True)
            raw = Path(proof["files"]["audit"]).read_bytes().replace(b'[unique_id "tx"]', b'[unique_id "audit-tx"]')
            Path(proof["files"]["audit"]).write_bytes(raw)
            proof["hashes"]["audit"] = digest(raw)
            verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            (root / "apache-off-proof.json").write_text(json.dumps(proof))
            row = {"run_id": "run", "transaction_id": "tx", "request_id": "request-" + "1" * 32}
            for field in ("transaction_id", "request_id"):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "identities differ"):
                    collector.collected_apache_off_proof(dict(row, **{field: "other"}), "apache",
                                                        proof["case_id"], root, root / "audit")
            projected = collector.collected_apache_off_proof(row, "apache", proof["case_id"], root, root / "audit")
            verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                   allow_collector_projection=True)
            (root / "request-window.json").unlink()
            with self.assertRaises(OSError):
                verify(projected, case_id=proof["case_id"], run_id="run", authority=root,
                       allow_collector_projection=True)

    def proof(self, root, deny=False):
        case = "apache_phase4_off_" + ("deny" if deny else "sentinel")
        proof = dict(schema_version=1, case_id=case, run_id="run", uri="/apache-phase4/off-" + ("deny" if deny else "sentinel"),
                     mode="off", authority_root=str(root), files={}, hashes={},
                     expected_followup_sha256=digest(b"ready\n"))
        event = dict(uri="/apache-phase4/off-" + ("deny" if deny else "sentinel"), rule_id="1100301", transaction_id="tx",
                     requested_action="deny", actual_action="deny", late_intervention_mode="off",
                     response_committed=True, eos_seen=True, reason="native_phase4_mode_off")
        payloads = dict(prefix_snapshot=PREFIX,
                        paused=json.dumps(dict(upstream_paused=True, upstream_eos_sent=False,
                                               body_payload_persisted=False)).encode(),
                        release=b"", body=PREFIX if deny else BODY, status=b"200",
                        client_exit=b"18" if deny else b"0",
                        followup_body=b"ready\n", followup_status=b"200",
                        audit=('---tx---A--\nGET ' + proof['uri'] + ' HTTP/1.1\n[id "' +
                               ("1100301" if deny else "1100399") + '"] [unique_id "tx"]\n').encode(),
                        phase4=json.dumps(event).encode() if deny else b"")
        receipt = {k: proof[k] for k in ("schema_version", "case_id", "run_id", "uri", "mode")}
        receipt.update(prefix_sha256=digest(PREFIX), paused_sha256=digest(payloads["paused"]))
        payloads["paused_receipt"] = json.dumps(receipt).encode()
        for name, raw in payloads.items():
            path = root / name
            path.write_bytes(raw)
            os.utime(path, ns=(1000000, 1000000) if name != "release" else (2000000, 2000000))
            proof["files"][name] = str(path)
            proof["hashes"][name] = digest(raw)
        if not deny:
            # Native Apache's intervention log has this fixed adjacent path.
            (root / "phase4").rename(root / "phase4.log")
            proof["files"]["phase4"] = str(root / "phase4.log")
        case = (Path(__file__).resolve().parents[2] /
                "tests/cases/no-crs-baseline/connector-specific/apache" / (proof["case_id"] + ".yaml"))
        native = Path(proof["files"]["phase4"]).read_bytes()
        anchor = dict(schema_version=2, state="begun", case_id=proof["case_id"], run_id="run",
                      source_revision="a" * 40, request_id="request-" + "1" * 32,
                      case_sha256=digest(case.read_bytes()), event_log=proof["files"]["phase4"],
                      start_offset=0, prefix_sha256=digest(b""))
        raw = json.dumps(anchor).encode()
        (root / "request-window.json.start.json").write_bytes(raw)
        window = dict(anchor, state="completed", begin_sha256=digest(raw), end_offset=len(native),
                      interval_sha256=digest(native))
        (root / "request-window.json").write_text(json.dumps(window))
        if deny:
            self.add_client_measurement(proof, root, PREFIX)
            proof["native_request_witness"] = deny_witness(proof, authority=root)
        return proof

    def test_sentinel_and_deny_require_original_artifacts(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            for deny in (False, True):
                proof = self.proof(root, deny)
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
                module_path = Path(__file__).resolve().parents[2] / "ci/checks/catalog/no_crs_baseline.py"
                spec = importlib.util.spec_from_file_location("off_proof_validator", module_path)
                contract = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(contract)
                record = dict(case_id=proof["case_id"], run_id="run", connector="apache",
                              live_executed=True, apache_off_proof=proof,
                              expected_result="apache_off_" + ("deny" if deny else "sentinel"))
                self.assertTrue(contract.phase4_pass_errors(record, None))
                for field in ("prefix_snapshot", "body", "followup_body", "audit", "paused"):
                    with self.subTest(deny=deny, corruption=field):
                        p = Path(proof["files"][field])
                        original = p.read_bytes()
                        p.write_bytes(b"wrong")
                        mutated = copy.deepcopy(proof)
                        mutated["hashes"][field] = digest(b"wrong")
                        with self.assertRaises((ValueError, json.JSONDecodeError)):
                            verify(mutated, case_id=proof["case_id"], run_id="run", authority=root)
                        self.assertTrue(contract.phase4_pass_errors(
                            dict(record, apache_off_proof=mutated), None))
                        p.write_bytes(original)
                        os.utime(p, ns=(1000000, 1000000))
                with self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="another", authority=root)
                os.utime(root / "paused_receipt", ns=(3000000, 3000000))
                with self.assertRaises(ValueError):
                    verify(proof, case_id=proof["case_id"], run_id="run", authority=root)

    def test_redacted_audit_projection_remains_bound_after_source_scrub(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp/codex/ModSecurity-conector/tmp") as temp:
            root = Path(temp)
            proof = self.proof(root)
            verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            original_hash = proof["hashes"]["audit"]
            projection = dict(evidence_type="redacted_apache_off_audit", case_id=proof["case_id"],
                              run_id="run", uri=proof["uri"], rule_id="1100399",
                              source_sha256=original_hash, transaction_id="tx")
            negative = sentinel_witness(proof, authority=root)
            negative_path = root / "phase4_projection"
            negative_raw = json.dumps(negative).encode()
            negative_path.write_bytes(negative_raw)
            raw = json.dumps(projection).encode()
            path = root / "audit_projection"
            path.write_bytes(raw)
            proof["projection_version"] = 1
            proof["projection_producer"] = "apache_off_collector_v1"
            proof["original_hashes"] = dict(audit=original_hash, phase4=negative["source_sha256"])
            proof["files"]["phase4"] = str(negative_path)
            proof["hashes"]["phase4"] = digest(negative_raw)
            proof["files"]["audit"] = str(path)
            proof["hashes"]["audit"] = digest(raw)
            for field in ("files", "hashes"):
                proof[field]["client_entity_artifact"] = proof[field].pop("body")
            (root / "audit").write_bytes(b"source scrubbed")
            with self.assertRaisesRegex(ValueError, "raw Apache off ingress"):
                verify(proof, case_id=proof["case_id"], run_id="run", authority=root)
            with self.assertRaisesRegex(ValueError, "raw Apache off ingress"):
                verify_ingress(proof, audit_path=Path(proof["files"]["audit"]),
                               case_id=proof["case_id"], run_id="run", authority=root)
            forged = copy.deepcopy(proof)
            forged["original_hashes"]["audit"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "raw Apache off ingress"):
                verify(forged, case_id=proof["case_id"], run_id="run", authority=root)
            verify(proof, case_id=proof["case_id"], run_id="run",
                   allow_collector_projection=True)
            projection["rule_id"] = "1100301"
            raw = json.dumps(projection).encode()
            path.write_bytes(raw)
            proof["hashes"]["audit"] = digest(raw)
            with self.assertRaises(ValueError):
                verify(proof, case_id=proof["case_id"], run_id="run",
                       allow_collector_projection=True)


if __name__ == "__main__":
    unittest.main()
