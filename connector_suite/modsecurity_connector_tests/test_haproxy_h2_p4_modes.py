"""Synthetic original-proof corruption controls; no native H2 acceptance claim."""
from copy import deepcopy
import hashlib
import io
from types import SimpleNamespace
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from modsecurity_test_framework import haproxy_h2_bundle as bundle
from modsecurity_test_framework.connector_context import test_root, load_source
from connector_suite.adapters.haproxy.harness import haproxy_h2_acceptance as htx
from connector_suite.adapters.haproxy.harness import haproxy_spop_h2_acceptance as spop
from modsecurity_connector_tests import test_haproxy_h2_acceptance as ht
from modsecurity_connector_tests import test_haproxy_spop_h2_acceptance as st
from modsecurity_connector_tests import test_haproxy_h2_bundle as bt


def extra_fixture(case, companion=False):
    values = st.SPOPHTTP2AcceptanceTests().fixture(case) if companion else ht.ReaderContractTests().fixture()
    if companion:
        wire, access, native, owner, decisions, upstream, cleanup = values[1:]
    else:
        wire, access, native, decisions, upstream, cleanup = values[1:7]
        owner = ""
    old_prefix = "/acceptance/spop-allow/" if companion else "/acceptance/unit-allow/"
    path_prefix = f"/acceptance/unit-{case}/"
    wire, access, upstream = [json.loads(json.dumps(x).replace(old_prefix, path_prefix)) for x in (wire, access, upstream)]
    ht.complete_wire_fixture(wire, case, companion=companion)
    wire["tls_version"] = "TLSv1.3"
    target = access[1]["spop_transaction_id"] if companion else access[1]["transaction_id"]
    identities = {role: row["spop_transaction_id" if companion else "transaction_id"]
                  for role, row in zip(("peer", "target", "followup"), access)}
    decisions = [row for row in decisions if row.get("phase") != "response_body"]
    decisions.extend(ht.native_observation_fixture(case, identities,
        request_mode="spoe-spop-agent", response_mode="spop-htx-response-companion" if companion else "native-htx"))
    metadata = upstream["paths"][path_prefix + "target"]
    body = (b"acceptance-prefix-no-crs-response-body-marker" if case == "phase4_off" else
            b"acceptance-prefix-bounded-response-tail-00000")
    metadata.update(fixture_body_bytes=45, fixture_body_sha256=hashlib.sha256(body).hexdigest(),
                    fixture_content_type="text/plain", first_chunk_write_started_monotonic=0.00000001, first_chunk_written_monotonic=0.00000001,
                    released_monotonic=0.00000003)
    upstream["first_byte_observation"] = {"stream_id": 3, "wire_data_monotonic_ns": 20,
        "monotonic_ns": 25, "target_eos_held": True, "target_eos_sent": False, "target_response_finished": False}
    if case == "phase4_off":
        if not companion:
            decisions.append({"transaction_id": target, "connector": "haproxy", "integration_mode": "native-htx",
                "rule_id": "1100301", "phase": "response_body", "eos_seen": True, "response_committed": True,
                "status": "blocked", "http_status": 403, "reason": "native_rule_intervention",
                "late_intervention_mode": "off", "requested_action": "deny", "actual_action": "", "transport_result": "not_observable"})
    if case == "limit_reject":
        event = {"transaction_id": target, "connector": "haproxy", "message_id": "MSCONN_EVENT_BODY_LIMIT",
                 "phase": "response_body", "rule_id": "", "status": "blocked", "requested_action": "deny"}
        if not companion:
            event.update(reason="response_body_limit_exceeded", http_status=403, response_committed=True)
        if companion:
            native += ("\nmodsecurity-htx: response-companion phase-4 native body-limit intervention; transaction_id="
                       + access[1]["transaction_id"] + " requested=deny host_action=abort_connection body_limit=1\n")
        else:
            decisions.append(event)
            native += ("\nmodsecurity-htx: fail-closed postcommit native response body failure; transaction_id="
                       + access[1]["transaction_id"] + "\n")
        # Defined HTTP/2 code5 is a unit value, not a host-code assumption.
        wire["terminal"]["3"]["reset_code"] = 5
    return [case, wire, access, native, owner, decisions, upstream, cleanup] if companion else [case, wire, access, native, decisions, upstream, cleanup, "unit"]


def validate(values, companion=False):
    return spop.validate_case(*values) if companion else htx.validate_case(*values)


class H2ExtraModeTests(unittest.TestCase):
    def test_original_paused_upstream_writes_the_closed_synthetic_entities(self):
        for scenario, expected in (("phase4-off", b"acceptance-prefix-no-crs-response-body-marker"),
                                   ("limit-reject", b"acceptance-prefix-bounded-response-tail-00000"),
                                   ("limit-high-control", b"acceptance-prefix-bounded-response-tail-00000"),
                                   ("limit-mime-control", b"acceptance-prefix-bounded-response-tail-00000")):
            handler = htx.STREAM.Handler.__new__(htx.STREAM.Handler)
            handler.server = SimpleNamespace(scenario=scenario)
            handler.wfile = io.BytesIO()
            headers = {}
            handler.send_response = lambda status: self.assertEqual(status, 200)
            handler.send_header = lambda key, value: headers.update({key: value})
            handler.end_headers = lambda: None
            def release(name, row):
                self.assertEqual(handler.wfile.getvalue(), b"acceptance-prefix-")
                self.assertNotIn("eos_sent", row)
                return True
            handler.release_target = release
            metadata = {}
            handler.write_response("target", metadata)
            self.assertEqual(handler.wfile.getvalue(), expected)
            self.assertEqual(headers["Content-Length"], "45")
            self.assertEqual(metadata["fixture_body_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertTrue(metadata["eos_sent"])

    def test_client_data_can_precede_writer_flush_completion(self):
        metadata = {}
        prefix = b"acceptance-prefix-"
        class ObserveDuringFlush(io.BytesIO):
            def flush(stream):
                if stream.getvalue() == prefix:
                    self.assertEqual(metadata.get("first_chunk_write_started_monotonic"), 10)
                    self.assertNotIn("first_chunk_written_monotonic", metadata)
        handler = htx.STREAM.Handler.__new__(htx.STREAM.Handler)
        handler.server = SimpleNamespace(scenario="phase4-off")
        handler.wfile = ObserveDuringFlush()
        handler.send_response = lambda status: None
        handler.send_header = lambda key, value: None
        handler.end_headers = lambda: None
        def release(name, row):
            row["released_monotonic"] = htx.STREAM.time.monotonic()
            return True
        handler.release_target = release
        with patch.object(htx.STREAM.time, "monotonic", side_effect=(10, 12, 13, 14)):
            handler.write_response("target", metadata)
        self.assertEqual(metadata["first_chunk_written_monotonic"], 12)
        # Independent client DATA at11s precedes the writer's completion at12s.
        # Both readers must still require the upstream to be paused until13s.
        for companion in (False, True):
            values = extra_fixture("phase4_off", companion)
            wire = values[1];upstream = values[6 if companion else 5]
            target = next(row["path"] for row in wire["requests"] if row["stream_id"] == 3)
            upstream["paths"][target].update(metadata)
            for frame in wire["frames"]:
                frame["monotonic_ns"] = {20: 11_000_000_000, 40: 14_500_000_000,
                                         50: 15_000_000_000, 60: 16_000_000_000}[frame["monotonic_ns"]]
            upstream["first_byte_observation"].update(wire_data_monotonic_ns=11_000_000_000,
                                                       monotonic_ns=11_500_000_000)
            self.assertEqual(validate(values, companion)["status"], "PASS")
            upstream["paths"][target]["first_chunk_write_started_monotonic"] = 11.25
            with self.assertRaises(ValueError):
                validate(values, companion)

    def test_full_campaign_contains_eight_base_and_four_mode_cases(self):
        expected = ("allow", "phase1", "phase2", "phase3", "phase4_safe", "phase4_strict", "client_cancel", "upstream_reset")
        self.assertEqual(bundle.DEFAULT_CASES, expected)
        self.assertEqual(htx.CASES, bundle.CASES)
        self.assertEqual(spop.CASES, bundle.CASES)
        self.assertEqual(set(bundle.EXTRA_CASES), {"phase4_off", "limit_reject", "limit_high_control", "limit_mime_control"})

    def test_closed_rules_select_exact_mime_and_limit_without_clear(self):
        for companion in (False, True):
            for case in bundle.EXTRA_CASES:
                rules = bundle.rendered_rules(test_root(), case, companion=companion)
                self.assertNotIn("SecResponseBodyMimeTypesClear", rules)
                self.assertEqual(rules.count("SecResponseBodyMimeType "), 1)
                self.assertIn("SecRuleEngine On", rules)
                if case != "phase4_off":
                    self.assertIn("SecResponseBodyLimitAction Reject", rules)
                    self.assertIn("SecResponseBodyLimit 64" if case == "limit_high_control" else "SecResponseBodyLimit 32", rules)
                    self.assertIn("SecResponseBodyMimeType application/json" if case == "limit_mime_control" else "SecResponseBodyMimeType text/plain", rules)
        self.assertIn("phase4-mode off", htx.configuration(Path("/owned"), 8443, 8080, False, phase4_mode="off"))
        self.assertIn("phase4-mode off", spop.configuration(Path("/owned"), 8443, 8080, 9000, Path("/s/m.sock"), False, phase4_mode="off"))
        with self.assertRaises(ValueError):
            htx.configuration(Path("/owned"), 8443, 8080, False, phase4_mode="foreign")

    def test_all_extra_proofs_accept_only_complete_independent_witnesses(self):
        for companion in (False, True):
            for case in bundle.EXTRA_CASES:
                with self.subTest(companion=companion, case=case):
                    proof = validate(extra_fixture(case, companion), companion)
                    self.assertEqual(proof["status"], "PASS")
                    self.assertEqual(proof["catalog_promotion"], "not_performed")
                    self.assertEqual(proof["target_reset_code"], 5 if case == "limit_reject" else None)

    def test_body_terminal_barrier_upstream_and_peer_corruptions_fail(self):
        for companion in (False, True):
            for case in bundle.EXTRA_CASES:
                upstream_index = 6 if companion else 5
                mutations = {
                    "peer_body": lambda a: a[1]["body_bytes"].update({"1": 0}),
                    "target_digest": lambda a: a[1]["body_sha256"].update({"3": "0" * 64}),
                    "foreign_terminal": lambda a: a[1]["terminal"].update({"3": {"type": 3, "reset_code": 8}}),
                    "firstbyte": lambda a: a[upstream_index]["first_byte_observation"].update(wire_data_monotonic_ns=99),
                    "upstream_digest": lambda a: next(iter(a[upstream_index]["paths"].values())).update(fixture_body_sha256="0" * 64),
                    "connection_close": lambda a: a[1]["frames"].append({"type": 7, "stream_id": 0}),
                }
                # Choose the target metadata, independent of dictionary order.
                mutations["upstream_digest"] = lambda a: a[upstream_index]["paths"][next(r["path"] for r in a[1]["requests"] if r["stream_id"] == 3)].update(fixture_body_sha256="0" * 64)
                for name, mutate in mutations.items():
                    values = extra_fixture(case, companion); mutate(values)
                    with self.subTest(companion=companion, case=case, mutation=name), self.assertRaises(ValueError):
                        validate(values, companion)

    def test_off_requires_engine_rule_and_no_late_host_action(self):
        for companion in (False, True):
            values = extra_fixture("phase4_off", companion)
            if companion:values[4] = values[4].replace("event=owner_eos", "event=unobserved")
            else:values[4] = []
            with self.assertRaises(ValueError):validate(values, companion)
            values = extra_fixture("phase4_off", companion)
            values[3] += "\nmodsecurity-htx: response-body late intervention observed\n"
            with self.assertRaises(ValueError):validate(values, companion)

    def test_reject_native_action_requires_one_exact_transaction_witness(self):
        for companion in (False, True):
            original = extra_fixture("limit_reject", companion)
            transaction = original[2][1]["transaction_id"]
            stage = "native response body failure"
            witness = ("modsecurity-htx: response-companion phase-4 native body-limit intervention; transaction_id="
                       + transaction + " requested=deny host_action=abort_connection body_limit=1" if companion else
                       "modsecurity-htx: fail-closed postcommit " + stage + "; transaction_id=" + transaction)
            self.assertEqual(original[3].count(witness), 1)
            mutations = {
                "missing": lambda text: text.replace(witness, ""),
                "duplicate": lambda text: text + witness + "\n",
                "foreign_transaction": lambda text: text.replace(witness, witness.replace(transaction, "foreign")),
                "transaction_suffix": lambda text: text.replace(witness, witness.replace(transaction, transaction + "-foreign")),
                "wrong_stage": lambda text: text.replace(witness, witness.replace(
                    "native body-limit intervention" if companion else stage, "response body")),
            }
            for name, mutate in mutations.items():
                values = deepcopy(original)
                values[3] = mutate(values[3])
                with self.subTest(companion=companion, mutation=name), self.assertRaisesRegex(
                        ValueError, "unique target native failure action"):
                    validate(values, companion)

    def test_reject_requires_original_owner_limit_and_exact_target_native_action(self):
        for companion in (False, True):
            event_index = 5 if companion else 4
            for mutation in (lambda a: a[event_index][-1].update(transaction_id="foreign"),
                             lambda a: a[event_index][-1].update(message_id="MSCONN_EVENT_CONNECTOR_ERROR"),
                             lambda a: a[event_index][-1].update(rule_id="1100301"),
                             lambda a: a.__setitem__(3, a[3].replace(
                                 "body_limit=1" if companion else "postcommit", "unobserved")),
                             lambda a: a[1]["terminal"]["3"].update(reset_code=99),
                             lambda a: a[1]["terminal"]["3"].update(size=99)):
                values = extra_fixture("limit_reject", companion); mutation(values)
                with self.subTest(companion=companion, mutation=mutation), self.assertRaises(ValueError):validate(values, companion)


class H2ExtraOriginalBundleTests(unittest.TestCase):
    def setUp(self):
        self.base = bt.H2BundleTests(); self.base.setUp(); self.addCleanup(self.base.doCleanups)
        self.original_root = self.base.root; self.fixture_index = 0

    def fixture(self, profile, case):
        base = self.base
        root = base.fixture(profile);(root / bundle.RECEIPT).unlink()
        original = root / "allow";directory = root / case;original.rename(directory)
        companion = profile != "haproxy_htx_h2"
        values = extra_fixture(case, companion)
        wire, access, native = values[1:4]
        if companion:owner, decisions, upstream, cleanup = values[4:]
        else:decisions, upstream, cleanup = values[4:7]
        base.write(directory / "wire.json", wire);base.write(directory / "upstream.json", upstream)
        (directory / "native.log").write_text(native + "\n")
        (directory / "access.log").write_text("".join(json.dumps(x) + "\n" for x in access))
        socket_root = base.root / "s" if companion else None
        if companion:
            (directory / "agent.log").write_text(owner + "\n")
            (directory / "decision.jsonl").write_text("".join(json.dumps(x) + "\n" for x in decisions))
            (directory / "agent.conf").write_text(spop.agent_configuration(directory, 9000, socket_root / case / "m.sock"))
            config = spop.configuration(directory, 8443, 8080, 9000, socket_root / case / "m.sock", False, phase4_mode=bundle.phase4_mode(case))
        else:
            (directory / "common.jsonl").write_text("".join(json.dumps(x) + "\n" for x in decisions))
            config = htx.configuration(directory, 8443, 8080, False, phase4_mode=bundle.phase4_mode(case))
        (directory / "haproxy.cfg").write_text(config)
        (directory / "rules.conf").write_text(bundle.rendered_rules(base.framework, case, companion=companion))
        roles = json.loads((directory / "roles.json").read_text());roles["case"] = case;base.write(directory / "roles.json", roles)
        hashes = bundle.case_evidence_hashes(directory, profile)
        proof = bundle._case_proof(directory, profile, case, "unit", base.framework, hashes, str(socket_root) if socket_root else None)
        base.write(directory / "result.json", proof)
        report = json.loads((root / "report.json").read_text());report["results"] = [proof];base.write(root / "report.json", report)
        bundle.produce_bundle(root, profile=profile, run_id="unit", parent=base.parent, framework=base.framework,
            build_manifests=base.manifests if companion else {"haproxy": base.manifests["haproxy"]}, socket_root=socket_root)
        return root

    def reseal(self, root, case):
        b = self.base;directory = root / case;receipt = json.loads((root / bundle.RECEIPT).read_text())
        hashes = bundle.case_evidence_hashes(directory, receipt["profile"])
        record = json.loads((directory / "result.json").read_text());record["sha256"] = hashes;b.write(directory / "result.json", record)
        report = json.loads((root / "report.json").read_text());report["results"] = [record];b.write(root / "report.json", report)
        receipt["cases"][case] = {"evidence_sha256": hashes, "result_sha256": bundle.digest((directory / "result.json").read_bytes())}
        receipt["report_sha256"] = bundle.digest((root / "report.json").read_bytes());b.write(root / bundle.RECEIPT, receipt)

    def test_default_completeness_requires_the_full_twelve_case_campaign(self):
        root = self.base.fixture()
        report = json.loads((root / "report.json").read_text())
        # Only the summary aggregation is isolated here; original-proof checks
        # are exercised without mocks by the resealed bundle tests below.
        for names, complete in ((bundle.DEFAULT_CASES, False), (bundle.EXTRA_CASES, False),
                                (bundle.DEFAULT_CASES[:-1], False), (bundle.CASES, True)):
            with patch.object(bundle, "_admit_report", return_value=(report, dict.fromkeys(names))), patch.object(
                    bundle, "_reopen_case_entries", return_value=[{} for _ in names]):
                self.assertEqual(self.base.validate(root)["complete_profile"], complete)

    def test_resealed_effective_input_corruptions_rejected_for_both_profiles(self):
        # Each fixture is freshly created; all derived hashes are resealed.
        for profile in bundle.PROFILES:
            for case in bundle.EXTRA_CASES:
                root = self.fixture(profile, case);directory = root / case
                self.assertEqual(self.base.validate(root, profile)["status"], "PASS")
                schema = json.loads((self.base.framework / "tests/schemas/haproxy-h2-bundle.schema.json").read_text())
                baseline = load_source(self.base.framework / "ci/checks/catalog/no_crs_baseline.py")
                self.assertEqual(baseline.json_schema_errors(json.loads((root / bundle.RECEIPT).read_text()), schema), [])
                path = directory / "rules.conf";original = path.read_text()
                path.write_text(original + "\nSecRuleEngine Off\n");self.reseal(root, case)
                with self.subTest(profile=profile, case=case), self.assertRaises(ValueError):self.base.validate(root, profile)
                path.write_text(original);self.reseal(root, case)
                config = directory / "haproxy.cfg";original_config = config.read_text()
                config.write_text(original_config.replace("phase4-mode " + bundle.phase4_mode(case), "phase4-mode strict"));self.reseal(root, case)
                with self.assertRaises(ValueError):self.base.validate(root, profile)
                # Reuse the base's root path for the next disjoint fixture.
                self.fixture_index += 1
                self.base.root = self.original_root / ("c" + str(self.fixture_index))
                self.base.root.mkdir(mode=0o700)
                # Manifest originals remain at their original admitted paths.
