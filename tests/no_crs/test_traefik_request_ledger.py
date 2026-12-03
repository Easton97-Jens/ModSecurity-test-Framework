"""Closed canonical traffic ledger contracts for the two Traefik adapters."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("traefik_ledger_no_crs", ROOT / "ci/checks/catalog/no_crs_baseline.py")
no_crs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(no_crs)


class TraefikRequestLedgerTests(unittest.TestCase):
    def row(self, mode="native-traefik-middleware"):
        row = dict(run_id="run-1", source_revision="a" * 40, case_id="allow_without_marker",
                   request_id="request-1", transaction_id="request-1", actual_status=200,
                   status="PASS", live_executed=True, evidence_type="traefik_http_client_probe",
                   integration_mode=mode, decision_log_path="/private/events.jsonl")
        if mode == "forwardAuth":
            row.update(body_bytes=12, body_sha256="b" * 64, response_complete=True,
                       followup_status=200, followup_transaction_id="request-1-followup",
                       followup_same_connection=True, first_byte_before_response_end=True)
        return row

    def identity(self, mode="native-traefik-middleware"):
        return dict(connector="traefik", integration_mode=mode, run_id="run-1", connector_commit="a" * 40)

    def payload(self, rows):
        return dict(executed_request_observations=rows, executed_request_observations_sha256=
                    hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest())

    def observed(self, row, identity=None):
        return no_crs.validated_source_request_observed([self.payload([row])], identity or self.identity(row["integration_mode"]))

    def sentinel(self, mode="native-traefik-middleware"):
        row = self.row(mode)
        row["case_id"] = "traefik_phase4_allow_sentinel"
        row["promotion_allowed"] = True
        row["native_sentinel_proof"] = dict(version=1,
            **{name: row[name] for name in ("run_id", "source_revision", "request_id", "transaction_id")},
            loaded_base_rules="/private/base.conf", loaded_audit_path="/private/audit.log",
            files={name: "/private/" + name for name in ("audit", "rules", "overlay")},
            hashes={name: "c" * 64 for name in ("audit", "rules", "overlay")})
        row["diagnostic_wire_observation"] = dict(transaction_id="request-1", sentinel=True,
            http_status=200, terminal="complete_http_entity", body_bytes=12, upstream_body_bytes=12,
            body_sha256="b" * 64, first_byte_before_upstream_eos=True, phase4_mode="safe",
            followup_status=200, followup_transaction_id="request-1-followup", followup_body_bytes=9,
            followup_connection_reused=True)
        if mode == "forwardAuth":
            row["diagnostic_wire_observation"].update(upstream_body_sha256="b" * 64,
                upstream_request=True, followup_same_connection=True)
        else:
            row["diagnostic_wire_observation"]["framing"] = "content_length"
        return row

    def test_real_producer_shapes_accept_both_adapters_and_failure_status(self):
        for mode in ("native-traefik-middleware", "forwardAuth"):
            for status in ("PASS", "FAIL"):
                with self.subTest(mode=mode, status=status):
                    row = self.row(mode)
                    row["status"] = status
                    self.assertTrue(self.observed(row))
                    self.assertTrue(self.observed(self.sentinel(mode)))

    def test_identity_types_unknown_fields_and_unbound_promotion_refused(self):
        variants = [dict(integration_mode=[]), dict(status=[]), dict(integration_mode="foreign"), dict(run_id="other"),
                    dict(source_revision="b" * 40), dict(request_id="foreign"),
                    dict(case_id=""), dict(actual_status=True), dict(actual_status=99),
                    dict(live_executed=False), dict(status="BLOCKED"), dict(raw_body="secret"),
                    dict(decision_log_path="x" * 4097), dict(promotion_allowed=True)]
        for change in variants:
            with self.subTest(change=tuple(change)):
                row = self.row()
                row.update(change)
                identity = self.identity()
                with self.assertRaises(no_crs.ContractError):
                    self.observed(row, identity)
        for identity in (dict(self.identity(), connector="envoy"),
                         dict(self.identity(), integration_mode="forwardAuth")):
            row = self.row()
            with self.assertRaises(no_crs.ContractError):
                self.observed(row, identity)

    def test_mrc1_metadata_closed_and_typed(self):
        for change in ({"body_bytes": -1}, {"body_sha256": "bad"},
                       {"response_complete": 1}, {"followup_status": None}):
            row = self.row("forwardAuth")
            row.update(change)
            with self.assertRaises(no_crs.ContractError):
                self.observed(row)
        row = self.row("forwardAuth")
        del row["body_bytes"]
        with self.assertRaises(no_crs.ContractError):
            self.observed(row)

    def test_nested_sentinel_metadata_rejects_unknown_unbounded_and_wrong_identity(self):
        mutations = [lambda r: r["native_sentinel_proof"].update(extra=True),
            lambda r: r["native_sentinel_proof"].update(version=True),
            lambda r: r["native_sentinel_proof"].update(run_id="foreign"),
            lambda r: r["native_sentinel_proof"]["files"].update(audit="x" * 4097),
            lambda r: r["native_sentinel_proof"]["hashes"].update(audit="bad"),
            lambda r: r["native_sentinel_proof"]["files"].update(extra="foreign"),
            lambda r: r["diagnostic_wire_observation"].update(raw_body="secret"),
            lambda r: r["diagnostic_wire_observation"].update(body_bytes=True),
            lambda r: r["diagnostic_wire_observation"].update(terminal="x" * 4097),
            lambda r: r["diagnostic_wire_observation"].update(followup_connection_reused=False),
            lambda r: r.update(promotion_allowed=False),
            lambda r: r.pop("native_sentinel_proof")]
        for mode in ("native-traefik-middleware", "forwardAuth"):
            for index, mutate in enumerate(mutations):
                with self.subTest(mode=mode, mutation=index):
                    row = self.sentinel(mode)
                    mutate(row)
                    with self.assertRaises(no_crs.ContractError):
                        self.observed(row)

    def test_digest_and_envoy_requirements_preserved(self):
        payload = self.payload([self.row()])
        payload["executed_request_observations"][0]["actual_status"] = 403
        identity = self.identity()
        with self.assertRaises(no_crs.ContractError):
            no_crs.validated_source_request_observed([payload], identity)
        row = self.row()
        row["evidence_type"] = "envoy_http_client_probe"
        with self.assertRaises(no_crs.ContractError):
            self.observed(row)
        envoy = dict(schema_version=1, evidence_type="envoy_http_client_probe", http_status=200,
            actual_status=200, status="PASS", live_executed=True, response_bytes=12,
            response_headers_observed=True, body_payload_persisted=False, run_id="run-1",
            source_revision="a" * 40, request_id="request-1")
        self.assertTrue(no_crs.validated_source_request_observed([self.payload([envoy])], self.identity()))
        envoy["body_payload_persisted"] = True
        payload = self.payload([envoy])
        identity = self.identity()
        with self.assertRaises(no_crs.ContractError):
            no_crs.validated_source_request_observed([payload], identity)

    def test_observation_alone_does_not_promote_case_or_capability(self):
        facts, passing = no_crs.status_record_facts([], source_payloads=[self.payload([self.sentinel()])], identity=self.identity())
        self.assertEqual(passing, set())
        self.assertEqual(facts["capabilities_verified"], [])


if __name__ == "__main__":
    unittest.main()
