"""Opt-in response policy controls never promote skipped inspection."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import hashlib
import json
import copy
from connector_suite.adapters.traefik.harness import traefik_native_h2_acceptance as harness


class ResponsePolicyTests(unittest.TestCase):
    def test_baseline_selection_is_preserved(self):
        self.assertEqual(len(harness.selected_cases("safe")), 8)
        self.assertEqual(len(harness.selected_cases("off")), 2)
        self.assertEqual(len(harness.selected_cases("strict")), 2)
        self.assertEqual(harness.response_policy_rules("baseline"), "")

    def test_explicit_controls_are_safe_and_single_scenario(self):
        for profile in harness.RESPONSE_POLICIES[1:]:
            self.assertEqual(harness.selected_cases("safe", profile), ("phase4_allow",))
            with self.assertRaises((RuntimeError, ValueError)):
                harness.selected_cases("strict", profile)
        with self.assertRaises((RuntimeError, ValueError)):
            harness.response_policy_rules("unknown")

    def test_engine_directives_distinguish_mime_access_and_limit(self):
        self.assertIn("SecResponseBodyMimeType application/json", harness.response_policy_rules("mime-excluded"))
        self.assertIn("SecResponseBodyAccess Off", harness.response_policy_rules("access-off"))
        partial = harness.response_policy_rules("limit-partial")
        self.assertIn("SecResponseBodyLimit 10\n", partial)
        self.assertIn("SecResponseBodyLimitAction ProcessPartial", partial)
        self.assertNotIn("SecResponseBodyMimeTypesClear", partial)
        size = 6 + len(harness.SENTINEL)
        self.assertIn(f"SecResponseBodyLimit {size + 1}\n", harness.response_policy_rules("limit-under"))
        self.assertIn(f"SecResponseBodyLimit {size}\n", harness.response_policy_rules("limit-at"))

    def test_materialized_policy_replaces_mime_without_clear_or_inherited_types(self):
        base = harness.read_text(Path(harness.__file__).with_name("native-h2-rules.conf"))
        self.assertEqual(harness.materialize_response_policy(base, "baseline"), base)
        for policy, mime in (("mime-selected", "text/plain"),
                             ("mime-excluded", "application/json")):
            with self.subTest(policy=policy):
                rules = harness.materialize_response_policy(base, policy)
                lines = rules.splitlines()
                self.assertEqual([line for line in lines if line.startswith("SecResponseBodyMimeType ")],
                                 [f"SecResponseBodyMimeType {mime}"])
                self.assertNotIn("SecResponseBodyMimeTypesClear", rules)
                self.assertNotIn("Include ", rules)
                self.assertEqual([line for line in lines if line.startswith("SecRule ")],
                                 [line for line in base.splitlines() if line.startswith("SecRule ")])
                self.assertIn("id:1100399,phase:4,pass,log,auditlog", rules)
                for name in ("SecResponseBodyAccess", "SecResponseBodyLimit", "SecResponseBodyLimitAction"):
                    self.assertEqual(sum(line.startswith(name + " ") for line in lines), 1)

    def test_materialized_policy_rejects_missing_or_ambiguous_baseline_controls(self):
        base = harness.read_text(Path(harness.__file__).with_name("native-h2-rules.conf"))
        for corrupted in (base.replace("SecResponseBodyMimeType text/plain\n", ""),
                          base + "SecResponseBodyMimeType application/json\n",
                          base + "SecResponseBodyMimeTypesClear\n",
                          base + 'Include "foreign.conf"\n'):
            with self.subTest(corrupted=corrupted), self.assertRaises(ValueError):
                harness.materialize_response_policy(corrupted, "mime-selected")

    def test_exclusion_requires_absent_sentinel_and_does_not_claim_p4_execution(self):
        with TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.log"
            audit.write_text("")
            for policy in ("mime-excluded", "access-off", "limit-partial"):
                proof = harness.validate_policy_sentinel(audit, "tx", policy)
                self.assertFalse(proof["phase4_execution_verified"])
                self.assertEqual(proof["match_count"], 0)
            with self.assertRaises((RuntimeError, ValueError)):
                harness.validate_policy_sentinel(audit, "tx", "mime-selected")
            audit.write_text('[id "1100399"] [unique_id "tx"]\n')
            self.assertEqual(harness.validate_policy_sentinel(audit, "tx", "mime-selected")["match_count"], 1)
            with self.assertRaises((RuntimeError, ValueError)):
                harness.validate_policy_sentinel(audit, "tx", "mime-excluded")

    def test_reject_requires_real_engine_cause_and_no_safe_ack(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises((RuntimeError, ValueError)):
                harness.validate_limit_observation(root, [])
            row = {"event": "native_response_eos_observed",
                   "run_id": hashlib.sha256(str(root).encode()).hexdigest()[:32],
                   "transaction_id": "traefik-native-h2-phase4_allow-target", "body_limit": True}
            receipt = root / "native-response-limit.jsonl"
            receipt.write_text(json.dumps(row) + "\n")
            harness.validate_limit_observation(root, [])
            row["body_limit"] = False
            receipt.write_text(json.dumps(row) + "\n")
            with self.assertRaises((RuntimeError, ValueError)):
                harness.validate_limit_observation(root, [])
            row["body_limit"] = True
            receipt.write_text(json.dumps(row) + "\n")
            ack = {"transaction_id": row["transaction_id"], "event": "phase4_intervention", "actual_action": "log_only"}
            with self.assertRaises((RuntimeError, ValueError)):
                harness.validate_limit_observation(root, [ack])
            row["run_id"] = "0" * 32
            receipt.write_text(json.dumps(row) + "\n")
            with self.assertRaises((RuntimeError, ValueError)):
                harness.validate_limit_observation(root, [])


class CrsEvidenceTests(unittest.TestCase):
    def evidence(self, case="crs_allow"):
        wire = {"alpn": "h2", "tls_verified": True, "tls_version": "TLSv1.3",
                "requests": [], "terminal": {}, "status": {}, "body_bytes": {}, "body_sha256": {},
                "frames": [{"type": "native_completion_observed", "peer_held": True,
                            "transaction_id": f"traefik-native-h2-{case}-target", "monotonic_ns": 30}]}
        access, events, upstream = [], [], []
        for role, stream, clock in (("peer", 1, 10), ("target", 3, 20), ("followup", 5, 50)):
            tx = f"traefik-native-h2-{case}-{role}"
            blocked = role == "target" and case != "crs_allow"
            status, size = (403, 17) if blocked else (200, 10)
            wire["requests"].append({"stream_id": stream, "transaction_id": tx,
                "path": f"/allow/{role}" + (f"?id={harness.CRS_QUERIES[case]}" if role == "target" else ""),
                "method": "GET", "body_bytes": 0, "monotonic_ns": clock})
            wire["terminal"][str(stream)] = {"type": 0, "flags": 1}
            wire["status"][str(stream)] = status
            wire["body_bytes"][str(stream)] = size
            wire["body_sha256"][str(stream)] = hashlib.sha256(
                b"request rejected\n" if blocked else b"first\nend\n").hexdigest()
            access.append({"request_X-Acceptance-Id": tx, "RequestPath": wire["requests"][-1]["path"],
                "ClientAddr": "127.0.0.1:1234", "RequestCount": stream,
                "RequestMethod": "GET", "RequestContentSize": 0, "RequestProtocol": "HTTP/2.0",
                "TLSVersion": "1.3", "RequestScheme": "https", "DownstreamStatus": status,
                "DownstreamContentSize": size})
            events.append({"event": "transaction_cleanup", "transaction_id": tx,
                "event_hash": 1, "sequence": stream, "connector": "traefik",
                "integration_mode": "native-traefik-middleware"})
            upstream.append({"event": "upstream_request", "transaction_id": tx,
                             "request_body_bytes": 0, "monotonic_ns": clock})
            upstream.append({"event": "upstream_eos", "transaction_id": tx,
                             "eos_sent": True, "monotonic_ns": 40 if role == "peer" else clock + 1})
            if role == "peer":
                upstream.append({"event": "upstream_paused", "transaction_id": tx,
                                 "eos_sent": False, "monotonic_ns": 15})
        if case != "crs_allow":
            events.append({"event": "engine_decision", "transaction_id": f"traefik-native-h2-{case}-target",
                           "rule_id": "949110", "phase": "request_body",
                           "requested_action": "deny", "http_status": 403,
                           "connector": "traefik", "integration_mode": "native-traefik-middleware",
                           "method": "GET", "body_bytes_seen": 0, "response_committed": False})
        return wire, events, access, upstream

    def test_crs_correlates_wire_access_and_live_peer_for_each_control(self):
        with TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.log"
            for case in harness.CRS_CASES:
                wire, events, access, upstream = self.evidence(case)
                audit.write_text("" if case == "crs_allow" else
                    f'[id "942270"] [unique_id "traefik-native-h2-{case}-target"]\n')
                result = harness.validate_crs(case, wire, events, audit, access, upstream)
                self.assertEqual(result["status"], "PASS")
                self.assertFalse(result["full_phase4_crs_verified"])
                self.assertTrue(result["upstream_contacted"])
                self.assertEqual(result["upstream_contacted_before_p2_deny"], case != "crs_allow")
                if case != "crs_allow":
                    self.assertEqual(result["denial_phase"], "request_body")
                    self.assertFalse(result["p2_denial_prevents_upstream_dispatch"])
                    self.assertFalse(result["original_response_forwarded"])

    def test_crs_rejects_misattributed_wire_access_and_peer_receipts(self):
        with TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.log"
            audit.write_text("")
            changes = (
                lambda w, e, a, u: w["requests"][1].update(path="/allow/target?id=stale"),
                lambda w, e, a, u: w["requests"][1].update(transaction_id="foreign"),
                lambda w, e, a, u: w["requests"][1].update(method="POST"),
                lambda w, e, a, u: a[1].update(RequestPath="/allow/target?id=stale"),
                lambda w, e, a, u: a[1].update(RequestPath="/allow/target"),
                lambda w, e, a, u: a[1].update(ClientAddr="127.0.0.1:9999"),
                lambda w, e, a, u: a[1].update(DownstreamContentSize=99),
                lambda w, e, a, u: a[1].update(RequestCount=1),
                lambda w, e, a, u: e[0].update(connector="foreign"),
                lambda w, e, a, u: u[1].update(monotonic_ns=25),
                lambda w, e, a, u: w["requests"][2].update(monotonic_ns=25),
                lambda w, e, a, u: u[0].update(request_body_bytes=9),
                lambda w, e, a, u: a.pop(),
                lambda w, e, a, u: w["requests"].pop(),
            )
            for mutate in changes:
                with self.subTest(mutation=mutate):
                    wire, events, access, upstream = copy.deepcopy(self.evidence())
                    mutate(wire, events, access, upstream)
                    with self.assertRaises((RuntimeError, ValueError)):
                        harness.validate_crs("crs_allow", wire, events, audit, access, upstream)

    def test_p2_denied_crs_controls_reject_wrong_cause_lifecycle_or_body_leak(self):
        with TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.log"
            for case in ("crs_sqli", "crs_bypass"):
                target = f"traefik-native-h2-{case}-target"
                audit.write_text(f'[id "942270"] [unique_id "{target}"]\n')
                mutations = (
                    lambda w, e, a, u: e[-1].update(rule_id="1100001"),
                    lambda w, e, a, u: e[-1].update(phase="request_headers"),
                    lambda w, e, a, u: e[-1].update(response_committed=True),
                    lambda w, e, a, u: e[-1].update(body_bytes_seen=1),
                    lambda w, e, a, u: e[-1].update(transaction_id="foreign"),
                    lambda w, e, a, u: u.pop(3),
                    lambda w, e, a, u: u.append(copy.deepcopy(u[3])),
                    lambda w, e, a, u: u[3].update(request_body_bytes=1),
                    lambda w, e, a, u: u[4].update(eos_sent=False),
                    lambda w, e, a, u: u.append({"event": "upstream_abort", "transaction_id": target}),
                    lambda w, e, a, u: w["body_sha256"].update({"3": hashlib.sha256(b"first\nend\n").hexdigest()}),
                    lambda w, e, a, u: w["body_bytes"].update({"3": 10}),
                    lambda w, e, a, u: w["status"].update({"3": 200}),
                    lambda w, e, a, u: a[1].update(ClientAddr="127.0.0.1:9999"),
                )
                for mutate in mutations:
                    with self.subTest(case=case, mutation=mutate):
                        wire, events, access, upstream = copy.deepcopy(self.evidence(case))
                        mutate(wire, events, access, upstream)
                        with self.assertRaises((RuntimeError, ValueError)):
                            harness.validate_crs(case, wire, events, audit, access, upstream)


if __name__ == "__main__":
    unittest.main()
