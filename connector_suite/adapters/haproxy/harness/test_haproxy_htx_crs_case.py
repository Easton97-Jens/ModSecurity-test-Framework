"""The native CRS audit must belong to this isolated host's intervention."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from connector_suite.adapters.haproxy.harness import haproxy_htx_smoke_helper as helper


class NativeCrsAuditTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = mock.patch.dict(os.environ, {"VERIFIED_RUN_ROOT": str(self.root)})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.decision = {"transaction_id": "haproxy-htx-123-4", "phase": 2,
                         "rule_id": 949110, "status": 403, "action": "deny"}

    def audit(self, identity="haproxy-htx-123-4", rules=(942270, 949110)):
        return {"transaction": {"unique_id": identity, "messages": [
            {"details": {"ruleId": str(rule)}} for rule in rules]}}

    def check(self, record, decision=None, raw=None):
        target = self.root / "audit.jsonl"
        helper.write_text_atomic(self.root, str(target),
            raw if raw is not None else json.dumps(record) + "\n", "audit control")
        return helper.crs_audit_transaction(str(self.root), str(target), decision)

    def test_native_deny_requires_matching_trigger_and_intervention(self):
        self.assertEqual(self.check(self.audit(), self.decision), "haproxy-htx-123-4")

    def test_allow_has_no_blocking_rule(self):
        self.assertEqual(self.check(self.audit(rules=())), "haproxy-htx-123-4")

    def test_wrong_transaction_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(self.audit(identity="haproxy-htx-123-5"), self.decision)

    def test_client_identity_is_not_a_native_transaction(self):
        with self.assertRaises(ValueError):
            self.check(self.audit(identity="crs-client-block"), self.decision)

    def test_missing_canonical_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(self.audit(rules=(949110,)), self.decision)

    def test_missing_intervention_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(self.audit(rules=(942270,)), self.decision)

    def test_wrong_native_phase_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(self.audit(), {**self.decision, "phase": 1})

    def test_blocking_allow_audit_is_rejected(self):
        with self.assertRaises(ValueError):
            self.check(self.audit())

    def test_multiple_transactions_are_rejected(self):
        raw = json.dumps(self.audit()) + "\n" + json.dumps(self.audit()) + "\n"
        with self.assertRaises(ValueError):
            self.check(None, self.decision, raw=raw)

    def test_duplicate_json_fields_are_rejected(self):
        raw = '{"transaction":{},"transaction":' + json.dumps(self.audit()["transaction"]) + '}\n'
        with self.assertRaises(ValueError):
            self.check(None, self.decision, raw=raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
