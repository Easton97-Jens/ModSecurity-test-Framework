import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from modsecurity_test_framework.connector_context import connector_root, load_source, source_path
runner = load_source(source_path("connectors/traefik/scripts/runtime_smoke.py", root=connector_root()))

class MRC1DiagnosticTests(unittest.TestCase):
    def test_modes_preserve_default_and_reject_unsupported_strict(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(runner.diagnostic_mode())
        for mode in ("off", "safe"):
            with mock.patch.dict(os.environ, {"TRAEFIK_MRC1_PHASE4_MODE": mode}):
                self.assertEqual(runner.diagnostic_mode(), mode)
        for mode in ("strict", "minimal", ""):
            with mock.patch.dict(os.environ, {"TRAEFIK_MRC1_PHASE4_MODE": mode}):
                with self.assertRaises(runner.MissingDependency):
                    runner.diagnostic_mode()

    def test_native_audit_rejects_wrong_transaction_or_rule(self):
        with tempfile.TemporaryDirectory() as root:
            audit = Path(root) / "audit"
            audit.write_text('[id "1100399"] [unique_id "other"]\n[id "1100301"] [unique_id "target"]\n')
            with self.assertRaises(RuntimeError):
                runner.diagnostic_audit_match(audit, "target", "1100399")
            audit.write_text('[id "1100399"] [unique_id "target"]\n')
            runner.diagnostic_audit_match(audit, "target", "1100399")
