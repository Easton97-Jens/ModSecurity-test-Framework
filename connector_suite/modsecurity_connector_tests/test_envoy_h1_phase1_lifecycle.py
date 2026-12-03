"""Contract tests for the private Envoy P1 audit reader."""

import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle as phase1
from connector_suite.adapters.envoy.harness import envoy_h1_strict_lifecycle as strict


class EnvoyH1Phase1AuditTests(unittest.TestCase):
    def fixtures(self):
        return [
            {"transaction": {"request": {"method": "GET", "uri": contract[0]}, "response": {}}}
            for contract in phase1.CASES.values()
        ]

    def encode(self, rows):
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def test_exact_fixture_requests_are_required(self):
        rows = self.fixtures()
        self.assertEqual(len(phase1.audit_rows(self.encode(rows))), len(phase1.CASES))
        missing_request = self.encode(rows[:-1])
        with self.assertRaisesRegex(ValueError, "unexpected paths"):
            phase1.audit_rows(missing_request)
        duplicate_request = self.encode([*rows, rows[0]])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            phase1.audit_rows(duplicate_request)

    def test_header_and_body_sections_are_rejected(self):
        for section in ("request", "response"):
            for field in ("headers", "body"):
                with self.subTest(section=section, field=field):
                    rows = self.fixtures()
                    rows[0]["transaction"][section][field] = {}
                    encoded = self.encode(rows)
                    with self.assertRaisesRegex(ValueError, "unexpected or ambiguous"):
                        phase1.audit_rows(encoded)


class EnvoyPhase1DispatchTests(unittest.TestCase):
    def test_h2_phase1_keeps_the_h2_bundle(self):
        suite = Path(__file__).resolve().parents[1]
        script = suite / "modsecurity_connector_ci/runtime/lifecycle/run-envoy-protocol-cases.py"
        spec = importlib.util.spec_from_file_location("envoy_protocol_driver", script)
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        with tempfile.TemporaryDirectory() as work:
            args = SimpleNamespace(runtime_root=Path(work), run_id="run",
                                   parent_revision="parent", framework_revision="framework")
            with (patch.object(driver, "native_command", return_value=[]),
                  patch.object(driver.subprocess, "run", return_value=SimpleNamespace(returncode=0)),
                  patch.object(driver, "bundle_hashes", return_value={"wire-phase1.json": "digest"})):
                rows = driver.run_group(args, "h2", "phase1", ["h2_phase1_deny"], "digest", {})
            self.assertEqual(rows[0]["status"], "PASS")
            self.assertTrue(rows[0]["live_executed"])
            self.assertEqual(rows[0]["protocol_bundle_sha256"], {"wire-phase1.json": "digest"})


class EnvoyProvisionedHostTests(unittest.TestCase):
    def test_only_the_provisioned_host_is_selected(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            expected = root / "cache/envoy/bin/envoy"
            expected.parent.mkdir(parents=True)
            expected.touch(mode=0o700)
            elsewhere = root / "elsewhere/envoy"
            elsewhere.parent.mkdir()
            elsewhere.touch(mode=0o700)
            env = {"CONNECTOR_COMPONENT_CACHE": str(root / "cache")}
            self.assertEqual(strict.trusted_envoy(expected, env), expected)
            with self.assertRaisesRegex(ValueError, "outside the provisioned host allowlist"):
                strict.trusted_envoy(elsewhere, env)


if __name__ == "__main__":
    unittest.main()
