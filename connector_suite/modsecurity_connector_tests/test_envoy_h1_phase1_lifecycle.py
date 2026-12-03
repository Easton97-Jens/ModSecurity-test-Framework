"""Contract tests for the private Envoy P1 audit reader."""

import json
import unittest

from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle as phase1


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
        with self.assertRaisesRegex(ValueError, "unexpected paths"):
            phase1.audit_rows(self.encode(rows[:-1]))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            phase1.audit_rows(self.encode([*rows, rows[0]]))

    def test_header_and_body_sections_are_rejected(self):
        for section in ("request", "response"):
            for field in ("headers", "body"):
                with self.subTest(section=section, field=field):
                    rows = self.fixtures()
                    rows[0]["transaction"][section][field] = {}
                    with self.assertRaisesRegex(ValueError, "unexpected or ambiguous"):
                        phase1.audit_rows(self.encode(rows))


if __name__ == "__main__":
    unittest.main()
