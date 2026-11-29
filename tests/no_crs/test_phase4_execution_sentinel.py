"""Metadata-only contracts for the Phase-4 execution control and evidence gaps."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

from tests.no_crs import test_no_crs_baseline


ROOT = Path(__file__).resolve().parents[2]


class Phase4ExecutionSentinelTest(unittest.TestCase):
    def test_baseline_has_one_body_only_non_disruptive_execution_rule(self) -> None:
        rules = (ROOT / "tests/rules/no-crs-baseline.conf").read_text(encoding="utf-8")
        rule = re.findall(
            r'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" \\\n'
            r'    "([^"]+)"',
            rules,
        )
        self.assertEqual(
            rule,
            ["id:1100399,phase:4,pass,log,t:none,msg:'no-crs phase-4 execution sentinel'"],
        )
        self.assertEqual(rules.count("id:1100399,"), 1)
        self.assertIn("SecResponseBodyAccess On", rules)
        self.assertIn("SecResponseBodyMimeType text/plain text/html application/json", rules)

    def test_missing_host_event_cannot_pass_the_canonical_first_byte_validator(self) -> None:
        contract = test_no_crs_baseline.SeparatedNginxFirstByteTest()
        for case_id in contract.IDS:
            with self.subTest(case_id=case_id):
                raw, events = contract.fixture(case_id)
                self.assertEqual(contract.normalize(raw, events)["status"], "PASS")
                record = contract.normalize(raw, [])
                self.assertEqual(record["status"], "FAIL")
                self.assertTrue(record["reason"])

    def test_incomplete_client_capture_cannot_pass_the_canonical_first_byte_validator(self) -> None:
        contract = test_no_crs_baseline.SeparatedNginxFirstByteTest()
        for case_id in contract.IDS:
            for field in ("client_first_byte_received", "first_byte_before_response_end",
                          "first_chunk_size", "upstream_eos_sent_at_first_byte"):
                with self.subTest(case_id=case_id, missing=field):
                    raw, events = contract.fixture(case_id)
                    events[0].pop(field)
                    record = contract.normalize(raw, events)
                    self.assertEqual(record["status"], "FAIL")
                    self.assertTrue(record["reason"])


if __name__ == "__main__":
    unittest.main()
