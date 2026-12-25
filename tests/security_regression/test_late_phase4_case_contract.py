"""Cases that need a late Phase 4 decision must outgrow the response hold."""

from __future__ import annotations

import copy
import importlib
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
RUNNERS = ROOT / "tests" / "runners"
CASES = ROOT / "tests" / "cases" / "connector-specific"
# Connectors hold up to this many response bytes until Phase 4 has decided.
RESPONSE_HOLD_BYTES = 64 * 1024
LATE_CASES = (
    "apache/apache_phase4_deny_after_commit_abort.yaml",
    "apache/apache_phase4_deny_after_commit_log_only.yaml",
    "nginx/nginx_phase4_deny_after_commit_abort.yaml",
    "nginx/nginx_phase4_deny_after_commit_log_only.yaml",
    "nginx/nginx_phase4_safe_log_only.yaml",
    "nginx/nginx_phase4_strict_connection_abort.yaml",
)

if str(RUNNERS) not in sys.path:
    sys.path.insert(0, str(RUNNERS))

runner_core = importlib.import_module("runner_core")


class LatePhase4CaseContractTests(unittest.TestCase):
    def test_late_cases_send_more_than_the_hold_before_the_marker(self) -> None:
        for relative in LATE_CASES:
            with self.subTest(case=relative):
                case = runner_core.load_case(CASES / relative)
                body = runner_core.response_body(case)
                marker = str(case["response"]["body"])
                self.assertTrue(body.endswith(marker))
                self.assertGreater(len(body) - len(marker), RESPONSE_HOLD_BYTES)
                self.assertEqual(set(body[: -len(marker)]), {"x"})

    def test_body_is_unchanged_without_padding(self) -> None:
        case = copy.deepcopy(runner_core.load_case(CASES / LATE_CASES[0]))
        del case["response"]["padding_bytes"]
        runner_core.validate_case(case)
        self.assertEqual(runner_core.response_body(case), case["response"]["body"])

    def test_padding_outside_the_reviewed_range_is_rejected(self) -> None:
        case = copy.deepcopy(runner_core.load_case(CASES / LATE_CASES[0]))
        for value in (0, runner_core.MAX_RESPONSE_PADDING_BYTES):
            case["response"]["padding_bytes"] = value
            runner_core.validate_case(case)
        for value in (-1, runner_core.MAX_RESPONSE_PADDING_BYTES + 1, True, "67584", 1.5, None):
            with self.subTest(value=value):
                case["response"]["padding_bytes"] = value
                with self.assertRaisesRegex(ValueError, "padding_bytes"):
                    runner_core.validate_case(case)


if __name__ == "__main__":
    unittest.main()
