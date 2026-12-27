"""The aggregate cannot accept a partial set or a missing execution result."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LIFECYCLE = "connector_suite/modsecurity_connector_ci/runtime/lifecycle"
GATE = "connector_suite/modsecurity_connector_ci/checks/evidence/check-six-connector-core-completion.py"
FRAMEWORK = Path(__file__).resolve().parents[2]
CONNECTORS = ("apache", "nginx", "haproxy", "envoy", "traefik", "lighttpd")

RUNNER = r"""
set -eu
host=$1
printf '%s\n' "$host" >> "$FIXTURE_LOG"
case "$host:$NO_CRS_SELECTION_PROFILE" in
    apache:apache_h1_v1|nginx:full_catalog|haproxy:full_catalog|envoy:full_catalog|traefik:full_catalog|lighttpd:full_catalog) ;;
    *) exit 2 ;;
esac
[ "$NGINX_DOWNSTREAM_PROTOCOL:$NGINX_PROTOCOL_PROFILE" = http1:h1 ]
if [ "$host" = nginx ]; then
    case "${FIXTURE_OUTCOME:-pass}" in
        missing) exit 0 ;;
        blocked) exit 77 ;;
        unexecuted) status=NOT_EXECUTED ;;
        *) status=PASS ;;
    esac
else
    status=PASS
fi
parent=$EVIDENCE_ROOT/$host/$NO_CRS_RUN_ID
mkdir -p "$parent"
printf '{"status":"%s"}\n' "$status" > "$parent/result.json"
"""
CATALOG = """
import os, sys
from pathlib import Path
Path(os.environ["FIXTURE_VALIDATIONS"]).open("a").write(sys.argv[1] + "\\n")
if sys.argv[1] == "validate":
    assert sys.argv[sys.argv.index("--check") + 1] == "all"
    assert sys.argv[sys.argv.index("--run-id") + 1] == "unit-case"
    if os.environ.get("FIXTURE_OUTCOME") == "skipped_selected":
        sys.exit(1)
"""
CORE = """
import os, sys
from pathlib import Path
assert sys.argv[sys.argv.index("--run-id") + 1] == "unit-case"
Path(os.environ["FIXTURE_VALIDATIONS"]).open("a").write("core\\n")
if os.environ.get("FIXTURE_OUTCOME") == "incomplete_core":
    sys.exit(1)
"""


class FullLifecycleAggregateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.framework = self.root / "framework"
        fixtures = {
            f"{LIFECYCLE}/run-no-crs-baseline.sh": RUNNER,
            "ci/checks/catalog/no_crs_baseline.py": CATALOG,
            GATE: CORE,
        }
        for relative, content in fixtures.items():
            path = self.framework / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.log = self.root / "started"
        self.checks = self.root / "validations"
        self.evidence = self.root / "evidence"

    def run_aggregate(self, *, selection=CONNECTORS, outcome="pass"):
        env = {
            "PATH": os.defpath,
            "PYTHON": sys.executable,
            "TEST_ROOT": str(self.framework),
            "CONNECTOR_ROOT": str(self.root),
            "EVIDENCE_ROOT": str(self.evidence),
            "NO_CRS_RUN_ID": "unit-case",
            "NO_CRS_CONNECTORS": " ".join(selection),
            "NO_CRS_SELECTION_PROFILE": "traefik_mrc1_h1_off_v1",
            "NGINX_DOWNSTREAM_PROTOCOL": "h3",
            "FIXTURE_LOG": str(self.log),
            "FIXTURE_VALIDATIONS": str(self.checks),
            "FIXTURE_OUTCOME": outcome,
        }
        return subprocess.run(
            ["sh", str(FRAMEWORK / LIFECYCLE / "run-full-lifecycle-all-connectors.sh")],
            env=env, capture_output=True, text=True, timeout=20, check=False,
        )

    def assert_all_started(self):
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines(), list(CONNECTORS))

    def test_exact_six_with_final_evidence_calls_both_validators(self):
        result = self.run_aggregate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_all_started()
        self.assertEqual(self.checks.read_text(encoding="utf-8").splitlines(), ["validate", "core", "summarize"])

    def test_partial_selection_is_rejected_before_provisioning(self):
        result = self.run_aggregate(selection=CONNECTORS[:-1])
        self.assertEqual(result.returncode, 2)
        self.assertIn("required connector omitted", result.stderr)
        self.assertFalse(self.log.exists())

    def test_duplicate_selection_is_rejected_before_provisioning(self):
        result = self.run_aggregate(selection=CONNECTORS + ("nginx",))
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate connector", result.stderr)
        self.assertFalse(self.log.exists())

    def test_missing_result_from_successful_child_fails_and_keeps_other_hosts(self):
        result = self.run_aggregate(outcome="missing")
        self.assertEqual(result.returncode, 1)
        self.assertIn("nginx completed without a finalized PASS record", result.stderr)
        self.assert_all_started()

    def test_unexecuted_result_is_not_a_pass(self):
        result = self.run_aggregate(outcome="unexecuted")
        self.assertEqual(result.returncode, 1)
        self.assertIn("nginx completed without a finalized PASS record", result.stderr)
        self.assert_all_started()

    def test_blocked_host_is_preserved_and_other_hosts_still_run(self):
        result = self.run_aggregate(outcome="blocked")
        self.assertEqual(result.returncode, 77)
        self.assert_all_started()

    def test_selected_case_validation_failure_is_not_green(self):
        result = self.run_aggregate(outcome="skipped_selected")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.checks.read_text(encoding="utf-8").splitlines(), ["validate"])

    def test_core_evidence_validation_failure_is_not_green(self):
        result = self.run_aggregate(outcome="incomplete_core")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.checks.read_text(encoding="utf-8").splitlines(), ["validate", "core"])

    def test_reused_run_id_cannot_start_new_hosts(self):
        summary = self.evidence / "summary" / "unit-case"
        summary.mkdir(parents=True)
        existing = summary / "full-lifecycle-run.jsonl"
        existing.write_text("retained\n", encoding="utf-8")
        result = self.run_aggregate()
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.log.exists())
        self.assertEqual(existing.read_text(encoding="utf-8"), "retained\n")
