"""Check selected execution receipts with synthetic fixtures."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_connector_ci.lib import active_test_inventory as active


class ActiveExecutionResultTests(unittest.TestCase):
    def run_python_fixture(self, case):
        target = case.id()
        output = io.StringIO()
        with (patch.object(unittest.TestLoader, "loadTestsFromName",
                           return_value=unittest.TestSuite([case])),
              redirect_stdout(output), redirect_stderr(io.StringIO())):
            status = active.python_child(target)
        return status, active._python_record(output.getvalue())

    def test_setup_failure_is_distinguishable_from_method_failure(self):
        class SetupFailure(unittest.TestCase):
            def setUp(self):
                raise RuntimeError("missing synthetic fixture")

            def test_method(self):
                self.fail("method must not run")

        class MethodFailure(unittest.TestCase):
            def test_method(self):
                self.fail("method did run")

        for fixture, started in ((SetupFailure, False), (MethodFailure, True)):
            with self.subTest(fixture=fixture.__name__):
                case = fixture("test_method")
                status, observed = self.run_python_fixture(case)
                self.assertEqual(status, 1)
                self.assertEqual(observed["discovered_ids"], [case.id()])
                self.assertEqual(observed["started_ids"], [case.id()])
                self.assertEqual(observed["method_started"], started)

    def test_missing_subcase_and_skip_reject_required_case(self):
        class TwoCases(unittest.TestCase):
            def test_method(self):
                for number in (1, 2):
                    with self.subTest(number=number):
                        self.assertGreater(number, 0)

        case = TwoCases("test_method")
        status, observed = self.run_python_fixture(case)
        self.assertEqual(status, 0)
        execution = {"selector": {"target": case.id()}, "cases": [{}, {}]}
        active._validate_python_result(execution, observed, True)
        with self.assertRaisesRegex(active.InventoryError, "subcases"):
            active._validate_python_result(execution, dict(observed, subcases=1), True)
        with self.assertRaisesRegex(active.InventoryError, "skipped"):
            active._validate_python_result(execution, dict(observed, skips=1), True)

    def test_go_requires_unique_terminal_events_for_selected_leaves(self):
        execution = {"selector": {"test": "TestControl"}, "cases": [{}]}
        started = {"Package": "example/control", "Test": "TestControl", "Action": "run"}
        passed = dict(started, Action="pass")

        def output(*events):
            return "\n".join(json.dumps(event) for event in events)

        self.assertEqual(active._go_result(execution, output(started, passed), True)["leaf_tests"],
                         [{"package": "example/control", "test": "TestControl"}])
        for events in ((started,), (started, started, passed), (started, passed, passed)):
            with self.subTest(events=events), self.assertRaisesRegex(active.InventoryError, "terminal result"):
                active._go_result(execution, output(*events), True)

    def test_keep_going_records_failed_attempt_and_following_success(self):
        first, second = ({"id": identifier, "groups": ["unit"], "cases": [{"id": identifier}],
                          "selector": {"kind": "python"}}
                         for identifier in ("control.setup", "control.success"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            root.mkdir()
            out = Path(directory) / "out"
            out.mkdir()
            inventory = active.Inventory(root, "synthetic", (first, second),
                                         ("control.setup", "control.success"))
            failure = {"execution_id": first["id"], "status": "setup_failed"}
            success = {"execution_id": second["id"], "status": "passed"}
            with (patch.object(active, "run_execution",
                               side_effect=[active.ExecutionFailure("missing fixture", failure), success]),
                  self.assertRaisesRegex(active.InventoryError, "1 selected executions did not pass")):
                active.execute_selected(inventory, (first, second), out, keep_going=True)
            summary = json.loads(next(out.glob("*/summary.json")).read_text(encoding="utf-8"))
            self.assertEqual(summary["results"], [failure, success])
            self.assertEqual(summary["unrecorded_execution_ids"], [])
