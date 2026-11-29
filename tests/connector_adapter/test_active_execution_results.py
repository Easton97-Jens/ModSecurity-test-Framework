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

    def test_discovery_exception_retains_unstarted_receipt_and_diagnostics(self):
        target = "missing_fixture.ControlTests.test_method"
        for error in (FileNotFoundError("missing dependency fixture"),
                      ImportError("dependency import failed")):
            with self.subTest(error=type(error).__name__):
                output, diagnostic = io.StringIO(), io.StringIO()
                with (patch.object(unittest.TestLoader, "loadTestsFromName", side_effect=error),
                      redirect_stdout(output), redirect_stderr(diagnostic)):
                    status = active.python_child(target)
                self.assertEqual(status, 1)
                self.assertEqual(active._python_record(output.getvalue()),
                                 {"discovered_ids": [], "started_ids": [], "method_started": False,
                                  "tests_run": 0, "subcases": 0, "skips": 0, "expected_failures": 0})
                self.assertIn(type(error).__name__ + ": " + str(error), diagnostic.getvalue())
                self.assertIn("Traceback", diagnostic.getvalue())
        for signal in (SystemExit(29), KeyboardInterrupt()):
            with self.subTest(signal=type(signal).__name__):
                output = io.StringIO()
                with (patch.object(unittest.TestLoader, "loadTestsFromName", side_effect=signal),
                      redirect_stdout(output), redirect_stderr(io.StringIO()),
                      self.assertRaises(type(signal)) as raised):
                    active.python_child(target)
                self.assertIs(raised.exception, signal)
                self.assertNotIn("ACTIVE_TEST_RESULT=", output.getvalue())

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

    def test_go_build_failure_before_test_start_has_setup_status(self):
        build_failure = {"ImportPath": "example/dependency", "Action": "build-fail"}
        failed_package = {"Package": "example/control", "Action": "fail",
                          "FailedBuild": "example/dependency"}
        test_start = {"Package": "example/control", "Action": "run", "Test": "TestControl"}
        test_failure = dict(test_start, Action="fail")
        fixtures = (
            ("build-failure", [build_failure, failed_package], 1, "setup_failed"),
            ("package-failure", [failed_package], 2, "setup_failed"),
            ("test-failure", [test_start, test_failure], 1, "failed"),
            ("build-failure-after-test-start", [test_start, build_failure, failed_package], 1, "failed"),
            ("malformed-output", [build_failure, "{invalid json"], 1, "failed"),
            ("unstructured-output", ["compiler failed before JSON output"], 1, "failed"),
            ("invalid-import", [dict(build_failure, ImportPath=[])], 1, "failed"),
            ("blocked-exit", [build_failure, failed_package], 77, "blocked"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            execution = {"id": "go.control", "groups": ["unit"],
                         "cases": [{"id": "go.control.case"}],
                         "selector": {"kind": "go", "module": "connectors/envoy/ext_proc",
                                      "package": ".", "test": "TestControl"}}
            inventory = active.Inventory(root, "synthetic", (execution,), ("go.control.case",))
            for name, events, returncode, expected_status in fixtures:
                with self.subTest(fixture=name):
                    output = root / name
                    output.mkdir()
                    text = "\n".join(json.dumps(event) if isinstance(event, dict) else event
                                     for event in events) + "\n"

                    def child_result(_command, _directory, _environment, stream, **_options):
                        stream.write(text)
                        return returncode

                    with (patch.object(active, "_recheck_bindings"),
                          patch.object(active, "_write_go_overlay", return_value=None),
                          patch.object(active, "_run_child", side_effect=child_result),
                          redirect_stdout(io.StringIO()),
                          self.assertRaises(active.ExecutionFailure) as failure):
                        active.run_execution(inventory, execution, output, False, True)
                    receipt = failure.exception.result
                    self.assertEqual(receipt["status"], expected_status)
                    self.assertEqual(receipt["exit_code"], returncode)
                    self.assertEqual(receipt["case_ids"], ["go.control.case"])
                    self.assertEqual((output / receipt["log"]).read_text(), text)
                    if expected_status == "setup_failed":
                        self.assertEqual(receipt["observed"]["leaf_tests"], [])
                        self.assertEqual(receipt["observed"]["setup_failed_import_paths"],
                                         ["example/dependency"])
                    else:
                        self.assertEqual(receipt["observed"], {})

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
