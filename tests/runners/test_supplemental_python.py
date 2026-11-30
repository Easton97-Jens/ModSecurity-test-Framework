"""Synthetic coverage for supplemental discovery and observed execution."""
import io
import os
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

from modsecurity_test_framework import supplemental_python as supplemental


class SupplementalPythonTest(unittest.TestCase):
    def module(self, body):
        name = "supplemental_synthetic_" + self._testMethodName
        module = types.ModuleType(name)
        sys.modules[name] = module
        self.addCleanup(sys.modules.pop, name, None)
        exec("import unittest\n" + body, module.__dict__)
        return module

    def run_module(self, module):
        return supplemental.run_module(module, stream=io.StringIO())

    def test_unittest_methods_and_free_functions_keep_distinct_ids(self):
        module = self.module("""
class Ordinary(unittest.TestCase):
    def test_one(self):
        self.assertEqual(2 + 2, 4)
def test_two():
    assert 2 * 3 == 6
""")
        report = self.run_module(module)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["discovered_leaf_count"], 2)
        self.assertEqual(report["started_leaf_count"], 2)
        self.assertEqual({row["id"] for row in report["leaves"]}, {
            module.__name__ + ".Ordinary.test_one", module.__name__ + ".test_two",
        })

    def test_free_functions_receive_module_setup_and_teardown(self):
        module = self.module("""
events = []
def setUpModule():
    events.append("setup")
def test_function():
    assert events == ["setup"]
    events.append("test")
def tearDownModule():
    events.append("teardown")
""")
        self.assertEqual(self.run_module(module)["status"], "passed")
        self.assertEqual(module.events, ["setup", "test", "teardown"])

    def test_module_setup_error_accounts_for_unstarted_leaf(self):
        module = self.module("""
def setUpModule():
    raise RuntimeError("synthetic setup failure")
def test_function():
    raise AssertionError("method must not start")
""")
        report = self.run_module(module)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["started_leaf_count"], 0)
        self.assertEqual(report["leaves"][0]["status"], "setup_not_run")
        self.assertEqual(report["fixture_errors"][0]["error_type"], "RuntimeError")

    def test_class_setup_error_accounts_for_unstarted_methods(self):
        module = self.module("""
class Broken(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raise RuntimeError("class setup failed")
    def test_function(self):
        raise AssertionError("method must not start")
""")
        report = self.run_module(module)
        self.assertEqual(report["started_leaf_count"], 0)
        self.assertEqual(report["leaves"][0]["status"], "setup_not_run")
        self.assertEqual(report["status"], "failed")

    def test_per_test_setup_error_does_not_claim_method_execution(self):
        module = self.module("""
class Broken(unittest.TestCase):
    def setUp(self):
        raise RuntimeError("per-test setup failed")
    def test_function(self):
        raise AssertionError("method must not start")
""")
        report = self.run_module(module)
        self.assertEqual(report["attempted_leaf_count"], 1)
        self.assertEqual(report["started_leaf_count"], 0)
        self.assertEqual(report["leaves"][0]["status"], "setup_error")
        self.assertFalse(report["leaves"][0]["method_started"])
        self.assertEqual(report["status"], "failed")

    def test_teardown_error_prevents_module_pass(self):
        module = self.module("""
def test_function():
    pass
def tearDownModule():
    raise RuntimeError("synthetic teardown failure")
""")
        report = self.run_module(module)
        self.assertEqual(report["leaves"][0]["status"], "passed")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(len(report["fixture_errors"]), 1)

    def test_empty_module_and_fixture_function_fail_discovery(self):
        for body in (
            "value = 1",
            "def test_function(tmp_path):\n    pass",
            "pytestmark = ['fixture']\ndef test_function():\n    pass",
        ):
            with self.subTest(body=body):
                report = self.run_module(self.module(body))
                self.assertEqual(report["status"], "discovery_error")
                self.assertEqual(report["started_leaf_count"], 0)

    def test_duplicate_hook_ids_prevent_execution(self):
        module = self.module("""
class Ordinary(unittest.TestCase):
    def test_function(self):
        raise AssertionError("must not execute")
def load_tests(loader, tests, pattern):
    return unittest.TestSuite([Ordinary("test_function"), Ordinary("test_function")])
""")
        report = self.run_module(module)
        self.assertEqual(report["status"], "discovery_error")
        self.assertIn("duplicate", report["message"])

    def test_skip_and_expected_failure_are_nonpassing(self):
        for decorator, body, status in (
            ('unittest.skip("missing fixture")', "pass", "skipped"),
            ("unittest.expectedFailure", "self.fail('known gap')", "expected_failure"),
        ):
            with self.subTest(status=status):
                module = self.module(
                    "class Ordinary(unittest.TestCase):\n"
                    "    @" + decorator + "\n"
                    "    def test_function(self):\n"
                    "        " + body + "\n"
                )
                report = self.run_module(module)
                self.assertEqual(report["status"], "failed")
                self.assertEqual(report["leaves"][0]["status"], status)

    def test_subtest_failure_and_skip_remain_nonpassing(self):
        for action, expected in (("self.fail('failure')", "failed"),
                                 ("self.skipTest('missing fixture')", "skipped")):
            with self.subTest(expected=expected):
                module = self.module(
                    "class Ordinary(unittest.TestCase):\n"
                    "    def test_function(self):\n"
                    "        with self.subTest(case='first'):\n"
                    "            pass\n"
                    "        with self.subTest(case='second'):\n"
                    "            " + action + "\n"
                )
                report = self.run_module(module)
                self.assertEqual(report["status"], "failed")
                self.assertEqual(report["leaves"][0]["status"], expected)
                self.assertEqual(len(report["leaves"][0]["subtests"]), 2)

    def test_custom_load_tests_hook_is_preserved(self):
        module = self.module("""
class Ordinary(unittest.TestCase):
    def test_selected(self):
        pass
    def test_unselected(self):
        raise AssertionError("hook excludes this case")
def load_tests(loader, tests, pattern):
    return unittest.TestSuite([Ordinary("test_selected")])
""")
        report = self.run_module(module)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["discovered_leaf_count"], 1)

    def test_import_failure_sentinel_is_discovery_error(self):
        module = self.module("""
def load_tests(loader, tests, pattern):
    return loader.loadTestsFromName("supplemental_missing_module")
""")
        report = self.run_module(module)
        self.assertEqual(report["status"], "discovery_error")
        self.assertEqual(report["started_leaf_count"], 0)

    def test_invalid_source_paths_are_rejected_before_import(self):
        for source in ("../test_escape.py", "/tests/test_escape.py",
                       "modsecurity_test_framework/test_escape.py", "tests/test_escape.txt"):
            with self.subTest(source=source), self.assertRaises(supplemental.DiscoveryError):
                supplemental.load_selected_module(source, Path("/unavailable"))

    def test_connector_modules_keep_guarded_runner_and_explicit_opt_in(self):
        with mock.patch.object(Path, "resolve", lambda path, strict=False: path), \
                mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "0"}), \
                mock.patch.object(supplemental.importlib.util, "find_spec") as find:
            with self.assertRaisesRegex(supplemental.DiscoveryError, "canonical guarded runner"):
                supplemental.load_selected_module(
                    "connector_suite/modsecurity_connector_tests/test_other.py", Path("/framework"))
            with self.assertRaisesRegex(supplemental.DiscoveryError, "ON_DEMAND_TESTS=1"):
                supplemental.load_selected_module(
                    sorted(supplemental.SUPPLEMENTAL_CONNECTOR_SOURCES)[0], Path("/framework"))
            find.assert_not_called()

    def test_equivalent_duplicate_module_paths_fail_before_import(self):
        with mock.patch("sys.stderr", io.StringIO()), \
                mock.patch.object(supplemental, "load_selected_module") as load:
            with self.assertRaises(SystemExit) as error:
                supplemental.main(["--module", "tests/test_one.py",
                                   "--module", "./tests/test_one.py"])
            self.assertEqual(error.exception.code, 2)
            load.assert_not_called()

    def test_async_methods_execute_assertions_after_await(self):
        for assertion, expected in (("self.assertEqual(2 + 2, 4)", "passed"),
                                    ("self.fail('failure after await')", "failed")):
            with self.subTest(expected=expected):
                module = self.module(
                    "import asyncio\n"
                    "events = []\n"
                    "class AsyncCase(unittest.IsolatedAsyncioTestCase):\n"
                    "    async def test_function(self):\n"
                    "        await asyncio.sleep(0)\n"
                    "        events.append('after-await')\n"
                    "        " + assertion + "\n"
                )
                report = self.run_module(module)
                self.assertEqual(module.events, ["after-await"])
                self.assertEqual(report["status"], expected)
                self.assertEqual(report["started_leaf_count"], 1)
                self.assertTrue(report["leaves"][0]["method_started"])
                self.assertEqual(report["leaves"][0]["status"], expected)


if __name__ == "__main__":
    unittest.main()
