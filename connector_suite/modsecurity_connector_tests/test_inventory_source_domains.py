"""Schema-4 ownership checks remain executable without a product checkout."""
import hashlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from modsecurity_connector_ci.lib import active_test_inventory as inventory


class InventorySourceDomainsTests(unittest.TestCase):
    def migration_integration(self):
        target = ("modsecurity_test_framework.selftests.connector_adapter.test_connector_integration."
                  "CleanRecordedCombination.test_actual_recorded_framework_pin_runs_parent_common_execution")
        slug = target.split(".")[-1].removeprefix("test_").replace("_", "-")
        return {"id": "offline.migration." + slug + "." + hashlib.sha256(target.encode()).hexdigest()[:8],
                "groups": ["migration", "migration-integration"],
                "selector": {"kind": "python", "target": target}, "expected_subtests": 0}

    def test_process_fixture_requires_its_exact_reviewed_selector_identity(self):
        entry = self.migration_integration()
        inventory._validate_offline_exceptions([entry])
        self.assertFalse(inventory._offline_execution(entry))
        entry["id"] += "-foreign"
        with self.assertRaises(inventory.InventoryError):
            inventory._validate_offline_exceptions([entry])

    def test_integration_group_cannot_reclassify_an_original_offline_case(self):
        entry = self.migration_integration()
        entry["id"] = "offline.original-contract"
        with self.assertRaises(inventory.InventoryError):
            inventory._validate_offline_exceptions([entry])
        entry["groups"] = ["offline-unit"]
        inventory._validate_offline_exceptions([entry])
        self.assertTrue(inventory._offline_execution(entry))

    def test_unreviewed_module_cannot_enable_process_fixtures(self):
        entry = self.migration_integration()
        target = "modsecurity_connector_tests.unreviewed.Example.test_one"
        entry["selector"]["target"] = target
        entry["id"] = "offline.migration.one." + hashlib.sha256(target.encode()).hexdigest()[:8]
        with self.assertRaises(inventory.InventoryError):
            inventory._validate_offline_exceptions([entry])

    def fixture(self, root):
        test = root / "tests/sample.py"
        test.parent.mkdir()
        test.write_text("class Sample:\n    def test_one(self):\n        pass\n")
        product = root / "product.txt"
        product.write_text("version-one\n")
        value = {
            "schema_version": 4,
            "executions": [{"id": "sample.one", "groups": ["sample"],
                            "sources": ["tests/sample.py", "product.txt"],
                            "selector": {"kind": "python", "target": "tests.sample.Sample.test_one"},
                            "cases": [{"id": "sample.one.case", "requirement": "one product scenario",
                                       "profiles": ["sample"]}]}],
            "offline_unit_exceptions": [],
            "source_bindings": [{"path": "tests/sample.py", "sha256": hashlib.sha256(test.read_bytes()).hexdigest()}],
            "connector_source_paths": ["product.txt"],
        }
        target = root / inventory.INVENTORY_PATH
        target.parent.mkdir(parents=True)
        target.write_text(json.dumps(value))
        return value, target, test, product

    def test_new_product_revision_gets_its_own_admitted_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, _, _, product = self.fixture(root)
            first = inventory.load_inventory(root)
            product.write_text("version-two\n")
            second = inventory.load_inventory(root)
            self.assertEqual(first.digest, second.digest)
            self.assertNotEqual(first.executions[0]["sources"]["product.txt"],
                                second.executions[0]["sources"]["product.txt"])
            self.assertEqual(first.case_ids, second.case_ids)

    def test_product_change_after_admission_fails_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, _, _, product = self.fixture(root)
            admitted = inventory.load_inventory(root)
            product.write_text("changed after admission\n")
            with self.assertRaisesRegex(inventory.InventoryError, "digest mismatch before execution"):
                inventory._recheck_bindings(admitted)

    def test_changed_framework_test_still_requires_reviewed_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, _, test, _ = self.fixture(root)
            test.write_text(test.read_text() + "# unexpected collector edit\n")
            with self.assertRaisesRegex(inventory.InventoryError, "reviewed source digest mismatch"):
                inventory.load_inventory(root)

    def test_source_cannot_claim_both_product_and_framework_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value, target, _, _ = self.fixture(root)
            value["connector_source_paths"].append("tests/sample.py")
            target.write_text(json.dumps(value))
            with self.assertRaisesRegex(inventory.InventoryError, "ownership must be unique"):
                inventory.load_inventory(root)


    def test_framework_native_exact_module_binding_is_admitted_and_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value, target, test, _ = self.fixture(root)
            native = "modules/ModSecurity-test-Framework/connector_suite/modsecurity_connector_tests/sample.py"
            physical = root / native
            physical.parent.mkdir(parents=True)
            physical.write_bytes(test.read_bytes())
            value["executions"][0]["selector"]["target"] = "modsecurity_connector_tests.sample.Sample.test_one"
            value["executions"][0]["sources"][0] = native
            value["source_bindings"][0]["path"] = native
            target.write_text(json.dumps(value))
            admitted = inventory.load_inventory(root)
            self.assertIn(native, admitted.executions[0]["sources"])
            physical.write_text("class Sample: pass\n")
            value["source_bindings"][0]["sha256"] = hashlib.sha256(physical.read_bytes()).hexdigest()
            target.write_text(json.dumps(value))
            with self.assertRaisesRegex(inventory.InventoryError, "source-defined test method"):
                inventory.load_inventory(root)

    def test_framework_native_wrong_module_binding_is_rejected(self):
        target = "modsecurity_connector_tests.sample.Sample.test_one"
        wrong = "modules/ModSecurity-test-Framework/connector_suite/modsecurity_connector_tests/other.py"
        with self.assertRaisesRegex(inventory.InventoryError, "exactly one exact"):
            inventory._validate_python_selector({"kind": "python", "target": target}, {wrong: "0" * 64})

    def test_framework_native_and_historical_double_binding_is_rejected(self):
        target = "modsecurity_connector_tests.sample.Sample.test_one"
        native = "modules/ModSecurity-test-Framework/connector_suite/modsecurity_connector_tests/sample.py"
        sources = {"tests/sample.py": "0" * 64, native: "0" * 64}
        with self.assertRaisesRegex(inventory.InventoryError, "exactly one exact"):
            inventory._validate_python_selector({"kind": "python", "target": target}, sources)
        with self.assertRaisesRegex(inventory.InventoryError, "exactly one exact"):
            inventory._python_test_definition({"kind": "python", "target": target},
                                               {name: b"class Sample: pass" for name in sources}, {})


class NativeSourceProfileAdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.root, self.output = self.workspace / "product", self.workspace / "output"
        self.root.mkdir(mode=0o700)
        self.output.mkdir(mode=0o700)
        self.value, self.target, source, self.product = InventorySourceDomainsTests.fixture(self, self.root)
        source.write_text("class Sample:\n    def test_one(self):\n        pass\n"
                          "    def test_two(self):\n        pass\n")
        self.value["source_bindings"][0]["sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
        self.value["schema_version"] = 5
        self.value["connector_source_paths"] += sorted(inventory.NATIVE_CPP_RETIRED_SOURCES)
        self.value["executions"][0]["sources"] = [0, 1]
        offline = copy.deepcopy(self.value["executions"][0])
        offline.update(id="offline.native.fixture", groups=["offline-unit"], expected_subtests=0,
                       sources=[0, 2, 3, 4])
        offline["selector"]["target"] = "tests.sample.Sample.test_two"
        offline["cases"][0]["id"] = "offline.native.fixture.case"
        self.value["offline_unit_exceptions"] = [offline]
        self.target.write_text(json.dumps(self.value))

    def load(self, path=None):
        return inventory.load_inventory(self.root, path, source_profile="native-cpp", output_root=self.output)

    def environment(self):
        return patch.dict(os.environ, {"RUNNER_TEMP": str(self.output)})

    def test_default_is_unchanged_and_native_projection_is_reusable(self):
        with self.assertRaisesRegex(inventory.InventoryError, "existing non-symlink"):
            inventory.load_inventory(self.root)
        with self.environment():
            admitted = self.load()
            self.assertEqual(admitted.source_profile, "native-cpp")
            self.assertTrue(admitted.path.is_relative_to(self.output))
            self.assertFalse(admitted.path.stat().st_mode & 0o077)
            self.assertEqual(admitted.core_case_ids, ("sample.one.case",))
            self.assertEqual(admitted.offline_case_ids, ("offline.native.fixture.case",))
            self.assertEqual(admitted.digest, self.load(admitted.path).digest)
            inventory._recheck_bindings(admitted)

    def test_unrelated_missing_or_symlinked_source_still_rejects_before_projection_write(self):
        for label in ("missing", "symlink"):
            with self.subTest(label=label), self.environment():
                self.product.unlink()
                if label == "symlink":
                    self.product.symlink_to(self.root / "tests/sample.py")
                with self.assertRaisesRegex(inventory.InventoryError, "existing non-symlink"):
                    self.load()
                self.assertEqual(list(self.output.iterdir()), [])
                self.product.unlink(missing_ok=True)
                self.product.write_text("version-one\n")

    def test_source_change_after_admission_is_still_rejected(self):
        with self.environment():
            admitted = self.load()
            self.product.write_text("changed after native admission\n")
            with self.assertRaisesRegex(inventory.InventoryError, "digest mismatch before execution"):
                inventory._recheck_bindings(admitted)

    def test_canonical_inventory_change_invalidates_the_projection(self):
        with self.environment():
            admitted = self.load()
            self.target.write_bytes(self.target.read_bytes() + b"\n")
            with self.assertRaisesRegex(inventory.InventoryError, "canonical inventory changed"):
                inventory._recheck_bindings(admitted)

    def test_forged_projection_cannot_change_a_case_or_a_source_digest(self):
        with self.environment():
            admitted = self.load()
            original = json.loads(admitted.path.read_text())
            for label in ("case", "sha256", "selector"):
                with self.subTest(label=label):
                    forged = copy.deepcopy(original)
                    if label == "case":
                        forged["executions"][0]["cases"][0]["requirement"] = "unreviewed"
                    elif label == "sha256":
                        forged["source_bindings"][0]["sha256"] = "a" * 64
                    else:
                        forged["executions"][0]["selector"]["target"] = "tests.sample.Sample.test_two"
                    admitted.path.write_text(json.dumps(forged))
                    with patch.object(inventory, "read_source") as read:
                        with self.assertRaisesRegex(inventory.InventoryError, "exact canonical source projection"):
                            self.load(admitted.path)
                        read.assert_not_called()

    def test_symlinked_projection_is_rejected(self):
        with self.environment():
            admitted = self.load()
            admitted.path.unlink()
            admitted.path.symlink_to(self.target)
            with self.assertRaisesRegex(inventory.InventoryError, "input authority"):
                self.load(admitted.path)

    def test_only_the_proved_profile_can_execute_an_external_inventory(self):
        with self.environment():
            admitted = self.load()
            with (patch.object(inventory, "execute_selected", return_value={}) as execute,
                  redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                status = inventory.main(["--inventory", str(admitted.path),
                                         "--output-root", str(self.output)], root=self.root)
                self.assertEqual(status, 2)
                execute.assert_not_called()
                status = inventory.main(["--source-profile", "native-cpp", "--inventory", str(admitted.path),
                                         "--output-root", str(self.output)], root=self.root)
                self.assertEqual(status, 0)
                self.assertEqual(execute.call_args.args[0].source_profile, "native-cpp")

    def test_cli_and_environment_select_the_same_closed_profile(self):
        with self.environment(), patch.object(inventory, "_real_checkout", return_value=True):
            with patch.dict(os.environ, {inventory.SOURCE_PROFILE_ENV: "native-cpp"}):
                self.assertEqual(inventory._selected_source_profile(self.root), "native-cpp")
            with patch.dict(os.environ, {inventory.SOURCE_PROFILE_ENV: "unreviewed"}):
                with self.assertRaisesRegex(inventory.InventoryError, "unknown.*source profile"):
                    inventory._selected_source_profile(self.root)


def load_tests(loader, standard_tests, pattern):
    if os.environ.get("ON_DEMAND_TESTS") == "1":
        return standard_tests
    return unittest.TestSuite()
