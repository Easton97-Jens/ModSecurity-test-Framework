"""Framework-only on-demand maintenance regressions; never read a product tree."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import test_root

spec = importlib.util.spec_from_file_location(
    "inventory_bindings_maintenance",
    test_root()
    / "connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py",
)
maintenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maintenance)
RUST_INVENTORY = "connector_suite/config/testing/active-cases.rust-v1.json"


class InventoryBindingsMaintenanceTests(unittest.TestCase):
    def fixture(self, root):
        path = root / maintenance.INVENTORY
        path.parent.mkdir(parents=True)
        (root / "connector_suite/source-map.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "paths": {"tests/unit.py": "source.py"},
                    "connector_paths": {},
                }
            )
        )
        (root / "source.py").write_text("reviewed source\n")
        value = {
            "schema_version": 4,
            "executions": [
                {
                    "id": "fixture.check",
                    "groups": ["inventory"],
                    "sources": ["tests/unit.py", "connectors/model.c"],
                    "selector": {
                        "kind": "python",
                        "target": "modsecurity_connector_tests.unit.Tests.test_check",
                    },
                    "cases": [
                        {
                            "id": "fixture.check.case",
                            "requirement": "maintenance fixture",
                            "profiles": ["h1"],
                        }
                    ],
                }
            ],
            "offline_unit_exceptions": [],
            "source_bindings": [{"path": "tests/unit.py", "sha256": "0" * 64}],
            "connector_source_paths": ["connectors/model.c"],
        }
        path.write_text(json.dumps(value, indent=0) + "\n")
        return path, value

    def rust_fixture(self, root):
        path = root / RUST_INVENTORY
        path.parent.mkdir(parents=True, exist_ok=True)
        script = "ci/checks/security/check-workflow-fixture.sh"
        runtime_script = "ci/checks/security/run-active-runtime-path-policy.sh"
        supply_script = "connector_suite/modsecurity_connector_tests/test_install_ci_dependencies.py"
        (root / "connector_suite/source-map.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "paths": {
                        "tests/unit.py": "source.py",
                        script: "workflow.sh",
                        runtime_script: "runtime.sh",
                    },
                    "connector_paths": {},
                }
            )
        )
        (root / "source.py").write_text("reviewed source\n")
        (root / "workflow.sh").write_text("#!/bin/sh\nexit 0\n")
        # These are retained Framework inputs for metadata authorship only;
        # no selected controller, script or product source is executed here.
        source_map = json.loads((test_root() / maintenance.SOURCE_MAP).read_bytes())
        (root / "runtime.sh").write_bytes(
            (test_root() / source_map["paths"][runtime_script]).read_bytes()
        )
        (root / supply_script).parent.mkdir(parents=True, exist_ok=True)
        (root / supply_script).write_bytes((test_root() / supply_script).read_bytes())

        def row(identifier, selector, groups):
            return {
                "id": identifier,
                "groups": groups,
                "sources": [0, 1, 2, 3, 4],
                "selector": selector,
                "cases": [
                    {
                        "id": identifier + ".case",
                        "requirement": "closed Rust maintenance fixture",
                        "profiles": ["rust-common"],
                    }
                ],
            }

        core = [
            row(
                "common.header-" + scenario,
                {"kind": "rust-common", "scenario": scenario},
                ["common", "protocol"],
            )
            for scenario in ("valid-length", "duplicate-length")
        ]
        core.extend(
            row(
                "workflow-fixture." + token,
                {"kind": "native", "script": script, "args": [token]},
                ["workflow-fixtures"],
            )
            for token in ("insecure", "safe", "permission-unsafe", "permission-safe")
        )
        canonical = json.loads((test_root() / RUST_INVENTORY).read_bytes())
        core.extend(
            row(item["id"], copy.deepcopy(item["selector"]), list(item["groups"]))
            for item in canonical["executions"]
            if item["id"].startswith(("supply.", "runtime-path."))
        )
        overflow = row(
            "rust.common.header-overflow-length",
            {"kind": "rust-common", "scenario": "overflow-length"},
            ["rust-common-specialist"],
        )
        value = {
            "schema_version": 5,
            "executions": core,
            "offline_unit_exceptions": [overflow],
            "source_bindings": [
                {"path": "tests/unit.py", "sha256": "0" * 64},
                {"path": script, "sha256": "0" * 64},
                {"path": runtime_script, "sha256": "0" * 64},
                {
                    "path": "modules/ModSecurity-test-Framework/" + supply_script,
                    "sha256": "0" * 64,
                },
            ],
            "connector_source_paths": ["modsecurity-core/src/headers.rs"],
        }
        path.write_text(json.dumps(value) + "\n")
        return path, value

    def test_explicit_rust_authoring_refreshes_only_existing_digest_slots(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy, _ = self.fixture(root)
            path, value = self.rust_fixture(root)
            legacy_before, before = legacy.read_bytes(), path.read_bytes()
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    maintenance.main(["--inventory", RUST_INVENTORY, "--check"]), 1
                )
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(
                    maintenance.main(["--inventory", RUST_INVENTORY, "--apply"]), 0
                )
                updated = path.read_bytes()
                self.assertEqual(
                    maintenance.main(["--inventory", RUST_INVENTORY, "--check"]), 0
                )
                self.assertEqual(
                    maintenance.main(["--inventory", RUST_INVENTORY, "--apply"]), 0
                )
                self.assertEqual(path.read_bytes(), updated)
            expected = copy.deepcopy(value)
            for binding, physical in zip(
                expected["source_bindings"],
                (
                    "source.py",
                    "workflow.sh",
                    "runtime.sh",
                    "connector_suite/modsecurity_connector_tests/test_install_ci_dependencies.py",
                ),
            ):
                binding["sha256"] = hashlib.sha256(
                    (root / physical).read_bytes()
                ).hexdigest()
            self.assertEqual(json.loads(updated), expected)
            self.assertEqual(legacy.read_bytes(), legacy_before)
            self.assertFalse((root / "modsecurity-core").exists())

    def test_default_and_explicit_legacy_ignore_an_unrelated_rust_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy, _ = self.fixture(root)
            rust = root / RUST_INVENTORY
            rust.write_bytes(b"not a parsed or selected Rust inventory\n")
            rust_before = rust.read_bytes()
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(maintenance.main(["--apply"]), 0)
                self.assertEqual(
                    maintenance.main(["--inventory", maintenance.INVENTORY, "--check"]),
                    0,
                )
            self.assertEqual(rust.read_bytes(), rust_before)
            self.assertNotEqual(
                json.loads(legacy.read_bytes())["source_bindings"][0]["sha256"],
                "0" * 64,
            )

    def test_only_exact_canonical_authoring_paths_are_admitted_before_io(self):
        for value in (
            "/external/inventory.json",
            "../escape.json",
            "./" + RUST_INVENTORY,
            "connector_suite/config/testing/other.json",
            "connector_suite/config/testing/../testing/active-cases.rust-v1.json",
            "connector_suite/config/testing//active-cases.rust-v1.json",
        ):
            with (
                self.subTest(path=value),
                mock.patch.object(maintenance, "test_root") as root,
                mock.patch.object(maintenance, "atomic_write") as write,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as failure:
                    maintenance.main(["--inventory", value, "--apply"])
                self.assertEqual(failure.exception.code, 2)
                root.assert_not_called()
                write.assert_not_called()
            with mock.patch.object(
                maintenance.inventory, "_read_regular_source"
            ) as read:
                with self.assertRaises(ValueError):
                    maintenance.planned(Path("/unread"), inventory_path=value)
                read.assert_not_called()

    def test_rust_atomic_write_keeps_its_captured_target_and_rejects_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy, _ = self.fixture(root)
            path, _ = self.rust_fixture(root)
            legacy_before = legacy.read_bytes()
            original, updated, _ = maintenance.planned(
                root, inventory_path=RUST_INVENTORY
            )
            with self.assertRaises(ValueError):
                maintenance.atomic_write(root, original, updated)
            self.assertEqual(legacy.read_bytes(), legacy_before)
            path.write_bytes(original + b" ")
            with self.assertRaises(ValueError):
                maintenance.atomic_write(
                    root, original, updated, inventory_path=RUST_INVENTORY
                )
            self.assertEqual(path.read_bytes(), original + b" ")
            path.unlink()
            path.symlink_to(legacy)
            with self.assertRaises(ValueError):
                maintenance.atomic_write(
                    root, original, updated, inventory_path=RUST_INVENTORY
                )
            self.assertEqual(legacy.read_bytes(), legacy_before)
            path.unlink()
            path.write_bytes(original)
            path.chmod(0o640)
            maintenance.atomic_write(
                root, original, updated, inventory_path=RUST_INVENTORY
            )
            self.assertEqual(path.read_bytes(), updated)
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(legacy.read_bytes(), legacy_before)
            self.assertFalse(list(path.parent.glob("." + path.name + ".*")))

    def test_rust_case_partition_and_closed_selector_cannot_be_repaired_by_hash_refresh(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root)
            path, value = self.rust_fixture(root)
            moved = copy.deepcopy(value)
            moved["executions"].append(moved["offline_unit_exceptions"].pop())
            wrong_case = copy.deepcopy(value)
            wrong_case["executions"][0]["cases"][0]["id"] = "foreign.case"
            wrong_selector = copy.deepcopy(value)
            wrong_selector["executions"][0]["selector"]["scenario"] = "overflow-length"
            for changed in (moved, wrong_case, wrong_selector):
                path.write_text(json.dumps(changed))
                before = path.read_bytes()
                with (
                    self.subTest(case=changed["executions"][0]["cases"][0]["id"]),
                    mock.patch.object(maintenance, "test_root", return_value=root),
                    mock.patch.object(maintenance, "atomic_write") as write,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(
                        maintenance.main(["--inventory", RUST_INVENTORY, "--apply"]), 2
                    )
                    write.assert_not_called()
                    self.assertEqual(path.read_bytes(), before)

    def test_check_apply_preserves_all_selection_and_product_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, value = self.fixture(root)
            before = path.read_bytes()
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(maintenance.main([]), 1)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(maintenance.main(["--apply"]), 0)
                self.assertEqual(maintenance.main(["--check"]), 0)
            expected = copy.deepcopy(value)
            expected["source_bindings"][0]["sha256"] = hashlib.sha256(
                (root / "source.py").read_bytes()
            ).hexdigest()
            self.assertEqual(json.loads(path.read_bytes()), expected)
            self.assertLessEqual(path.stat().st_size, maintenance.LIMIT)
            self.assertFalse((root / "connectors").exists())

    def test_legacy_framework_prefix_works_without_product_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, value = self.fixture(root)
            logical = maintenance.PREFIX + "source.py"
            value["source_bindings"].append({"path": logical, "sha256": "0" * 64})
            value["executions"][0]["sources"].append(logical)
            path.write_text(json.dumps(value))
            original, updated, changes = maintenance.planned(root)
            self.assertEqual(changes, ["tests/unit.py", logical])
            maintenance.atomic_write(root, original, updated)
            self.assertEqual(maintenance.planned(root)[2], [])

    def test_invalid_schema_duplicate_and_escaping_paths_reject_before_writes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, value = self.fixture(root)
            variants = []
            duplicate = copy.deepcopy(value)
            duplicate["source_bindings"] *= 2
            variants.append(duplicate)
            schema = copy.deepcopy(value)
            schema["schema_version"] = 3
            variants.append(schema)
            traversal = copy.deepcopy(value)
            traversal["source_bindings"][0]["path"] = "../escape"
            variants.append(traversal)
            unmapped = copy.deepcopy(value)
            unmapped["source_bindings"][0]["path"] = "connectors/foreign.c"
            unmapped["executions"][0]["sources"][0] = "connectors/foreign.c"
            variants.append(unmapped)
            for changed in variants:
                path.write_text(json.dumps(changed))
                before = path.read_bytes()
                with self.assertRaises(ValueError):
                    maintenance.planned(root)
                self.assertEqual(path.read_bytes(), before)
            path.write_text(json.dumps(value))
            (root / "connector_suite/source-map.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "paths": {"tests/unit.py": "../escape"},
                        "connector_paths": {},
                    }
                )
            )
            with self.assertRaises(ValueError):
                maintenance.planned(root)
            path.write_bytes(b'{"schema_version":4,"schema_version":4}')
            with self.assertRaises(ValueError):
                maintenance.planned(root)
            path.write_bytes(b" " * (maintenance.LIMIT + 1))
            with self.assertRaises(ValueError):
                maintenance.planned(root)

    def test_symlink_sources_destinations_and_concurrent_replacement_reject(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, value = self.fixture(root)
            source = root / "source.py"
            source.unlink()
            source.symlink_to("connector_suite/source-map.json")
            with self.assertRaises(ValueError):
                maintenance.planned(root)
            source.unlink()
            source.write_text("source\n")
            original, updated, _ = maintenance.planned(root)
            path.write_text(json.dumps(value) + "\n")
            with self.assertRaises(ValueError):
                maintenance.atomic_write(root, original, updated)
            target = root / "target.json"
            target.write_bytes(original)
            path.unlink()
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                maintenance.planned(root)
            with self.assertRaises(ValueError):
                maintenance.atomic_write(root, original, updated)
            self.assertEqual(target.read_bytes(), original)

    def test_indexed_apply_preserves_ordinals_and_all_selection_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, value = self.fixture(root)
            value["schema_version"] = 5
            value["executions"][0]["sources"] = [0, 1]
            path.write_text(json.dumps(value))
            before = path.read_bytes()
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(maintenance.main([]), 1)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(maintenance.main(["--apply"]), 0)
                self.assertEqual(maintenance.main(["--check"]), 0)
            expected = copy.deepcopy(value)
            expected["source_bindings"][0]["sha256"] = hashlib.sha256(
                (root / "source.py").read_bytes()
            ).hexdigest()
            self.assertEqual(json.loads(path.read_bytes()), expected)
            self.assertEqual(
                json.loads(path.read_bytes())["executions"][0]["sources"], [0, 1]
            )
            self.assertFalse((root / "connectors").exists())

    def test_invalid_index_rejects_before_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, value = self.fixture(root)
            value["schema_version"] = 5
            value["executions"][0]["sources"] = [True, 1]
            path.write_text(json.dumps(value))
            before = path.read_bytes()
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                mock.patch.object(maintenance, "atomic_write") as write,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(maintenance.main(["--apply"]), 2)
            write.assert_not_called()
            self.assertEqual(path.read_bytes(), before)


if os.environ.get("ON_DEMAND_TESTS") != "1":
    InventoryBindingsMaintenanceTests = unittest.skip(
        "explicit specialist selection requires ON_DEMAND_TESTS=1"
    )(InventoryBindingsMaintenanceTests)

if __name__ == "__main__":
    unittest.main()
