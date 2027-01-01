"""Framework-only on-demand maintenance regressions; never read a product tree."""

import argparse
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

    def membership_fixture(self, root):
        legacy, _ = self.fixture(root)
        path, value = self.rust_fixture(root)
        registry_path = (
            root / "connector_suite/config/testing/product-contracts/rust-product-v1.json"
        )
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        registry = json.loads(
            (test_root() / registry_path.relative_to(root)).read_bytes()
        )
        # Model an obsolete test under a retained crate scope; this fixture
        # neither requires nor authorizes the retired Root tests/ scope.
        registry["source_policy"]["paths"] = sorted(
            (set(registry["source_policy"]["paths"])
             - {"modsecurity-core/src/new_member.rs", "modsecurity-core/src/new_other.rs"})
            | {"modsecurity-rs/tests/obsolete_script.rs"}
        )
        value["connector_source_paths"] = list(registry["source_policy"]["paths"])
        size = len(value["source_bindings"]) + len(value["connector_source_paths"])
        for row in value["executions"] + value["offline_unit_exceptions"]:
            row["sources"] = list(range(size))
        path.write_text(json.dumps(value) + "\n")
        with (
            mock.patch.object(maintenance, "test_root", return_value=root),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(
                maintenance.main(["--inventory", RUST_INVENTORY, "--apply"]), 0
            )
        value = json.loads(path.read_bytes())
        registry["source_policy"]["paths"].remove("modsecurity-rs/tests/obsolete_script.rs")
        registry["source_policy"]["paths"].extend(
            ("modsecurity-core/src/new_member.rs", "modsecurity-core/src/new_other.rs")
        )
        registry["source_policy"]["paths"].sort()
        registry_path.write_text(json.dumps(registry) + "\n")
        return legacy, path, value, registry_path, registry

    def membership_main(self, root, *, apply=False, inventory_path=RUST_INVENTORY):
        # Feed the already parsed request through the existing main path. This
        # exposes missing membership behavior before the new flag is registered.
        arguments = argparse.Namespace(
            inventory=inventory_path,
            check=not apply,
            apply=apply,
            refresh_rust_membership=True,
        )
        output, errors = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(maintenance, "test_root", return_value=root),
            mock.patch.object(argparse.ArgumentParser, "parse_args", return_value=arguments),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            code = maintenance.main([])
        return code, output.getvalue(), errors.getvalue()

    def test_rust_membership_check_reports_registry_drift_without_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy, path, _, registry_path, _ = self.membership_fixture(root)
            before = {item: item.read_bytes() for item in (legacy, path, registry_path)}
            code, output, _ = self.membership_main(root)
            self.assertEqual(code, 1, "membership-only drift must fail check mode")
            self.assertIn("SOURCE_MEMBERSHIP_DRIFT", output)
            for item, original in before.items():
                self.assertEqual(item.read_bytes(), original)

    def test_rust_membership_apply_reindexes_only_sources_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy, path, value, registry_path, registry = self.membership_fixture(root)
            legacy_before, registry_before = legacy.read_bytes(), registry_path.read_bytes()
            self.assertEqual(self.membership_main(root, apply=True)[0], 0)
            expected = copy.deepcopy(value)
            expected["connector_source_paths"] = registry["source_policy"]["paths"]
            size = len(expected["source_bindings"]) + len(expected["connector_source_paths"])
            for row in expected["executions"] + expected["offline_unit_exceptions"]:
                row["sources"] = list(range(size))
            self.assertEqual(json.loads(path.read_bytes()), expected)
            first = path.read_bytes()
            with mock.patch.object(maintenance, "atomic_write") as write:
                self.assertEqual(self.membership_main(root)[0], 0)
                self.assertEqual(self.membership_main(root, apply=True)[0], 0)
                write.assert_not_called()
            self.assertEqual(path.read_bytes(), first)
            self.assertEqual(legacy.read_bytes(), legacy_before)
            self.assertEqual(registry_path.read_bytes(), registry_before)
            self.assertFalse((root / "modsecurity-core").exists())

    def test_rust_membership_removal_shrinks_each_complete_row(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, value, registry_path, registry = self.membership_fixture(root)
            registry["source_policy"]["paths"] = [
                name for name in value["connector_source_paths"]
                if name != "modsecurity-rs/tests/obsolete_script.rs"
            ]
            registry_path.write_text(json.dumps(registry) + "\n")
            self.assertEqual(self.membership_main(root, apply=True)[0], 0)
            changed = json.loads(path.read_bytes())
            self.assertEqual(
                changed["connector_source_paths"], registry["source_policy"]["paths"]
            )
            old_size = len(value["source_bindings"]) + len(value["connector_source_paths"])
            for row in changed["executions"] + changed["offline_unit_exceptions"]:
                self.assertEqual(row["sources"], list(range(old_size - 1)))
            self.assertEqual(changed["source_bindings"], value["source_bindings"])

    def test_rust_membership_rejects_partially_bound_core_or_specialist_row(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, value, _, _ = self.membership_fixture(root)
            for section in ("executions", "offline_unit_exceptions"):
                changed = copy.deepcopy(value)
                changed[section][0]["sources"].pop()
                path.write_text(json.dumps(changed) + "\n")
                before = path.read_bytes()
                with (
                    self.subTest(section=section),
                    mock.patch.object(maintenance, "atomic_write") as write,
                ):
                    self.assertEqual(self.membership_main(root, apply=True)[0], 2)
                    write.assert_not_called()
                    self.assertEqual(path.read_bytes(), before)

    def test_rust_membership_rejects_legacy_maintenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            legacy, _, _, _, _ = self.membership_fixture(root)
            before = legacy.read_bytes()
            with mock.patch.object(maintenance, "atomic_write") as write:
                self.assertEqual(
                    self.membership_main(root, apply=True, inventory_path=maintenance.INVENTORY)[0],
                    2,
                )
                write.assert_not_called()
            self.assertEqual(legacy.read_bytes(), before)

    def test_rust_membership_rejects_invalid_registry_contract_or_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, _, registry_path, registry = self.membership_fixture(root)
            paths = registry["source_policy"]["paths"]
            variants = (
                (("schema_version",), True),
                (("product_contract_id",), "legacy-c-v1"),
                (("inventory_path",), maintenance.INVENTORY),
                (("source_policy", "paths"), paths + [paths[0]]),
                (("source_policy", "paths"), paths + ["../outside.rs"]),
                (("source_policy", "paths"), paths + ["foreign/source.rs"]),
                (("source_policy", "paths"), paths + ["ci/checks/security/check-workflow-fixture.sh"]),
                (("source_policy", "paths"), [p for p in paths if p != "Cargo.toml"]),
                (("source_policy", "scopes"), ["foreign"]),
                (("source_policy", "workspace_members"), ["foreign"]),
                (("required_core_case_ids",), ["foreign.case"]),
                (("original_vector", "sha256"), "0" * 64),
            )
            for keys, replacement in variants:
                changed = copy.deepcopy(registry)
                destination = changed
                for key in keys[:-1]:
                    destination = destination[key]
                destination[keys[-1]] = replacement
                registry_path.write_text(json.dumps(changed) + "\n")
                before = path.read_bytes()
                with (
                    self.subTest(keys=keys, replacement=str(replacement)[:80]),
                    mock.patch.object(maintenance, "atomic_write") as write,
                ):
                    self.assertEqual(self.membership_main(root, apply=True)[0], 2)
                    write.assert_not_called()
                    self.assertEqual(path.read_bytes(), before)

    def test_rust_membership_requires_regular_present_and_unique_json_registry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, _, registry_path, registry = self.membership_fixture(root)
            before = path.read_bytes()
            for kind in ("absent", "symlink", "duplicate-key"):
                registry_path.unlink(missing_ok=True)
                if kind == "symlink":
                    registry_path.symlink_to(path)
                elif kind == "duplicate-key":
                    raw = json.dumps(registry)
                    registry_path.write_text('{"schema_version":1,' + raw[1:])
                with (
                    self.subTest(kind=kind),
                    mock.patch.object(maintenance, "atomic_write") as write,
                ):
                    self.assertEqual(self.membership_main(root, apply=True)[0], 2)
                    write.assert_not_called()
                    self.assertEqual(path.read_bytes(), before)

    def test_rust_membership_rejects_oversized_expanded_source_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, _, registry_path, registry = self.membership_fixture(root)
            registry["source_policy"]["paths"].extend(
                "modsecurity-rs/tests/" + str(index) + "a" * 10000 + ".rs" for index in range(30)
            )
            registry_path.write_text(json.dumps(registry) + "\n")
            before = path.read_bytes()
            with mock.patch.object(maintenance, "atomic_write") as write:
                self.assertEqual(self.membership_main(root, apply=True)[0], 2)
                write.assert_not_called()
            self.assertEqual(path.read_bytes(), before)

    def test_rust_membership_keeps_atomic_concurrent_replacement_guard(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, _, _, _ = self.membership_fixture(root)
            concurrent = path.read_bytes() + b" "
            original_write = maintenance.atomic_write

            def replace_before_write(root, original, updated, **keywords):
                path.write_bytes(concurrent)
                return original_write(root, original, updated, **keywords)

            with mock.patch.object(maintenance, "atomic_write", side_effect=replace_before_write):
                self.assertEqual(self.membership_main(root, apply=True)[0], 2)
            self.assertEqual(path.read_bytes(), concurrent)

    def test_rust_membership_cli_flag_performs_actual_roundtrip(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, _, _, registry = self.membership_fixture(root)
            arguments = ["--inventory", RUST_INVENTORY, "--refresh-rust-membership"]
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                try:
                    code = maintenance.main(arguments + ["--apply"])
                except SystemExit as error:
                    code = error.code
                self.assertEqual(code, 0, "explicit membership CLI must be executable")
                self.assertEqual(maintenance.main(arguments + ["--check"]), 0)
            self.assertEqual(
                json.loads(path.read_bytes())["connector_source_paths"],
                registry["source_policy"]["paths"],
            )

    def test_ordinary_rust_apply_does_not_consult_membership_registry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, path, value, registry_path, _ = self.membership_fixture(root)
            registry_path.write_bytes(b"not selected by ordinary maintenance")
            before = path.read_bytes()
            with (
                mock.patch.object(maintenance, "test_root", return_value=root),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    maintenance.main(["--inventory", RUST_INVENTORY, "--apply"]), 0
                )
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(json.loads(path.read_bytes()), value)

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
