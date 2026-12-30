"""Closed Rust product-source admission; no host or Common execution claims."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework.product_contracts import (
    ProductContractError,
    resolve_product_contract,
    snapshot_product_sources,
    recheck_product_sources,
)
from modsecurity_test_framework.connector_context import ConnectorContext


FRAMEWORK = Path(__file__).resolve().parents[2]
PRODUCT = Path(os.environ["CONNECTOR_ROOT"])
REGISTRY = "connector_suite/config/testing/product-contracts/rust-product-v1.json"
CATALOG = "connector_suite/config/testing/active-cases.rust-v1.json"


class ProductContractAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.product, self.framework = self.base / "product", self.base / "framework"
        self.product.mkdir()
        self.framework.mkdir()
        registry = json.loads((FRAMEWORK / REGISTRY).read_bytes())
        for name in registry["source_policy"]["paths"]:
            self.copy(PRODUCT / name, self.product / name)
        catalog = json.loads((FRAMEWORK / CATALOG).read_bytes())
        for binding in catalog["source_bindings"]:
            name = binding["path"]
            if name.startswith("modules/ModSecurity-test-Framework/"):
                relative = name.removeprefix("modules/ModSecurity-test-Framework/")
            else:
                mapping = json.loads(
                    (FRAMEWORK / "connector_suite/source-map.json").read_bytes()
                )["paths"]
                relative = mapping[name]
            self.copy(FRAMEWORK / relative, self.framework / relative)
        for name in (REGISTRY, CATALOG, "connector_suite/source-map.json"):
            self.copy(FRAMEWORK / name, self.framework / name)
        # Isolated fixture authorship freezes the copied current sources. This
        # does not regenerate or qualify the concurrently edited real catalogue.
        for binding in catalog["source_bindings"]:
            logical = binding["path"]
            relative = (
                logical.removeprefix("modules/ModSecurity-test-Framework/")
                if logical.startswith("modules/ModSecurity-test-Framework/")
                else mapping[logical]
            )
            binding["sha256"] = hashlib.sha256(
                (self.framework / relative).read_bytes()
            ).hexdigest()
        (self.framework / CATALOG).write_text(json.dumps(catalog, indent=2) + "\n")
        self.framework_revision = self.git_init(
            self.framework, [REGISTRY, CATALOG, "connector_suite/source-map.json"]
        )
        self.git(self.product, "init", "-q")
        self.git(self.product, "config", "user.name", "Fixture")
        self.git(self.product, "config", "user.email", "fixture@example.invalid")
        self.git(self.product, "add", "--", "Cargo.toml")
        self.git(
            self.product,
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            self.framework_revision,
            "modules/ModSecurity-test-Framework",
        )
        self.git(self.product, "commit", "-qm", "exact product fixture identity")
        self.revision = self.git(self.product, "rev-parse", "HEAD")
        self.context = ConnectorContext(
            self.product, self.framework, self.revision, "h1", self.base
        )
        self.contract = resolve_product_contract(self.context, "rust-product-v1")

    @staticmethod
    def copy(source, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        destination.chmod(source.stat().st_mode & 0o777)

    @staticmethod
    def git(root, *arguments):
        return subprocess.check_output(
            ["git", "-C", str(root), *arguments],
            text=True,
            stderr=subprocess.PIPE,
            timeout=30,
        ).strip()

    def git_init(self, root, names):
        self.git(root, "init", "-q")
        self.git(root, "config", "user.name", "Fixture")
        self.git(root, "config", "user.email", "fixture@example.invalid")
        self.git(root, "add", "--", *names)
        self.git(root, "commit", "-qm", "immutable Framework contract fixture")
        return self.git(root, "rev-parse", "HEAD")

    def test_exact_rust_source_closure_and_contained_build_support_are_admitted(self):
        sources = snapshot_product_sources(self.contract)
        names = {source.path for source in sources}
        self.assertIn("modsecurity-connectors/build-support/native-link.rs", names)
        self.assertIn("modsecurity-core/src/headers.rs", names)
        self.assertEqual(names, set(self.contract.source_paths))
        self.assertTrue(all(source.owner == "product" for source in sources))
        self.assertEqual(recheck_product_sources(self.contract, sources), sources)
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            self.contract.id = "legacy-c"

    def test_retired_root_test_scope_needs_no_placeholder_and_rejects_new_rust(self):
        root_tests = self.product / "tests"
        self.assertFalse(root_tests.exists())
        self.assertFalse(any(name.startswith("tests/") for name in self.contract.source_paths))
        sources = snapshot_product_sources(self.contract)
        self.assertEqual({source.path for source in sources}, set(self.contract.source_paths))
        root_tests.mkdir()
        (root_tests / "unregistered.rs").write_text("pub fn unregistered() {}\n")
        with self.assertRaisesRegex(ProductContractError, "unregistered product build/test source"):
            recheck_product_sources(self.contract, sources)

    def test_unknown_profile_does_not_fall_back_to_legacy_or_existing_cargo(self):
        for value in ("", "rust", "rust-product-v2", None, "legacy-c/rust-product-v1"):
            with self.subTest(value=value), self.assertRaises(ProductContractError):
                resolve_product_contract(self.context, value)
        self.assertEqual(
            resolve_product_contract(self.context, "legacy-c").id, "legacy-c"
        )

    def test_uncommitted_registry_or_catalog_cannot_authorize_itself(self):
        for name in (REGISTRY, CATALOG):
            path = self.framework / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.subTest(path=name), self.assertRaises(ProductContractError):
                resolve_product_contract(self.context, "rust-product-v1")
            path.write_bytes(original)

    def test_missing_extra_build_source_and_cargo_configuration_are_rejected(self):
        sources = snapshot_product_sources(self.contract)
        target = self.product / "modsecurity-core/src/headers.rs"
        original = target.read_bytes()
        target.unlink()
        with self.assertRaises(ProductContractError):
            recheck_product_sources(self.contract, sources)
        target.write_bytes(original)
        for name in ("modsecurity-core/src/unregistered.rs", ".cargo/config.toml"):
            added = self.product / name
            added.parent.mkdir(parents=True, exist_ok=True)
            added.write_text("# unregistered build input\n")
            with self.subTest(path=name), self.assertRaises(ProductContractError):
                recheck_product_sources(self.contract, sources)
            added.unlink()

    def test_unselected_source_change_symlink_and_mode_drift_are_rejected(self):
        sources = snapshot_product_sources(self.contract)
        target = self.product / ".github/workflows/ci-security-workflow-lint.yml"
        original, mode = target.read_bytes(), target.stat().st_mode & 0o777
        target.write_bytes(original + b"# unselected drift\n")
        with self.assertRaises(ProductContractError):
            recheck_product_sources(self.contract, sources)
        target.write_bytes(original)
        target.chmod(mode ^ 0o100)
        with self.assertRaises(ProductContractError):
            recheck_product_sources(self.contract, sources)
        target.chmod(mode)
        target.unlink()
        target.symlink_to(self.framework / CATALOG)
        with self.assertRaises(ProductContractError):
            recheck_product_sources(self.contract, sources)

    def test_unknown_workspace_member_and_escaping_path_dependency_are_rejected(self):
        manifest = self.product / "Cargo.toml"
        original = manifest.read_text()
        manifest.write_text(
            original.replace(
                '"modsecurity-rs",', '"modsecurity-rs", "foreign-member",', 1
            )
        )
        with self.assertRaises(ProductContractError):
            snapshot_product_sources(self.contract)
        manifest.write_text(original)
        member = self.product / "modsecurity-core/Cargo.toml"
        member.write_text(
            member.read_text()
            + '\n[build-dependencies.unapproved]\npath="../../outside"\n'
        )
        with self.assertRaises(ProductContractError):
            snapshot_product_sources(self.contract)


class CanonicalProductInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.seed = ProductContractAdmissionTests(
            "test_exact_rust_source_closure_and_contained_build_support_are_admitted"
        )
        cls.seed.setUp()
        cls.addClassCleanup(cls.seed.doCleanups)
        lock_path = cls.seed.product / "ci/tooling/project-versions.lock.json"
        lock = json.loads(lock_path.read_bytes())
        cls.seed.git(cls.seed.framework, "add", "--all")
        cls.seed.git(
            cls.seed.framework,
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            lock["mrts_sha"],
            "tools/MRTS",
        )
        cls.seed.git(
            cls.seed.framework,
            "commit",
            "-qm",
            "complete reviewed Framework fixture sources",
        )
        revision = cls.seed.git(cls.seed.framework, "rev-parse", "HEAD")
        lock["framework_sha"] = revision
        lock_path.write_text(json.dumps(lock, indent=2) + "\n")
        cls.seed.git(
            cls.seed.product,
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            revision,
            "modules/ModSecurity-test-Framework",
        )
        # Keep the ordinary global secret hook active. Small commits bound
        # each real fixture transaction without increasing command timeouts.
        paths = json.loads((cls.seed.framework / REGISTRY).read_bytes())[
            "source_policy"
        ]["paths"]
        for offset in range(0, len(paths), 30):
            cls.seed.git(cls.seed.product, "add", "--", *paths[offset : offset + 30])
            cls.seed.git(
                cls.seed.product,
                "commit",
                "-qm",
                "bound real Rust fixture source batch",
            )

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.product, self.framework = self.base / "product", self.base / "framework"
        for source, target in (
            (self.seed.product, self.product),
            (self.seed.framework, self.framework),
        ):
            subprocess.run(
                [
                    "git",
                    "clone",
                    "--quiet",
                    "--local",
                    "--no-hardlinks",
                    str(source),
                    str(target),
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        self.revision = self.seed.git(self.product, "rev-parse", "HEAD")
        self.frame_revision = self.seed.git(self.framework, "rev-parse", "HEAD")
        self.context = ConnectorContext(
            self.product, self.framework, self.revision, "h1", self.base
        )
        patch = mock.patch.dict(
            os.environ,
            {
                "CONNECTOR_ROOT": str(self.product),
                "CONNECTOR_REVISION": self.revision,
                "TEST_ROOT": str(self.framework),
                "FRAMEWORK_ROOT": str(self.framework),
                "FRAMEWORK_REVISION": self.frame_revision,
                "CONNECTOR_TEST_PROFILE": "h1",
                "CONNECTOR_TEST_OUTPUT_ROOT": str(self.base),
            },
        )
        patch.start()
        self.addCleanup(patch.stop)
        from modsecurity_connector_ci.lib import active_test_inventory

        self.active = active_test_inventory

    def admit(self, **kwargs):
        return self.active.load_product_inventory(self.context, **kwargs)

    def test_complete_canonical_inventory_has_original_core_and_separate_overflow(self):
        inventory = self.admit()
        self.assertEqual(len(inventory.core_case_ids), 13)
        self.assertEqual(
            inventory.offline_case_ids, ("rust.common.header-overflow-length.case",)
        )
        selected = self.active.select_executions(
            inventory, groups=("workflow-fixtures",)
        )
        self.assertEqual(len(selected), 4)
        binding = inventory.product_admission.receipt_binding()
        self.assertEqual(binding["product_contract_id"], "rust-product-v1")
        self.assertEqual(binding["combination_mode"], "standard")
        self.assertTrue(binding["standard_combination"])
        self.assertEqual(binding["host_profile"], "h1")
        self.assertEqual(binding["selected_framework_revision"], self.frame_revision)
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            inventory.product_admission.core_case_ids = ()

    def test_unselected_source_drift_fails_before_selection_or_child(self):
        for name, mode in (
            (".github/workflows/ci-security-workflow-lint.yml", "bytes"),
            ("modsecurity-core/src/unregistered.rs", "extra"),
            (".cargo/config.toml", "extra"),
        ):
            inventory = self.admit()
            target = self.product / name
            original = target.read_bytes() if target.exists() else None
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((original or b"") + b"# drift\n")
            with (
                self.subTest(path=name),
                mock.patch.object(self.active, "_run_child") as child,
            ):
                with self.assertRaises(
                    (ProductContractError, self.active.InventoryError)
                ):
                    self.active.select_executions(
                        inventory, groups=("workflow-fixtures",)
                    )
                child.assert_not_called()
            if original is None:
                target.unlink()
            else:
                target.write_bytes(original)

    def test_unselected_common_read_drift_fails_before_selection_or_child(self):
        for name in (
            "modsecurity_test_framework/source_path_policy.py",
            "connector_suite/config/testing/active-cases.json",
        ):
            inventory = self.admit()
            target = self.framework / name
            original = target.read_bytes()
            target.write_bytes(original + b"\n")
            try:
                with (
                    self.subTest(path=name),
                    mock.patch.object(self.active, "_run_child") as child,
                ):
                    with self.assertRaises(
                        (ProductContractError, self.active.InventoryError)
                    ):
                        self.active.select_executions(
                            inventory, groups=("workflow-fixtures",)
                        )
                    child.assert_not_called()
            finally:
                target.write_bytes(original)

    def test_mutated_inventory_selector_or_receipt_is_not_authority(self):
        inventory = self.admit()
        inventory.executions[0]["selector"]["scenario"] = "overflow-length"
        with self.assertRaises((ProductContractError, self.active.InventoryError)):
            self.active.select_executions(inventory, groups=("workflow-fixtures",))
        inventory = self.admit()
        forged = replace(
            inventory.product_admission,
            contract=replace(
                inventory.product_admission.contract, standard_combination=False
            ),
        )
        with self.assertRaises(ProductContractError):
            forged.recheck()

    def test_standard_pin_mismatch_needs_exact_explicit_development_override(self):
        self.seed.git(
            self.framework,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "selected development Framework",
        )
        selected = self.seed.git(self.framework, "rev-parse", "HEAD")
        with self.assertRaises(ProductContractError):
            self.admit()
        for value in ("master", self.frame_revision, selected[:-1]):
            with self.subTest(value=value), self.assertRaises(ProductContractError):
                self.admit(development_framework_revision=value)
        inventory = self.admit(development_framework_revision=selected)
        binding = inventory.product_admission.receipt_binding()
        self.assertFalse(binding["standard_combination"])
        self.assertEqual(binding["combination_mode"], "development")
        self.assertEqual(binding["recorded_framework_revision"], self.frame_revision)
        self.assertEqual(binding["selected_framework_revision"], selected)

    def test_dirty_source_or_foreign_context_cannot_be_canonical(self):
        self.admit()
        source = self.framework / "modsecurity_test_framework/product_contracts.py"
        original = source.read_bytes()
        source.write_bytes(original + b"# dirty contract implementation\n")
        with self.assertRaises(ProductContractError):
            self.admit()
        source.write_bytes(original)
        with self.assertRaises(ProductContractError):
            self.active.load_product_inventory(replace(self.context, revision="a" * 40))

    def test_unknown_selector_extra_schema_key_and_duplicate_json_are_rejected(self):
        self.admit()
        target = self.framework / CATALOG
        original = target.read_bytes()
        for token in (
            "extra-key",
            "wrong-selector",
            "missing-specialist",
            "duplicate-key",
        ):
            value = json.loads(original)
            if token == "extra-key":
                value["unknown"] = True
            elif token == "wrong-selector":
                value["executions"][0]["selector"]["manifest"] = "Cargo.toml"
            elif token == "missing-specialist":
                value["offline_unit_exceptions"] = []
            data = json.dumps(value).encode()
            if token == "duplicate-key":
                data = data[:-1] + b', "schema_version": 5}'
            target.write_bytes(data)
            self.seed.git(self.framework, "add", "--", CATALOG)
            self.seed.git(
                self.framework,
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-qm",
                "authenticated malformed fixture catalogue",
            )
            selected = self.seed.git(self.framework, "rev-parse", "HEAD")
            with (
                self.subTest(token=token),
                self.assertRaises((ProductContractError, self.active.InventoryError)),
            ):
                self.admit(development_framework_revision=selected)
            target.write_bytes(original)

    def test_index_flags_cannot_hide_modified_committed_product_sources(self):
        self.admit()
        target = self.product / "modsecurity-core/src/headers.rs"
        original = target.read_bytes()
        for flag, undo in (
            ("--assume-unchanged", "--no-assume-unchanged"),
            ("--skip-worktree", "--no-skip-worktree"),
        ):
            self.seed.git(
                self.product,
                "update-index",
                flag,
                "--",
                "modsecurity-core/src/headers.rs",
            )
            target.write_bytes(original + b"// hidden input change\n")
            self.assertEqual(self.seed.git(self.product, "status", "--porcelain"), "")
            with (
                self.subTest(flag=flag),
                self.assertRaises((ProductContractError, self.active.InventoryError)),
            ):
                self.admit()
            target.write_bytes(original)
            self.seed.git(
                self.product,
                "update-index",
                undo,
                "--",
                "modsecurity-core/src/headers.rs",
            )

    def test_committed_rust_source_in_retained_c_tree_is_not_an_allowed_reference(self):
        self.admit()
        target = self.product / "common/new_source.rs"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("pub fn unbound_input() {}\n")
        self.seed.git(self.product, "add", "--", "common/new_source.rs")
        self.seed.git(
            self.product,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "new unbound Rust source in retained reference tree",
        )
        revision = self.seed.git(self.product, "rev-parse", "HEAD")
        with self.assertRaises((ProductContractError, self.active.InventoryError)):
            self.active.load_product_inventory(replace(self.context, revision=revision))

    def test_ignored_rust_source_outside_exact_framework_mount_is_rejected(self):
        inventory = self.admit()
        ignored = self.product / "modules/unregistered.rs"
        ignored.parent.mkdir(parents=True, exist_ok=True)
        with (self.product / ".git/info/exclude").open("a") as exclusions:
            exclusions.write("\n/modules/unregistered.rs\n")
        ignored.write_text("pub fn ignored_unbound_source() {}\n")
        self.assertEqual(self.seed.git(self.product, "status", "--porcelain"), "")
        with mock.patch.object(self.active, "_run_child") as child:
            with self.assertRaises((ProductContractError, self.active.InventoryError)):
                self.active.select_executions(inventory, groups=("workflow-fixtures",))
            child.assert_not_called()

    def test_source_resolution_and_identity_do_not_change_with_ambient_environment(
        self,
    ):
        inventory = self.admit()
        with mock.patch.dict(
            os.environ,
            {
                "CONNECTOR_ROOT": str(self.base / "foreign"),
                "TEST_ROOT": str(self.base / "foreign-framework"),
                "CONNECTOR_REVISION": "f" * 40,
                "FRAMEWORK_REVISION": "e" * 40,
                "CONNECTOR_TEST_PROFILE": "forged-host-profile",
            },
        ):
            selected = self.active.select_executions(
                inventory, groups=("workflow-fixtures",)
            )
            self.assertEqual(len(selected), 4)
            binding = inventory.product_admission.receipt_binding()
            self.assertEqual(binding["connector_revision"], self.revision)
            self.assertEqual(
                binding["selected_framework_revision"], self.frame_revision
            )
            self.assertEqual(binding["host_profile"], "h1")

    def test_foreign_profile_and_forged_receipt_cannot_satisfy_consumer_gate(self):
        inventory = self.admit()
        original = inventory.product_admission.receipt_binding()
        self.active.require_product_receipt(
            inventory, original, expected_product_contract_id="rust-product-v1"
        )
        for field, value in (
            ("product_contract_id", "legacy-c"),
            ("standard_combination", False),
            ("source_bindings_sha256", "a" * 64),
            ("core_case_ids", []),
        ):
            with (
                self.subTest(field=field),
                self.assertRaises((ProductContractError, self.active.InventoryError)),
            ):
                self.active.require_product_receipt(
                    inventory,
                    {**original, field: value},
                    expected_product_contract_id="rust-product-v1",
                )
        with self.assertRaises(ProductContractError):
            self.active.require_product_receipt(
                inventory, original, expected_product_contract_id="legacy-c"
            )

    def test_legacy_defaults_and_runtime_common_are_not_reclassified(self):
        inventory = self.admit()
        common = next(
            row
            for row in inventory.executions
            if row["id"] == "common.header-valid-length"
        )
        with self.assertRaisesRegex(
            self.active.InventoryError, "captured explicit Rust tools"
        ):
            self.active.execution_command(self.product, common)
        with self.assertRaises(self.active.InventoryError):
            self.active._validate_selector(
                {"kind": "rust-common", "scenario": "valid-length"},
                {"modsecurity-core/src/headers.rs": "a" * 64},
            )


class RustCommonControllerTests(unittest.TestCase):
    """Controller schema/result units; no compiler, fixture or host is executed."""

    def setUp(self):
        import sys
        from types import SimpleNamespace
        from modsecurity_connector_ci.lib import active_test_inventory

        self.active = active_test_inventory
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.cargo_home = self.base / "cargo-home"
        self.cargo_home.mkdir(mode=0o700)
        # A private copy of a real ELF avoids shared hosted-toolcache permissions.
        # Common.main independently measures actual Cargo/Rustc version/host.
        binary = self.base / "native-tool"
        shutil.copyfile(Path(sys.executable).resolve(strict=True), binary)
        binary.chmod(0o700)
        self.tools = self.active.RustCommonExecutionTools.capture(
            binary, binary, self.cargo_home, "1.100.1", "x86_64-unknown-linux-gnu"
        )
        self.context = ConnectorContext(
            self.base / "product", self.base / "framework", "a" * 40, "h1", self.base
        )
        self.context.connector.mkdir()
        self.context.tests.mkdir()
        self.row = {
            "id": "common.header-valid-length",
            "groups": ["common", "protocol"],
            "sources": {},
            "selector": {"kind": "rust-common", "scenario": "valid-length"},
            "cases": [
                {
                    "id": "common.header-valid-length.case",
                    "requirement": "unit controller",
                    "profiles": ["common"],
                }
            ],
        }
        contract = SimpleNamespace(
            context=self.context,
            framework_revision="b" * 40,
            development_framework_revision=None,
        )
        self.inventory = self.active.Inventory(
            self.context.connector,
            "c" * 64,
            (self.row,),
            ("common.header-valid-length.case",),
            product_contract=contract,
            product_admission=SimpleNamespace(contract=contract),
        )
        self.notice = {
            "schema_version": 1,
            "product_contract_id": "rust-product-v1",
            "case_id": "common.header-valid-length.case",
            "status": "passed",
            "native_waf_transactions": 0,
            "receipt_path": str(self.base / "unit-receipt.json"),
            "receipt_sha256": "d" * 64,
        }

    def test_exact_argv_uses_only_captured_tools_and_closed_scenario(self):
        command, directory = self.active.execution_command(
            self.context.connector, self.row, rust_tools=self.tools
        )
        self.assertEqual(
            command[1:6],
            [
                "-P",
                "-m",
                "connector_native_tests.common_rust",
                "--scenario",
                "valid-length",
            ],
        )
        self.assertEqual(command[command.index("--cargo") + 1], str(self.tools.cargo))
        self.assertEqual(directory, self.context.connector)
        for selector in (
            {"kind": "rust-common", "scenario": "unknown"},
            {
                "kind": "rust-common",
                "scenario": "valid-length",
                "manifest": "Cargo.toml",
            },
        ):
            with (
                self.subTest(selector=selector),
                self.assertRaises(self.active.InventoryError),
            ):
                self.active.execution_command(
                    directory, {**self.row, "selector": selector}, rust_tools=self.tools
                )

    def test_fixture_protects_a_private_copy_of_a_writable_hosted_python_elf(self):
        import sys

        hosted = self.base / "hosted-python"
        shutil.copyfile(Path(sys.executable).resolve(strict=True), hosted)
        hosted.chmod(0o775)
        original_digest = hashlib.sha256(hosted.read_bytes()).hexdigest()
        with self.assertRaisesRegex(
            self.active.InventoryError, "protected owned executables"
        ):
            self.active.RustCommonExecutionTools.capture(
                hosted, hosted, self.cargo_home, "1.100.1", "x86_64-unknown-linux-gnu"
            )
        fixture = RustCommonControllerTests(
            "test_exact_argv_uses_only_captured_tools_and_closed_scenario"
        )
        self.addCleanup(fixture.doCleanups)
        with mock.patch.object(sys, "executable", str(hosted)):
            fixture.setUp()
        copied = fixture.tools.cargo
        self.assertNotEqual(copied, hosted)
        self.assertTrue(copied.is_relative_to(fixture.base))
        self.assertFalse(copied.is_symlink())
        self.assertEqual(copied.stat().st_mode & 0o777, 0o700)
        self.assertEqual(copied.stat().st_uid, os.geteuid())
        self.assertEqual(copied.stat().st_nlink, 1)
        self.assertEqual(fixture.tools.rustc, copied)
        self.assertEqual(fixture.tools.cargo_sha256, original_digest)
        self.assertEqual(
            hashlib.sha256(copied.read_bytes()).hexdigest(), original_digest
        )
        self.assertEqual(hosted.stat().st_mode & 0o777, 0o775)
        self.assertEqual(
            hashlib.sha256(hosted.read_bytes()).hexdigest(), original_digest
        )

    def test_missing_tools_blocks_before_output_or_child(self):
        with (
            mock.patch.object(self.active, "_recheck_bindings"),
            mock.patch.object(self.active, "_output_directory") as output,
            mock.patch.object(self.active, "_run_child") as child,
        ):
            with self.assertRaises(self.active.InventoryError):
                self.active.execute_selected(self.inventory, (self.row,), self.base)
            output.assert_not_called()
            child.assert_not_called()

    def run_notice(self, raw, code):
        def child(command, cwd, environment, stream, timeout, *, stderr):
            stream.buffer.write(raw)
            stream.flush()
            stderr.write("retained diagnostic only\n")
            self.assertEqual(environment["CONNECTOR_REVISION"], self.context.revision)
            self.assertEqual(environment["FRAMEWORK_REVISION"], "b" * 40)
            return code

        with (
            mock.patch.object(self.active, "_recheck_bindings"),
            mock.patch.object(self.active, "_run_child", side_effect=child),
        ):
            return self.active.run_execution(
                self.inventory, self.row, self.base, False, True, rust_tools=self.tools
            )

    def test_exact_notice_is_observed_and_stderr_stays_separate(self):
        result = self.run_notice(json.dumps(self.notice).encode(), 0)
        self.assertEqual(result["observed"], self.notice)
        self.assertNotIn("native_expansion", result["observed"])
        self.assertEqual(result["status"], "passed")
        self.assertEqual(
            (self.base / result["stderr_log"]).read_text(), "retained diagnostic only\n"
        )

    def test_valid_notice_cannot_hide_nonzero_exit(self):
        with self.assertRaises(self.active.ExecutionFailure) as error:
            self.run_notice(json.dumps(self.notice).encode(), 9)
        self.assertEqual(error.exception.result["exit_code"], 9)
        self.assertNotEqual(error.exception.result["status"], "passed")

    def test_exit_zero_requires_exact_nonempty_strict_utf8_notice(self):
        for index, raw in enumerate(
            (
                b"",
                b"\xff",
                b"{}",
                json.dumps({**self.notice, "extra": True}).encode(),
                json.dumps(self.notice).encode() + b"\n{}",
            )
        ):
            directory = self.base / str(index)
            directory.mkdir()
            original = self.base
            self.base = directory
            try:
                with (
                    self.subTest(raw=raw[:30]),
                    self.assertRaises(self.active.ExecutionFailure),
                ):
                    self.run_notice(raw, 0)
            finally:
                self.base = original


if __name__ == "__main__":
    unittest.main()
