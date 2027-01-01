"""Rust infrastructure catalogue and captured-controller units; no host proof.

Controller tests replace only the external source recheck and child execution.
The real frozen admission binding comparison and result validation still run.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework import product_contracts as products
from modsecurity_test_framework.connector_context import ConnectorContext


FRAMEWORK = Path(__file__).resolve().parents[2]
PREFIX = "modules/ModSecurity-test-Framework/"
RUNTIME_SCRIPT = "ci/checks/security/run-active-runtime-path-policy.sh"
RUNTIME_SCENARIOS = (
    "python-allowed",
    "python-blocked",
    "shell-allowed",
    "shell-blocked",
)
SUPPLY_IDS = (
    "supply.source_hash_failure_prevents_backend_or_target_installation",
    "supply.archive_parent_traversal_is_rejected_before_extraction",
    "supply.writable_ancestor_cannot_hide_behind_private_build_root",
)
RUNTIME_IDS = tuple("runtime-path." + name for name in RUNTIME_SCENARIOS)
ORIGINAL_CORE_IDS = (
    "common.header-valid-length",
    "common.header-duplicate-length",
    "workflow-fixture.insecure",
    "workflow-fixture.safe",
    "workflow-fixture.permission-unsafe",
    "workflow-fixture.permission-safe",
)
EXPECTED_CORE_IDS = ORIGINAL_CORE_IDS + SUPPLY_IDS + RUNTIME_IDS
OVERFLOW_ID = "rust.common.header-overflow-length"
TRANSITIVE_INPUTS = (
    "ci/tools/install-ci-dependencies.py",
    "requirements-ci.lock",
    "requirements-ci-build.lock",
    PREFIX + "ci/lib/common.sh",
    PREFIX + "tests/runners/case_cli.py",
    PREFIX + "connector_native_tests/traefik_wasm_mse1.py",
    PREFIX + "connector_native_tests/traefik_wasm_mse1_fixture.py",
    PREFIX + "connector_native_tests/apache_catalog.py",
    PREFIX + "connector_native_tests/haproxy_catalog.py",
    PREFIX + "connector_native_tests/nginx_h3.py",
    PREFIX + "connector_native_tests/nginx_h3_evidence.py",
    PREFIX + "connector_native_tests/nginx_catalog.py",
    PREFIX + "connector_native_tests/lighttpd_catalog.py",
)


def catalogue(name):
    return json.loads(
        (FRAMEWORK / "connector_suite/config/testing" / name).read_bytes()
    )


def indexed_names(value, row):
    names = [entry["path"] for entry in value["source_bindings"]] + value[
        "connector_source_paths"
    ]
    return {names[index] for index in row["sources"]}


def framework_path(logical, mapping):
    return (
        logical.removeprefix(PREFIX)
        if logical.startswith(PREFIX)
        else mapping.get(logical)
    )


class RustInfrastructureCatalogueTests(unittest.TestCase):
    def setUp(self):
        self.rust = catalogue("active-cases.rust-v1.json")
        self.legacy = catalogue("active-cases.json")
        self.registry = json.loads((FRAMEWORK / products.CONTRACT_PATH).read_bytes())
        self.rows = {row["id"]: row for row in self.rust["executions"]}
        self.references = {row["id"]: row for row in self.legacy["executions"]}
        self.mapping = json.loads((FRAMEWORK / products.SOURCE_MAP_PATH).read_bytes())[
            "paths"
        ]

    def expanded_selection_fixture(self):
        rows = self.rust["executions"] + self.rust["offline_unit_exceptions"]
        exceptions = tuple(
            case["id"]
            for row in self.rust["offline_unit_exceptions"]
            for case in row["cases"]
        )
        return active.Inventory(
            FRAMEWORK,
            "0" * 64,
            tuple(rows),
            tuple(case["id"] for row in rows for case in row["cases"]),
            offline_case_ids=exceptions,
        )

    def full_registry_fixture(self):
        rows = {row["id"]: copy.deepcopy(row) for row in self.rust["executions"]}
        for name in SUPPLY_IDS + RUNTIME_IDS:
            rows[name] = copy.deepcopy(self.references[name])
        return [rows[name] for name in EXPECTED_CORE_IDS], copy.deepcopy(
            self.rust["offline_unit_exceptions"]
        )

    def test_exact_core_is_thirteen_original_and_infrastructure_cases_plus_overflow(
        self,
    ):
        self.assertEqual(set(self.rows), set(EXPECTED_CORE_IDS))
        self.assertEqual(len(self.rust["executions"]), 13)
        self.assertEqual(
            [row["id"] for row in self.rust["offline_unit_exceptions"]], [OVERFLOW_ID]
        )
        self.assertEqual(
            {case["id"] for row in self.rust["executions"] for case in row["cases"]},
            {name + ".case" for name in EXPECTED_CORE_IDS},
        )
        self.assertEqual(
            [
                case["id"]
                for row in self.rust["offline_unit_exceptions"]
                for case in row["cases"]
            ],
            [OVERFLOW_ID + ".case"],
        )

    def test_registry_and_runtime_require_the_same_complete_core_partition(self):
        expected = {name + ".case" for name in EXPECTED_CORE_IDS}
        self.assertEqual(set(self.registry["required_core_case_ids"]), expected)
        self.assertEqual(set(products.CORE_CASES), expected)
        self.assertEqual(
            self.registry["allowed_specialist_case_ids"], [OVERFLOW_ID + ".case"]
        )
        self.assertEqual(products.SPECIALIST_CASES, (OVERFLOW_ID + ".case",))

    def test_all_seven_existing_selectors_groups_and_case_requirements_are_preserved(
        self,
    ):
        for name in SUPPLY_IDS + RUNTIME_IDS:
            with self.subTest(execution=name):
                self.assertIn(name, self.rows.keys())
                for key in ("id", "groups", "selector", "cases"):
                    self.assertEqual(self.rows[name][key], self.references[name][key])
                self.assertEqual(len(self.rows[name]["cases"]), 1)

    def test_infrastructure_groups_select_three_four_four_without_cargo(self):
        inventory = self.expanded_selection_fixture()
        for group, identifiers in (
            ("supply-chain", SUPPLY_IDS),
            ("runtime-path-policy", RUNTIME_IDS),
            ("workflow-fixtures", ORIGINAL_CORE_IDS[2:]),
        ):
            with self.subTest(group=group):
                selected = active.select_executions(inventory, groups=(group,))
                self.assertEqual({row["id"] for row in selected}, set(identifiers))
                self.assertTrue(
                    all(row["selector"]["kind"] != "rust-common" for row in selected)
                )

    def test_catalogue_binds_reference_and_transitively_read_framework_inputs(self):
        actual = {
            framework_path(row["path"], self.mapping)
            for row in self.rust["source_bindings"]
        }
        required = {
            framework_path(logical, self.mapping)
            for name in SUPPLY_IDS + RUNTIME_IDS
            for logical in indexed_names(self.legacy, self.references[name])
            if framework_path(logical, self.mapping) is not None
        }
        required.update(
            framework_path(name, self.mapping) for name in TRANSITIVE_INPUTS
        )
        self.assertNotIn(None, required)
        self.assertTrue(required.issubset(actual), sorted(required - actual))
        self.assertEqual(len(actual), len(self.rust["source_bindings"]))
        for name in required:
            with self.subTest(source=name):
                self.assertTrue((FRAMEWORK / name).is_file())

    def test_root_membership_and_legacy_counts_and_absent_go_reference_are_preserved(
        self,
    ):
        self.assertEqual(
            self.rust["connector_source_paths"], self.registry["source_policy"]["paths"]
        )
        self.assertEqual(len(self.rust["connector_source_paths"]), 359)
        self.assertEqual(len(self.rust["source_bindings"]), 130)
        bindings = {row["path"]: row["sha256"] for row in self.rust["source_bindings"]}
        for source in (
            "connector_native_tests/apache_startup.py",
            "connector_native_tests/lighttpd_rust_host_review.py",
            "connector_native_tests/lighttpd_rust_host_review_contract.py",
            "connector_native_tests/lighttpd_rust_host_review.contract.json",
            "tests/connector_adapter/test_apache_startup_workers.py",
            "tests/connector_adapter/test_nginx_original_phases.py",
        ):
            with self.subTest(startup_source=source):
                self.assertEqual(
                    bindings[PREFIX + source],
                    hashlib.sha256((FRAMEWORK / source).read_bytes()).hexdigest(),
                )
        for row in self.rust["executions"] + self.rust["offline_unit_exceptions"]:
            with self.subTest(execution=row["id"]):
                self.assertEqual(row["sources"], list(range(489)))
        self.assertTrue(
            {
                "modsecurity-connectors/nginx/src/buffered.rs",
                "modsecurity-connectors/nginx/src/response_output.rs",
                "modsecurity-connectors/nginx/src/response_output/tests.rs",
                "modsecurity-connectors/nginx/src/response_output/tests_v3.rs",
                "modsecurity-connectors/nginx/src/response_output/tests_v3_header.rs",
                "modsecurity-core/src/phase_release.rs",
                "modsecurity-core/src/phase_release/tests.rs",
                "modsecurity-connectors/apache/src/buffered.rs",
                "modsecurity-connectors/apache/src/buffered/tests.rs",
                "modsecurity-connectors/apache/src/ffi/buffered.rs",
                "modsecurity-connectors/apache/src/engine.rs",
                "modsecurity-connectors/apache/src/engine/client.rs",
                "modsecurity-connectors/apache/src/engine/client/tests.rs",
                "modsecurity-connectors/apache/src/engine/data.rs",
                "modsecurity-connectors/apache/src/engine_tests.rs",
                "modsecurity-connectors/engvoyext_proc/src/worker_pool/composite.rs",
                "modsecurity-connectors/engvoyext_proc/src/worker_pool/composite_quotas.rs",
                "modsecurity-connectors/engvoyext_proc/src/worker_pool/composite_routes.rs",
                "modsecurity-connectors/engvoyext_proc/src/worker_pool/io_gate.rs",
                "modsecurity-connectors/engvoyext_proc/tests/composite_pool.rs",
                "modsecurity-connectors/engvoyext_proc/tests/composite_pool/fixture.rs",
                "modsecurity-connectors/engvoyext_proc/tests/composite_worker.rs",
                "modsecurity-connectors/engvoyext_proc/tests/composite_worker/fixture.rs",
                "modsecurity-connectors/traefik/src/engine_request.rs",
                "modsecurity-connectors/traefik/src/engine_request/payload.rs",
                "modsecurity-connectors/traefik/src/engine_request/tests.rs",
                "modsecurity-connectors/traefik/src/engine_response.rs",
                "modsecurity-connectors/traefik/src/engine_response/payload.rs",
                "modsecurity-connectors/traefik/src/engine_response/tests.rs",
                "modsecurity-connectors/traefik/tests/engine_response.rs",
                "modsecurity-connectors/traefik/tests/engine_response/fixture.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/Cargo.lock",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/Cargo.toml",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/budget.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/config.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/context.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/guest.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/lib.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/main.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/metadata.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/session.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/tests.rs",
                "modsecurity-connectors/traefik/wasm-mse1-handoff/src/transport.rs",
            }.issubset(self.rust["connector_source_paths"])
        )
        self.assertEqual(len(self.legacy["executions"]), 70)
        self.assertEqual(
            sum(len(row["cases"]) for row in self.legacy["executions"]), 92
        )
        self.assertEqual(len(self.legacy["source_bindings"]), 494)
        self.assertEqual(len(self.legacy["connector_source_paths"]), 79)
        self.assertEqual(active.HARD_CASE_LIMIT, 100)
        self.assertNotIn("supply.newer-go-preserved", self.rows)
        self.assertEqual(
            [
                case["id"]
                for case in self.references["supply.newer-go-preserved"]["cases"]
            ],
            [
                "supply.newer-go-preserved.check-mode",
                "supply.newer-go-preserved.apply-requirements-mode",
            ],
        )
        self.assertNotIn(
            "scripts/update-go-components.py", self.rust["connector_source_paths"]
        )

    def test_closed_registry_admits_the_real_seven_preserved_controls(self):
        core, specialists = self.full_registry_fixture()
        active._validate_rust_contract_executions(core, specialists)
        self.assertEqual(len(active._inventory_case_ids(core + specialists)), 14)

    def test_closed_registry_rejects_relabelled_groups_selectors_and_case_ids(self):
        for field in ("groups", "selector", "cases"):
            with self.subTest(field=field):
                core, specialists = self.full_registry_fixture()
                row = next(
                    item for item in core if item["id"] == "runtime-path.python-allowed"
                )
                if field == "groups":
                    row[field] = ["common"]
                elif field == "selector":
                    row[field] = {
                        "kind": "native",
                        "script": RUNTIME_SCRIPT,
                        "args": ["shell-allowed"],
                    }
                else:
                    row[field][0]["id"] = "runtime-path.shell-allowed.case"
                with self.assertRaises(active.InventoryError):
                    active._validate_rust_contract_executions(core, specialists)

    def test_duplicate_execution_and_wrong_specialist_partition_are_rejected(self):
        core, specialists = self.full_registry_fixture()
        with self.assertRaises(active.InventoryError):
            active._inventory_case_ids(core + specialists + [copy.deepcopy(core[0])])
        raw = b"synthetic canonical inventory"
        contract = products.ProductContract(
            products.RUST_CONTRACT,
            None,
            "b" * 40,
            "b" * 40,
            inventory_bytes=raw,
            required_core_case_ids=tuple(name + ".case" for name in EXPECTED_CORE_IDS),
            specialist_case_ids=(OVERFLOW_ID + ".case",),
            combination_mode="standard",
            standard_combination=True,
        )
        with self.assertRaises(products.ProductContractError):
            products.build_product_admission(
                contract,
                (),
                (),
                hashlib.sha256(raw).hexdigest(),
                tuple(core + specialists),
                tuple(name + ".case" for name in EXPECTED_CORE_IDS)
                + (OVERFLOW_ID + ".case",),
                (),
            )


class RustInfrastructureControllerTests(unittest.TestCase):
    """Fault-injection controller units, never canonical admission or host receipts."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.context = ConnectorContext(
            self.root / "product", self.root / "framework", "a" * 40, "h1", self.root
        )
        self.context.connector.mkdir()
        self.context.tests.mkdir()
        self.counter = 0

    def inventory(self, row, development=None):
        raw = b"unit captured catalogue"
        contract = products.ProductContract(
            products.RUST_CONTRACT,
            self.context,
            "b" * 40,
            "b" * 40 if development is None else "c" * 40,
            inventory_bytes=raw,
            required_core_case_ids=(row["cases"][0]["id"],),
            combination_mode="standard" if development is None else "development",
            standard_combination=development is None,
            development_framework_revision=development,
        )
        digest = hashlib.sha256(raw).hexdigest()
        case_ids = tuple(case["id"] for case in row["cases"])
        admission = products.ProductAdmission(
            contract,
            (),
            (),
            digest,
            case_ids,
            (),
            ((row["id"], products._canonical(row)),),
        )
        return active.Inventory(
            self.context.connector,
            digest,
            (row,),
            case_ids,
            path=contract.inventory_path,
            product_contract=contract,
            product_admission=admission,
        )

    def runtime_row(self, scenario="python-allowed"):
        name = "runtime-path." + scenario
        return {
            "id": name,
            "groups": ["runtime-path-policy"],
            "sources": {},
            "selector": {
                "kind": "native",
                "script": RUNTIME_SCRIPT,
                "args": [scenario],
            },
            "cases": [
                {
                    "id": name + ".case",
                    "requirement": "unit controller",
                    "profiles": ["parent-infrastructure"],
                }
            ],
        }

    def run_row(self, row, *, development=None, code=0, record=None, mutate=None):
        inventory = self.inventory(row, development)
        self.counter += 1
        output = self.root / ("output-" + str(self.counter))
        output.mkdir(mode=0o700)
        script = self.context.tests / "captured-policy.sh"
        script.write_text("unit-only collector source\n")
        calls = []

        def child(command, cwd, environment, stream, timeout):
            calls.append((command, cwd, environment, timeout))
            if record is None:
                stream.write("unit native result\n")
            else:
                stream.write("ACTIVE_TEST_RESULT=" + json.dumps(record) + "\n")
            return code

        if mutate is not None:
            mutate(row)
        with (
            mock.patch.object(products, "recheck_product_admission"),
            mock.patch.object(
                products, "owned_source_path", return_value=("framework", script)
            ),
            mock.patch.object(active, "_run_child", side_effect=child),
            redirect_stdout(io.StringIO()),
        ):
            result = active.run_execution(inventory, row, output, False, True)
        return result, calls, script

    def test_standard_runtime_child_receives_fixed_product_and_expectation(self):
        row = self.runtime_row()
        original = copy.deepcopy(row["selector"])
        result, calls, script = self.run_row(row)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            calls[0][0],
            [
                "sh",
                str(script),
                "python-allowed",
                "--product-contract",
                products.RUST_CONTRACT,
                "--expected-product-contract",
                products.RUST_CONTRACT,
            ],
        )
        self.assertEqual(row["selector"], original)
        self.assertEqual(calls[0][3], 600)

    def test_development_child_retains_the_exact_captured_selected_framework_sha(self):
        result, calls, _ = self.run_row(
            self.runtime_row("shell-allowed"), development="b" * 40
        )
        self.assertEqual(result["status"], "passed")
        self.assertEqual(
            calls[0][0][-2:], ["--development-framework-revision", "b" * 40]
        )
        self.assertEqual(calls[0][2]["FRAMEWORK_REVISION"], "b" * 40)

    def test_ambient_environment_cannot_change_captured_product_context_or_development_sha(
        self,
    ):
        with mock.patch.dict(
            os.environ,
            {
                "CONNECTOR_ROOT": "/foreign/product",
                "TEST_ROOT": "/foreign/framework",
                "FRAMEWORK_ROOT": "/foreign/framework",
                "FRAMEWORK_REVISION": "f" * 40,
                "CONNECTOR_TEST_PROFILE": "foreign",
                "PRODUCT_CONTRACT": "legacy-c",
                "CONNECTOR_TEST_PRODUCT_CONTRACT": "legacy-c",
                "RUST_COMMON_DEVELOPMENT_FRAMEWORK_REVISION": "f" * 40,
            },
        ):
            _, calls, script = self.run_row(self.runtime_row(), development="b" * 40)
        command, cwd, environment, _ = calls[0]
        self.assertEqual(
            command,
            [
                "sh",
                str(script),
                "python-allowed",
                "--product-contract",
                products.RUST_CONTRACT,
                "--expected-product-contract",
                products.RUST_CONTRACT,
                "--development-framework-revision",
                "b" * 40,
            ],
        )
        self.assertEqual(cwd, self.context.connector)
        self.assertEqual(environment["CONNECTOR_ROOT"], str(self.context.connector))
        self.assertEqual(environment["TEST_ROOT"], str(self.context.tests))
        self.assertEqual(environment["FRAMEWORK_ROOT"], str(self.context.tests))
        self.assertEqual(environment["CONNECTOR_TEST_PROFILE"], "h1")

    def test_other_rust_native_collector_keeps_its_original_argument_vector(self):
        row = self.runtime_row()
        row.update(id="workflow-fixture.safe", groups=["workflow-fixtures"])
        row["selector"] = {
            "kind": "native",
            "script": "ci/checks/security/check-workflow-fixture.sh",
            "args": ["safe"],
        }
        row["cases"][0]["id"] = "workflow-fixture.safe.case"
        _, calls, script = self.run_row(row, development="b" * 40)
        self.assertEqual(calls[0][0], ["sh", str(script), "safe"])

    def test_unselected_source_recheck_failure_starts_no_child_or_output(self):
        row = self.runtime_row()
        inventory = self.inventory(row)
        output = self.root / "unstarted"
        with (
            mock.patch.object(
                products,
                "recheck_product_admission",
                side_effect=products.ProductContractError("unselected source changed"),
            ),
            mock.patch.object(active, "_run_child") as child,
            self.assertRaises(products.ProductContractError),
        ):
            active.run_execution(inventory, row, output, False, True)
        child.assert_not_called()
        self.assertFalse(output.exists())

    def test_mutated_admitted_selector_is_refused_before_any_child(self):
        row = self.runtime_row()
        with (
            mock.patch.object(active, "_run_child") as child,
            self.assertRaises(active.InventoryError),
        ):
            self.run_row(
                row, mutate=lambda value: value["selector"]["args"].append("--foreign")
            )
        child.assert_not_called()

    def test_nonzero_native_exit_cannot_satisfy_an_infrastructure_case(self):
        with self.assertRaises(active.ExecutionFailure) as failure:
            self.run_row(self.runtime_row(), code=9)
        self.assertEqual(failure.exception.result["exit_code"], 9)
        self.assertNotEqual(failure.exception.result["status"], "passed")

    def test_supply_receipt_requires_exactly_one_started_method_without_skips_or_expected_failure(
        self,
    ):
        row = next(
            copy.deepcopy(item)
            for item in catalogue("active-cases.json")["executions"]
            if item["id"] == SUPPLY_IDS[0]
        )
        row["sources"] = {}
        target = row["selector"]["target"]
        valid = {
            "discovered_ids": [target],
            "started_ids": [target],
            "method_started": True,
            "tests_run": 1,
            "subcases": 0,
            "skips": 0,
            "expected_failures": 0,
        }
        result, _, _ = self.run_row(row, record=valid)
        self.assertEqual(result["status"], "passed")
        for changes in (
            {"tests_run": 0},
            {"method_started": False},
            {"skips": 1},
            {"expected_failures": 1},
        ):
            with (
                self.subTest(observed=changes),
                self.assertRaises(active.ExecutionFailure),
            ):
                self.run_row(copy.deepcopy(row), record={**valid, **changes})


if __name__ == "__main__":
    unittest.main()
