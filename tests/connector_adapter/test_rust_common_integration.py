"""Receipt selection guards for the explicit Rust Common combination."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework import connector_integration as integration
from modsecurity_test_framework import rust_common_integration as rust


class RustCommonSummaryGuards(unittest.TestCase):
    def setUp(self):
        self.ids = [
            "common.header-valid-length",
            "common.header-duplicate-length",
            "rust.common.header-overflow-length",
        ]
        self.expected = {
            "schema_version": 1,
            "product_contract_id": "rust-product-v1",
            "product_admission": {"contract_id": "rust-product-v1", "mode": "development"},
            "connector_root": "/admitted/connector",
            "test_root": "/admitted/connector/modules/ModSecurity-test-Framework",
            "connector_revision": "a" * 40,
            "framework_revision": "b" * 40,
            "profile": "rust-common",
            "inventory_sha256": "c" * 64,
            "selected_execution_ids": self.ids,
            "selected_case_ids": [value + ".case" for value in self.ids],
        }
        self.summary = {
            **copy.deepcopy(self.expected),
            "output_directory": "/private/results/active-tests-proof",
            "results": [
                {
                    "execution_id": value,
                    "case_ids": [value + ".case"],
                    "status": "passed",
                    "exit_code": 0,
                    "log": value + ".log",
                }
                for value in self.ids
            ],
        }

    def validate(self, summary=None, expected=None):
        return rust.validate_summary(
            self.summary if summary is None else summary,
            self.expected if expected is None else expected,
            output_directory="/private/results/active-tests-proof",
        )

    def test_exact_two_original_and_one_specialist_results_are_retained(self):
        self.assertEqual(self.validate(), self.summary["results"])

    def test_legacy_or_forged_product_binding_cannot_satisfy_rust_probe(self):
        for key, value in [
            ("product_contract_id", "legacy-c"),
            ("product_admission", {"contract_id": "rust-product-v1", "mode": "recorded-pin"}),
            ("connector_revision", "d" * 40),
            ("framework_revision", "e" * 40),
            ("inventory_sha256", "f" * 64),
            ("profile", "h1"),
        ]:
            with self.subTest(key=key):
                forged = copy.deepcopy(self.summary)
                forged[key] = value
                with self.assertRaises(integration.IntegrationError):
                    self.validate(forged)

    def test_an_empty_or_non_rust_expected_contract_is_rejected(self):
        for expected in ({}, {**self.expected, "product_contract_id": "legacy-c"}):
            with self.subTest(expected=expected):
                with self.assertRaises(integration.IntegrationError):
                    self.validate(expected=expected)

    def test_summary_cannot_replace_boolean_admission_fields_with_integers(self):
        self.expected["product_admission"]["standard_combination"] = False
        self.summary["product_admission"]["standard_combination"] = 0
        with self.assertRaises(integration.IntegrationError):
            self.validate()

    def test_no_missing_extra_or_duplicate_actual_execution_is_accepted(self):
        for rows in (
            [],
            self.summary["results"][:2],
            self.summary["results"] + [self.summary["results"][0]],
            [self.summary["results"][0]] * 3,
        ):
            with self.subTest(rows=len(rows)):
                forged = copy.deepcopy(self.summary)
                forged["results"] = rows
                with self.assertRaises(integration.IntegrationError):
                    self.validate(forged)

    def test_pass_text_does_not_override_nonzero_missing_or_boolean_exit(self):
        for value in (1, -9, None, False, "0"):
            with self.subTest(exit_code=value):
                forged = copy.deepcopy(self.summary)
                forged["results"][0]["exit_code"] = value
                with self.assertRaises(integration.IntegrationError):
                    self.validate(forged)

    def test_failed_or_blocked_result_does_not_satisfy_the_probe(self):
        for value in ("failed", "blocked", "skipped", "timed_out", "PASS", True):
            with self.subTest(status=value):
                forged = copy.deepcopy(self.summary)
                forged["results"][0]["status"] = value
                with self.assertRaises(integration.IntegrationError):
                    self.validate(forged)

    def test_wrong_extra_or_missing_case_is_rejected(self):
        for cases in ([], ["forged.case"], self.expected["selected_case_ids"]):
            with self.subTest(cases=cases):
                forged = copy.deepcopy(self.summary)
                forged["results"][0]["case_ids"] = cases
                with self.assertRaises(integration.IntegrationError):
                    self.validate(forged)

    def test_unrelated_or_traversing_log_is_rejected(self):
        for value in ("other.log", "../common.header-valid-length.log", "/external/log"):
            with self.subTest(log=value):
                forged = copy.deepcopy(self.summary)
                forged["results"][0]["log"] = value
                with self.assertRaises(integration.IntegrationError):
                    self.validate(forged)

    def test_another_output_directory_cannot_supply_results(self):
        forged = copy.deepcopy(self.summary)
        forged["output_directory"] = "/another/private/output"
        with self.assertRaises(integration.IntegrationError):
            self.validate(forged)

    def test_a_forged_expected_selection_cannot_drop_the_overflow_specialist(self):
        expected = copy.deepcopy(self.expected)
        expected["selected_execution_ids"] = self.ids[:2]
        expected["selected_case_ids"] = expected["selected_case_ids"][:2]
        with self.assertRaises(integration.IntegrationError):
            self.validate(expected=expected)


class RustCommonNoticeGuards(unittest.TestCase):
    def setUp(self):
        self.case_id = "common.header-valid-length.case"
        self.notice = {
            "schema_version": 1,
            "product_contract_id": "rust-product-v1",
            "case_id": self.case_id,
            "status": "passed",
            "native_waf_transactions": 0,
            "receipt_path": "/private/results/common-case/receipt.json",
            "receipt_sha256": "a" * 64,
        }

    def validate(self, value=None, *, case_id=None):
        value = self.notice if value is None else value
        return rust.validate_notice(json.dumps(value).encode(),
                                    case_id=self.case_id if case_id is None else case_id)

    def test_exact_zero_native_case_notice_is_retained(self):
        self.assertEqual(self.validate(), self.notice)

    def test_unknown_expected_case_cannot_authorize_another_notice(self):
        value = {**self.notice, "case_id": "forged.case"}
        with self.assertRaises(integration.IntegrationError):
            self.validate(value, case_id="forged.case")

    def test_extra_missing_or_non_object_notice_is_rejected(self):
        missing = dict(self.notice)
        missing.pop("receipt_sha256")
        for value in (missing, {**self.notice, "extra": True}, [], None, "passed"):
            with self.subTest(value=value):
                raw = json.dumps(value).encode()
                with self.assertRaises(integration.IntegrationError):
                    rust.validate_notice(raw, case_id=self.case_id)

    def test_bad_product_status_native_count_or_schema_is_rejected(self):
        variants = [
            ("product_contract_id", "legacy-c"), ("status", "PASS"),
            ("case_id", "common.header-duplicate-length.case"),
            ("schema_version", True), ("schema_version", 2),
            ("native_waf_transactions", False), ("native_waf_transactions", 1),
        ]
        for key, value in variants:
            with self.subTest(key=key, value=value):
                with self.assertRaises(integration.IntegrationError):
                    self.validate({**self.notice, key: value})

    def test_noncanonical_path_or_digest_is_rejected(self):
        variants = [
            ("receipt_path", "relative/receipt.json"),
            ("receipt_path", "/private/results/../outside/receipt.json"),
            ("receipt_path", "/private//results/receipt.json"),
            ("receipt_sha256", "a" * 63), ("receipt_sha256", "A" * 64),
        ]
        for key, value in variants:
            with self.subTest(key=key, value=value):
                with self.assertRaises(integration.IntegrationError):
                    self.validate({**self.notice, key: value})

    def test_duplicate_keys_multiple_values_and_nonfinite_json_are_rejected(self):
        cases = [b'{"duplicate":1,"duplicate":2}', b'{} {}', b'{"x":NaN}',
                 b'\xff', b'', b' ' * 16385]
        for raw in cases:
            with self.subTest(raw=raw[:32]):
                with self.assertRaises(integration.IntegrationError):
                    rust.validate_notice(raw, case_id=self.case_id)

    def test_excessively_nested_json_is_rejected_as_an_integration_error(self):
        with self.assertRaises(integration.IntegrationError):
            rust.validate_notice(b"[" * 2000 + b"0" + b"]" * 2000, case_id=self.case_id)


class RustCommonControllerGuards(unittest.TestCase):
    def test_rust_probe_requires_explicit_tools_before_creating_a_clone(self):
        with mock.patch.object(integration, "physical_directory") as physical, \
                mock.patch.object(integration.tempfile, "mkdtemp") as create, \
                mock.patch.object(integration, "git") as git:
            with self.assertRaisesRegex(integration.IntegrationError, "explicit.*tool|tool.*explicit"):
                integration.verify_combination(
                    connector_source=Path("/unread/connector"), framework_source=Path("/unread/framework"),
                    connector_revision="a" * 40, output_root=Path("/unread/results"),
                    python=Path(os.sys.executable), profile="rust-common",
                )
            physical.assert_not_called()
            create.assert_not_called()
            git.assert_not_called()

    def test_legacy_profile_cannot_receive_rust_tool_configuration(self):
        with mock.patch.object(integration, "physical_directory") as physical, \
                mock.patch.object(integration.tempfile, "mkdtemp") as create:
            with self.assertRaises(integration.IntegrationError):
                integration.verify_combination(
                    connector_source=Path("/unread/connector"), framework_source=Path("/unread/framework"),
                    connector_revision="a" * 40, output_root=Path("/unread/results"),
                    python=Path(os.sys.executable), profile="h1", rust_tools=object(),
                )
            physical.assert_not_called()
            create.assert_not_called()

    def test_partial_or_make_unsafe_tools_are_rejected_without_a_child(self):
        for cargo, rustc, home, release, host in (
            ("relative/cargo", "/physical/rustc", "/physical/home", "1.90.0", "x86_64-unknown-linux-gnu"),
            ("/physical/$(touch)/cargo", "/physical/rustc", "/physical/home", "1.90.0", "x86_64-unknown-linux-gnu"),
            ("/physical/cargo", "/physical/rustc", "/physical/home", "stable", "x86_64-unknown-linux-gnu"),
            ("/physical/cargo", "/physical/rustc", "/physical/home", "1.90.0", "host with spaces"),
        ):
            with self.subTest(cargo=cargo, release=release, host=host), \
                    mock.patch.object(integration.subprocess, "Popen") as child:
                tools = rust.RustToolchain(Path(cargo), Path(rustc), Path(home), release, host)
                with self.assertRaises(integration.IntegrationError):
                    tools.validate()
                child.assert_not_called()


class RustCommonCompositionGuards(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name)
        self.parent = self.output / "connector"
        self.parent.mkdir()
        self.command = ["make", "--no-print-directory", "-C", str(self.parent),
                        "test-rust-common-framework-probe", "PYTHON=" + os.sys.executable]

    def completed(self, _command, _environment, stdout, _stderr, *, timeout, observation):
        self.observed_timeout = timeout
        observation.update(cwd="/", pid=123, process_group_id=123, exit_code=0,
                           process_group_gone=True, unexpected_descendants=[], reaped_descendants=[])
        stdout.write(b"completed actual stage fixture\n")
        return 0

    def test_fixed_three_case_probe_composes_existing_case_bounds(self):
        with mock.patch("modsecurity_test_framework.common_stage.run_stage", self.completed), \
                mock.patch.object(integration, "run_logged") as legacy:
            value = rust.run_parent_probe(self.command, self.parent, {}, self.output)
        self.assertEqual(value["execution_ids"], list(rust.EXECUTIONS))
        self.assertEqual(value["per_execution_timeout_seconds"], 600)
        self.assertEqual(self.observed_timeout, 600 * len(rust.EXECUTIONS))
        self.assertEqual(value["status"], "passed")
        self.assertTrue(value["stage"]["process_group_gone"])
        legacy.assert_not_called()

    def test_generic_single_probe_timeout_stays_bounded_at_180_seconds(self):
        with mock.patch.object(integration.subprocess, "Popen") as child:
            with self.assertRaises(integration.IntegrationError):
                integration.run_logged(["unused"], self.parent, {}, self.output,
                                       "legacy", timeout_seconds=181)
        child.assert_not_called()

    def test_composite_timeout_is_failed_and_retains_its_cleanup_record(self):
        def timed_out(command, _environment, _stdout, _stderr, *, timeout, observation):
            observation.update(cwd="/", pid=123, process_group_id=123, exit_code=None,
                               process_group_gone=True, unexpected_descendants=[], reaped_descendants=[])
            raise subprocess.TimeoutExpired(command, timeout)

        with mock.patch("modsecurity_test_framework.common_stage.run_stage", timed_out):
            with self.assertRaises(integration.IntegrationError):
                rust.run_parent_probe(self.command, self.parent, {}, self.output)
        value = json.loads((self.output / "parent-make.supervision.json").read_text())
        self.assertEqual(value["status"], "failed")
        self.assertTrue(value["stage"]["process_group_gone"])

    def test_another_make_target_cannot_reuse_the_rust_composition_budget(self):
        self.command[4] = "unrelated-target"
        with mock.patch("modsecurity_test_framework.common_stage.run_stage") as child:
            with self.assertRaises(integration.IntegrationError):
                rust.run_parent_probe(self.command, self.parent, {}, self.output)
        child.assert_not_called()


class RustCommonFileGuards(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name)
        self.output.chmod(0o700)
        summary = RustCommonSummaryGuards()
        summary.setUp()
        self.expected = summary.expected
        self.summary = summary.summary
        self.engine = self.output / "active-tests-proof"
        self.engine.mkdir(mode=0o700)
        self.summary["output_directory"] = str(self.engine)
        self.save_summary()
        for row in self.summary["results"]:
            notice = {"schema_version": 1, "product_contract_id": "rust-product-v1",
                      "case_id": row["case_ids"][0], "status": "passed", "native_waf_transactions": 0,
                      "receipt_path": str(self.output / ("common-rust-" + row["execution_id"]) / "summary.json"),
                      "receipt_sha256": "a" * 64}
            self.write(self.engine / row["log"], notice)

    def write(self, path, value):
        path.write_text(json.dumps(value) + "\n")
        path.chmod(0o600)

    def save_summary(self):
        self.write(self.engine / "summary.json", self.summary)

    def consume(self):
        return rust.consume_probe_results(self.output, self.expected, capture={
            "source_binding": {}, "tools": {}, "fixture_projection": {},
        }, rust_version="1.90.0", rust_host="x86_64-unknown-linux-gnu")

    def test_notice_cannot_read_a_receipt_outside_the_owned_output(self):
        first = self.summary["results"][0]
        path = self.engine / first["log"]
        notice = json.loads(path.read_text())
        notice["receipt_path"] = "/outside/summary.json"
        self.write(path, notice)
        with self.assertRaisesRegex(integration.IntegrationError, "contained|owned"):
            self.consume()

    def test_linked_or_unrelated_case_receipt_is_rejected(self):
        first = self.summary["results"][0]
        notice = json.loads((self.engine / first["log"]).read_text())
        receipt = Path(notice["receipt_path"])
        receipt.parent.mkdir(mode=0o700)
        receipt.symlink_to(self.engine / "summary.json")
        with self.assertRaises(integration.IntegrationError):
            self.consume()

    def test_a_case_receipt_must_match_its_notice_digest(self):
        first = self.summary["results"][0]
        notice = json.loads((self.engine / first["log"]).read_text())
        receipt = Path(notice["receipt_path"])
        receipt.parent.mkdir(mode=0o700)
        self.write(receipt, {"status": "PASS"})
        with self.assertRaisesRegex(integration.IntegrationError, "identity|digest"):
            self.consume()

    def test_symlinked_or_multiple_engine_summaries_are_rejected(self):
        (self.output / "active-tests-other").mkdir(mode=0o700)
        with self.assertRaises(integration.IntegrationError):
            self.consume()
        (self.output / "active-tests-other").rmdir()
        (self.engine / "summary.json").unlink()
        (self.engine / "summary.json").symlink_to(self.engine / self.summary["results"][0]["log"])
        with self.assertRaises(integration.IntegrationError):
            self.consume()

    def test_shared_or_linked_tool_bytes_cannot_be_a_measured_artifact(self):
        tool = self.output / "tool"
        tool.write_bytes(b"\x7fELFartifact-fixture")
        tool.chmod(0o775)
        with self.assertRaises(integration.IntegrationError):
            rust.artifact_record(tool)
        tool.chmod(0o755)
        record = rust.artifact_record(tool)
        self.assertEqual(record, {"path": str(tool), "sha256": hashlib.sha256(tool.read_bytes()).hexdigest()})
        linked = self.output / "linked-tool"
        linked.symlink_to(tool)
        with self.assertRaises(integration.IntegrationError):
            rust.artifact_record(linked)
        self.assertEqual(tool.stat().st_uid, os.geteuid())


class RustCommonReceiptGuards(unittest.TestCase):
    def setUp(self):
        summary = RustCommonSummaryGuards()
        summary.setUp()
        self.expected = summary.expected
        self.directory = "/private/results/common-rust-case"
        self.tools = {name: {"path": "/trusted/bin/" + name, "sha256": "d" * 64}
                      for name in ("cargo", "rustc", "cargo-fmt", "rustfmt",
                                   "cargo-clippy", "clippy-driver")}
        self.binding = {"connector_revision": "a" * 40, "framework_revision": "b" * 40,
                        "connector_rust_source_sha256": "e" * 64,
                        "framework_source_sha256": "f" * 64,
                        "connector_worktree_dirty": True, "framework_worktree_dirty": False}
        self.projection = {
            "source": {name: "a" * 64 for name in ("Cargo.toml", "Cargo.lock", "src/main.rs")},
            "projected": {name: "b" * 64 for name in ("Cargo.toml", "Cargo.lock", "src/main.rs")},
            "core_path": "/admitted/connector/modsecurity-core", "only_core_path_changed": True,
            "graph": {"packages": 16, "registry_packages": 14,
                      "registry_identities_match_parent": True},
        }
        self.case_id = rust.EXECUTIONS[0] + ".case"
        self.receipt = self.receipt_for("valid-length", rust.EXECUTIONS[0], 1, 42)

    def receipt_for(self, scenario, execution, status, length):
        case_id = execution + ".case"
        observed = {"case_id": case_id, "status": "passed", "compatibility_status": status,
                    "compatibility_length": length, "usize_bits": struct.calcsize("P") * 8,
                    "native_waf_transactions": 0,
                    "function": "modsecurity_core::headers::parse_content_length"}
        raw = json.dumps(observed, sort_keys=True) + "\n"
        manifest = self.directory + "/fixture/Cargo.toml"
        cargo = "/trusted/bin/cargo"
        stages = [
            ("rustc-version", ["/trusted/bin/rustc", "--version", "--verbose"]),
            ("cargo-version", [cargo, "--version", "--verbose"]),
            ("fixture-format", [cargo, "fmt", "--manifest-path", manifest, "--", "--check"]),
            ("fixture-clippy", [cargo, "clippy", "--offline", "--locked", "--manifest-path",
                                manifest, "--all-targets", "--", "-Dwarnings"]),
            ("fixture-build", [cargo, "build", "--offline", "--locked", "--manifest-path", manifest]),
            ("case-" + scenario, [self.directory + "/target/debug/common-header-case-fixture", scenario]),
        ]
        return {
            "schema_version": 1, "profile": "rust-common", "status": "PASS", "exit_code": 0,
            "source_binding": copy.deepcopy(self.binding),
            "product_admission": copy.deepcopy(self.expected["product_admission"]),
            "native_waf_transactions": 0, "native_waf_events": 0, "case_ids": [case_id],
            "checks": [{"case_id": case_id, "execution_id": execution, "scenario": scenario,
                        "status": "PASS", "observed": observed, "raw_stdout": raw,
                        "stdout_path": self.directory + "/case-" + scenario + ".stdout",
                        "stdout_sha256": hashlib.sha256(raw.encode()).hexdigest(),
                        "stderr_sha256": hashlib.sha256(b"").hexdigest()}],
            "stages": [{"name": name, "argv": argv, "exit_code": 0, "cwd": "/",
                        "process_group_gone": True, "pid": 110 + index,
                        "process_group_id": 110 + index, "reaped_descendants": [],
                        "unexpected_descendants": []} for index, (name, argv) in enumerate(stages)],
            "cleanup": {"stage_supervision_completed": True},
            "artifacts": {**copy.deepcopy(self.tools), "fixture": {
                "path": self.directory + "/target/debug/common-header-case-fixture", "sha256": "c" * 64}},
            "fixture_projection": copy.deepcopy(self.projection),
            "tool_versions": {name: {"release": "1.90.0", "host": "x86_64-unknown-linux-gnu",
                                     "stdout_sha256": "d" * 64} for name in ("cargo", "rustc")},
        }

    def validate(self, receipt=None, *, case_id=None):
        return rust.validate_receipt(
            self.receipt if receipt is None else receipt, self.expected,
            case_id=self.case_id if case_id is None else case_id,
            receipt_directory=self.directory, tool_records=self.tools, source_binding=self.binding,
            fixture_projection=self.projection, rust_version="1.90.0",
            rust_host="x86_64-unknown-linux-gnu",
        )

    def test_all_three_actual_original_or_specialist_cases_validate(self):
        for scenario, execution, status, length in (
            ("valid-length", rust.EXECUTIONS[0], 1, 42),
            ("duplicate-length", rust.EXECUTIONS[1], -1, (1 << (struct.calcsize("P") * 8)) - 1),
            ("overflow-length", rust.EXECUTIONS[2], -1, (1 << (struct.calcsize("P") * 8)) - 1),
        ):
            with self.subTest(scenario=scenario):
                value = self.receipt_for(scenario, execution, status, length)
                self.assertEqual(self.validate(value, case_id=execution + ".case"), value["checks"][0])

    def test_foreign_source_admission_fixture_or_tool_is_rejected(self):
        variants = [
            ("source_binding", {**self.binding, "framework_revision": "c" * 40}),
            ("product_admission", {"contract_id": "legacy-c"}),
            ("fixture_projection", {**self.projection, "only_core_path_changed": False}),
            ("artifacts", {**self.receipt["artifacts"], "cargo": self.tools["rustc"]}),
        ]
        for key, value in variants:
            with self.subTest(key=key):
                with self.assertRaises(integration.IntegrationError):
                    self.validate({**self.receipt, key: value})

    def test_success_text_cannot_replace_actual_exit_case_or_zero_native_evidence(self):
        for key, value in (("status", "FAIL"), ("exit_code", False), ("exit_code", 1),
                           ("schema_version", True), ("native_waf_transactions", 1),
                           ("native_waf_events", False), ("case_ids", []), ("checks", [])):
            with self.subTest(key=key, value=value):
                with self.assertRaises(integration.IntegrationError):
                    self.validate({**self.receipt, key: value})

    def test_duplicate_extra_missing_failed_or_unsupervised_stage_is_rejected(self):
        original = self.receipt["stages"]
        variants = [original[:-1], original + [original[0]], [original[0]] * 6]
        for key, value in (("exit_code", 2), ("exit_code", False), ("cwd", "/var/tmp"),
                           ("process_group_gone", False), ("argv", ["cargo", "build"])):
            changed = copy.deepcopy(original)
            changed[0][key] = value
            variants.append(changed)
        for stages in variants:
            with self.subTest(stages=stages):
                with self.assertRaises(integration.IntegrationError):
                    self.validate({**self.receipt, "stages": stages})

    def test_unmeasured_or_wrong_compiler_version_or_host_is_rejected(self):
        for key, value in (("release", "1.100.1"), ("host", "aarch64-unknown-linux-gnu"),
                           ("stdout_sha256", "a" * 63)):
            changed = copy.deepcopy(self.receipt)
            changed["tool_versions"]["cargo"][key] = value
            with self.subTest(key=key):
                with self.assertRaises(integration.IntegrationError):
                    self.validate(changed)

    def test_pass_flags_cannot_hide_a_contradictory_stage_cleanup_record(self):
        for key, value in (("unexpected_descendants", [127]), ("reaped_descendants", [127]),
                           ("cleanup_error", "OSError"), ("pid", True),
                           ("process_group_id", 999), ("unbound_field", "extra")):
            changed = copy.deepcopy(self.receipt)
            changed["stages"][0][key] = value
            with self.subTest(key=key):
                with self.assertRaises(integration.IntegrationError):
                    self.validate(changed)

    def test_forged_raw_case_or_stdout_identity_is_rejected(self):
        for key, value in (("raw_stdout", "{}\n"), ("stdout_sha256", "e" * 64),
                           ("stdout_path", "/outside/case.stdout"), ("stderr_sha256", "a" * 64),
                           ("observed", {}), ("scenario", "forged"), ("status", "FAIL")):
            changed = copy.deepcopy(self.receipt)
            changed["checks"][0][key] = value
            with self.subTest(key=key):
                with self.assertRaises(integration.IntegrationError):
                    self.validate(changed)

    def test_missing_cleanup_or_unrelated_compiled_artifact_is_rejected(self):
        for key, value in (("cleanup", {}), ("cleanup", {"stage_supervision_completed": 1}),
                           ("artifacts", self.tools)):
            with self.subTest(key=key):
                with self.assertRaises(integration.IntegrationError):
                    self.validate({**self.receipt, key: value})
        changed = copy.deepcopy(self.receipt)
        changed["artifacts"]["fixture"]["path"] = "/outside/unrelated-fixture"
        with self.assertRaises(integration.IntegrationError):
            self.validate(changed)


if __name__ == "__main__":
    unittest.main()
