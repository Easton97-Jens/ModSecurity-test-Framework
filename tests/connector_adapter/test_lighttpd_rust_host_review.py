"""Synthetic reader-contract tests only; no actual build or host acceptance."""

import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent
READER_ROOT = Path(__file__).resolve().parents[2] / "connector_native_tests"
spec = importlib.util.spec_from_file_location(
    "synthetic_fixture", ROOT / "_lighttpd_rust_host_review_fixture.py"
)
fixture_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture_module)


class RustHostReviewReaderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="synthetic-review-", dir=tempfile.gettempdir()
        )
        self.addCleanup(temporary.cleanup)
        self.fixture = fixture_module.Fixture(Path(temporary.name))
        spec = importlib.util.spec_from_file_location(
            "private_rust_host_review", READER_ROOT / "lighttpd_rust_host_review.py"
        )
        self.reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.reader)

    def select(self):
        f = self.fixture
        return self.reader.select_artifacts(f.path, f.sha256, f.context, f.binding)

    def rejected(self):
        with self.assertRaises(self.reader.ReviewError):
            self.select()

    def test_synthetic_complete_graph_selects_files_without_any_process_or_host_claim(
        self,
    ):
        with mock.patch(
            "subprocess.Popen",
            side_effect=AssertionError("pure reader must not run tools"),
        ):
            selected = self.select()
        self.assertEqual(
            selected["host"], Path(self.fixture.artifacts["lighttpd"]["path"])
        )
        self.assertEqual(selected["modules"], self.fixture.modules)
        self.assertEqual(
            selected["artifacts"]["module"], self.fixture.artifacts["rust_module"]
        )
        self.assertEqual(selected["host_hook_provider"], "rust-abi2")
        self.assertEqual(selected["review"]["profile"], "lighttpd-patched")
        self.assertIs(selected["host_qualification_from_build_review"], False)
        self.assertIs(selected["profile_acceptance_from_build_review"], False)
        self.assertTrue(len(selected["inputs"]) >= 340)

    def test_top_digest_is_required(self):
        self.fixture.sha256 = "0" * 64
        self.rejected()

    def test_legacy_c_review_cannot_be_substituted(self):
        self.fixture.review.update(
            review_type="legacy-c-patch",
            host_hook_provider="c-patch",
            external_host_patch_applied=True,
        )
        self.fixture.save()
        self.rejected()

    def test_no_tenth_public_or_internal_profile(self):
        self.fixture.review["profile"] = "lighttpd-rust-host-abi2"
        self.fixture.save()
        self.rejected()

    def test_ownership_or_http_promotion_flags_are_exact_booleans(self):
        for key in [
            "external_c_implementation_bytes_unchanged",
            "declaration_patch_applied",
            "external_host_patch_applied",
            "project_c_module_copied",
            "http_executed",
            "profile_qualified",
            "fallback_allowed",
        ]:
            with self.subTest(key=key):
                original = self.fixture.review[key]
                self.fixture.review[key] = int(original)
                self.fixture.save()
                self.rejected()
                self.fixture.review[key] = original
        self.fixture.save()

    def test_each_of_nine_typed_receipts_is_mandatory(self):
        for role in list(self.fixture.receipts):
            with self.subTest(role=role):
                original = self.fixture.review["receipts"].pop(role)
                self.fixture.save()
                self.rejected()
                self.fixture.review["receipts"][role] = original
        self.fixture.save()

    def test_intermediate_canary_or_elf58_is_not_actual_rebind(self):
        self.fixture.patch_role(
            "rebind",
            lambda doc: doc.update(
                schema="intermediate4450da7e", status="ELF58_READ_ONLY"
            ),
        )
        self.rejected()

    def test_receipt_upstream_hash_chain_must_match(self):
        self.fixture.patch_role(
            "final_link",
            lambda doc: doc["inputs"].__setitem__(
                "pure_c_delegates", self.fixture.receipts["source_objects"]
            ),
        )
        self.rejected()

    def test_typed_receipt_hash_drift_is_detected(self):
        Path(self.fixture.receipts["source_calls"]["path"]).write_bytes(b"{}\n")
        self.rejected()

    def test_source340_membership_and_live_bytes_are_verified(self):
        doc = json.loads(Path(self.fixture.source_manifest["path"]).read_text())
        Path(doc["members"][-1]["path"]).write_bytes(
            b"changed synthetic snapshot bytes\n"
        )
        self.rejected()

    def test_object58_is_exact_56_host_plus_two_dynamic_dsos(self):
        path = Path(self.fixture.object_manifests["original"]["path"])
        doc = json.loads(path.read_text())
        doc["members"][-1]["target"] = "lighttpd"
        record = self.fixture.json(path, doc)
        self.fixture.patch_role(
            "source_objects",
            lambda value: value["outputs"].__setitem__("object_manifest", record),
        )
        self.rejected()

    def test_generated_difference_count_is_exactly_41(self):
        self.fixture.patch_role(
            "generated_source",
            lambda doc: doc["details"].update(output_path_directive_replacements=40),
        )
        self.rejected()

    def test_generated_non_line_bytes_cannot_be_normalized_away(self):
        self.fixture.gen_reproduced.write_bytes(
            self.fixture.gen_reproduced.read_bytes().replace(
                b"int synthetic_0", b"int changed_0"
            )
        )
        record = fixture_module.ref(self.fixture.gen_reproduced)
        self.fixture.patch_role(
            "generated_source",
            lambda doc: doc["outputs"].__setitem__("reproduced_source", record),
        )
        self.rejected()

    def test_unreviewed_or_unrelocated_source_calls_are_not_pass(self):
        self.fixture.patch_role(
            "source_calls",
            lambda doc: doc["details"].update(unreviewed_calls=["unresolved"]),
        )
        self.rejected()

    def test_rebind23_does_not_accept_22_definitions(self):
        self.fixture.patch_role(
            "rebind", lambda doc: doc["details"]["definitions"].pop()
        )
        self.rejected()

    def test_pure_c6_requires_the_six_actual_alias_names(self):
        self.fixture.patch_role(
            "pure_c_delegates", lambda doc: doc["details"]["globalized_aliases"].pop()
        )
        self.rejected()

    def test_staticlib_export_count_does_not_replace_exact_names(self):
        self.fixture.patch_role(
            "rust_staticlib",
            lambda doc: doc["details"]["exports"].__setitem__(0, "foreign_export"),
        )
        self.rejected()

    def test_parent_module_requires_new_feature_and_actual_loader_entry(self):
        self.fixture.patch_role(
            "parent_module", lambda doc: doc["details"].update(feature="native-patched")
        )
        self.rejected()

    def test_final_link_requires_all_33_rust_exports_and_20_c_aliases(self):
        self.fixture.patch_role(
            "final_link", lambda doc: doc["details"]["genuine_c_aliases"].pop()
        )
        self.rejected()

    def test_both_dynamic_dso_link_receipts_are_required(self):
        self.fixture.patch_role(
            "final_link", lambda doc: doc["outputs"]["links"].pop("mod_proxy.so")
        )
        self.rejected()

    def test_dso_cannot_be_labelled_builtin(self):
        self.fixture.patch_link(
            "mod_accesslog.so", lambda doc: doc.update(status="BUILTIN")
        )
        self.rejected()

    def test_final_link_binds_actual_transformed_object_tuple(self):
        self.fixture.patch_link("lighttpd", lambda doc: doc["objects"].pop())
        self.rejected()

    def test_host_link_requires_whole_archive_and_original_link_flags(self):
        def change(doc):
            path = Path(doc["command"]["path"])
            command = json.loads(path.read_text())
            command["argv"].remove("-Wl,--whole-archive")
            doc["command"] = self.fixture.json(path, command)

        self.fixture.patch_link("lighttpd", change)
        self.rejected()

    def test_native_tuple_requires_elf_headers(self):
        host = Path(self.fixture.artifacts["lighttpd"]["path"])
        host.write_bytes(b"plain synthetic text\n")
        self.fixture.artifacts["lighttpd"] = fixture_module.ref(host)
        self.fixture.save()
        self.rejected()

    def test_sdk_source_tree_drift_is_detected(self):
        (self.fixture.sdk / "src/plugin.h").write_bytes(b"changed synthetic SDK\n")
        self.rejected()

    def test_locks_and_compiler_files_are_rechecked(self):
        Path(self.fixture.inputs["host_lock"]["path"]).write_bytes(
            b"changed synthetic lock\n"
        )
        self.rejected()

    def test_module_mapping_cannot_escape_modules_directory(self):
        self.fixture.review["modules_directory"] = str(self.fixture.external)
        self.fixture.save()
        self.rejected()

    def test_duplicate_json_keys_are_rejected(self):
        raw = self.fixture.path.read_text().replace(
            '"schema_version": 1', '"schema_version": 1, "schema_version": 1'
        )
        self.fixture.write(self.fixture.path, raw.encode())
        self.fixture.sha256 = fixture_module.ref(self.fixture.path)["sha256"]
        self.rejected()

    def test_private_json_mode_and_symlink_paths_are_rejected(self):
        self.fixture.path.chmod(0o644)
        self.rejected()
        self.fixture.path.chmod(0o600)
        real = self.fixture.path.with_name("retained-synthetic-review.json")
        self.fixture.path.rename(real)
        self.fixture.path.symlink_to(real)
        self.rejected()

    def test_contract_json_cannot_weaken_flags_without_python_source_change(self):
        root = self.fixture.root / "synthetic-consumer-copy"
        root.mkdir()
        original = (READER_ROOT / "lighttpd_rust_host_review.py").read_bytes()
        reader = root / "lighttpd_rust_host_review.py"
        reader.write_bytes(original)
        changed = copy.deepcopy(fixture_module.CONTRACT)
        changed["required_flags"]["fallback_allowed"] = True
        (root / "lighttpd_rust_host_review.contract.json").write_bytes(
            fixture_module.encoded(changed)
        )
        self.fixture.review["fallback_allowed"] = True
        self.fixture.save()
        spec = importlib.util.spec_from_file_location(
            "synthetic_changed_contract", reader
        )
        candidate = importlib.util.module_from_spec(spec)
        with self.assertRaises(ValueError):
            spec.loader.exec_module(candidate)
            candidate.select_artifacts(
                self.fixture.path,
                self.fixture.sha256,
                self.fixture.context,
                self.fixture.binding,
            )
        self.assertEqual(
            hashlib.sha256(reader.read_bytes()).digest(),
            hashlib.sha256(original).digest(),
        )

    def _v2_selection(self):
        selected = self.reader.Selection(self.fixture.context, self.fixture.binding)
        selected.build_inputs(self.fixture.review)
        selected.receipt_refs = self.fixture.receipts
        selected.receipts = {
            role: json.loads(Path(reference["path"]).read_text())
            for role, reference in self.fixture.receipts.items()
        }
        return selected

    def test_v2_separate_three_recipes_preserve_exact340_source_members(self):
        selected = self._v2_selection()
        selected.source_objects()
        source = json.loads(Path(self.fixture.source_manifest["path"]).read_text())
        self.assertEqual(len(source["members"]), 340)
        paths = {row["path"] for row in source["members"]}
        recipes = selected.receipts["source_objects"]["outputs"]["build_recipes"]
        self.assertEqual(set(recipes), {"lighttpd", "mod_proxy.so", "mod_accesslog.so"})
        self.assertTrue(paths.isdisjoint(row["path"] for row in recipes.values()))

    def test_v2_missing_or_extra_build_recipe_role_is_rejected(self):
        selected = self._v2_selection()
        recipes = selected.receipts["source_objects"]["outputs"]["build_recipes"]
        for target in list(recipes):
            original = recipes.pop(target)
            with (
                self.subTest(target=target),
                self.assertRaises(self.reader.ReviewError),
            ):
                selected.source_objects()
            recipes[target] = original
        recipes["foreign.so"] = next(iter(recipes.values()))
        with self.assertRaises(self.reader.ReviewError):
            selected.source_objects()

    def test_v2_substituted_recipe_reference_is_rejected(self):
        selected = self._v2_selection()
        selected.receipts["source_objects"]["outputs"]["build_recipes"]["lighttpd"] = (
            self.fixture.inputs["configuration"]
        )
        with self.assertRaises(self.reader.ReviewError):
            selected.source_objects()

    def test_v2_recipe_cannot_replace_one_of340_source_members(self):
        doc = json.loads(Path(self.fixture.source_manifest["path"]).read_text())
        doc["members"][-1] = self.fixture.inputs["link_host_recipe"]
        reference = self.fixture.json(Path(self.fixture.source_manifest["path"]), doc)
        self.fixture.patch_role(
            "source_objects",
            lambda row: row["outputs"].update(source_manifest=reference),
        )
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().source_objects()

    def test_v2_three_recipe_paths_must_remain_distinct(self):
        self.fixture.inputs["link_proxy_recipe"] = self.fixture.inputs[
            "link_host_recipe"
        ]
        self.fixture.patch_role(
            "source_objects",
            lambda row: row["outputs"]["build_recipes"].update(
                {"mod_proxy.so": self.fixture.inputs["link_host_recipe"]}
            ),
        )
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().source_objects()

    def test_v2_selected_binding_keeps_outside_callbacks_unresolved(self):
        selected = self._v2_selection()
        selected.sdk_and_calls(self.fixture.review)
        details = selected.receipts["source_calls"]["details"]
        self.assertEqual(
            details["binding_scope"], "STATIC_SELECTED_SYMBOL_BINDING_ONLY"
        )
        self.assertEqual(len(details["definitions"]), 23)
        self.assertEqual(len(details["pure_c_helpers"]), 6)
        self.assertTrue(details["unresolved_outside_scope"])
        self.assertIs(details["general_call_graph_closure"], False)
        self.assertIs(details["runtime_callback_targets_resolved"], False)

    def test_v2_general_or_runtime_callback_completion_claim_is_rejected(self):
        for key in ["general_call_graph_closure", "runtime_callback_targets_resolved"]:
            selected = self._v2_selection()
            selected.receipts["source_calls"]["details"][key] = True
            with self.subTest(key=key), self.assertRaises(self.reader.ReviewError):
                selected.sdk_and_calls(self.fixture.review)

    def test_v2_unreviewed_or_unrelocated_selected_reference_is_rejected(self):
        for key in [
            "unreviewed_selected_references",
            "unrelocated_selected_references",
        ]:
            selected = self._v2_selection()
            selected.receipts["source_calls"]["details"][key] = [
                "SYNTHETIC selected missing reference"
            ]
            with self.subTest(key=key), self.assertRaises(self.reader.ReviewError):
                selected.sdk_and_calls(self.fixture.review)

    def test_v2_broad_empty_unknown_lists_do_not_replace_selected_scope(self):
        selected = self._v2_selection()
        details = selected.receipts["source_calls"]["details"]
        details.pop("binding_scope")
        details.update(unreviewed_calls=[], unrelocated_calls=[])
        with self.assertRaises(self.reader.ReviewError):
            selected.sdk_and_calls(self.fixture.review)

    def test_v2_scope_review_binds_exact_names_and_real_inputs(self):
        original = json.loads(Path(self.fixture.scope_review["path"]).read_text())
        for key, value in [
            ("definitions", original["definitions"][:-1]),
            ("pure_c_helpers", original["pure_c_helpers"][:-1]),
            ("analysis", self.fixture.inputs["configuration"]),
            ("object_manifest", self.fixture.object_manifests["rebound"]),
        ]:
            doc = copy.deepcopy(original)
            doc[key] = value
            reference = self.fixture.json(Path(self.fixture.scope_review["path"]), doc)
            selected = self._v2_selection()
            selected.receipts["source_calls"]["outputs"]["selected_symbol_review"] = (
                reference
            )
            with self.subTest(key=key), self.assertRaises(self.reader.ReviewError):
                selected.sdk_and_calls(self.fixture.review)

    def test_v2_scope_review_must_be_present_and_adopted(self):
        selected = self._v2_selection()
        selected.receipts["source_calls"]["outputs"].pop("selected_symbol_review")
        with self.assertRaises(self.reader.ReviewError):
            selected.sdk_and_calls(self.fixture.review)
        self.fixture.patch_role(
            "source_calls",
            lambda row: row["outputs"].update(
                selected_symbol_review=self.fixture.json(
                    Path(self.fixture.scope_review["path"]),
                    {
                        **json.loads(
                            Path(self.fixture.scope_review["path"]).read_text()
                        ),
                        "status": "PROPOSED",
                    },
                )
            ),
        )
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().sdk_and_calls(self.fixture.review)

    def test_v2_current_adapter_keeps_historical_stage_identity(self):
        selected = self._v2_selection()
        selected.load_receipts(self.fixture.review)
        for role, historical in self.fixture.stage_producers.items():
            self.assertEqual(selected.receipts[role]["producer"], historical)
            self.assertEqual(
                selected.receipts[role]["adapter"], self.fixture.inputs["builder"]
            )
            self.assertNotEqual(historical["source"], self.fixture.inputs["builder"])
            for reference in historical.values():
                self.assertIn(Path(reference["path"]), selected.inputs)

    def test_v2_substituted_or_missing_historical_stage_is_rejected(self):
        self.fixture.patch_role(
            "source_objects",
            lambda row: row["producer"].update(source=self.fixture.inputs["builder"]),
        )
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().load_receipts(self.fixture.review)
        del self.fixture.review["stage_producers"]["source_objects"]
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().load_receipts(self.fixture.review)

    def test_v2_historical_source_context_and_raw_receipt_are_rehashed(self):
        for key in ["source", "context", "receipt"]:
            reference = self.fixture.stage_producers["source_objects"][key]
            path = Path(reference["path"])
            original = path.read_bytes()
            path.write_bytes(b"SYNTHETIC historical drift\n")
            try:
                with self.subTest(key=key), self.assertRaises(self.reader.ReviewError):
                    self._v2_selection().load_receipts(self.fixture.review)
            finally:
                path.write_bytes(original)

    def test_v2_adapter_context_and_legacy_identity_ambiguity_are_rejected(self):
        self.fixture.patch_role(
            "source_objects", lambda row: row.update(adapter_context_sha256="f" * 64)
        )
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().load_receipts(self.fixture.review)
        self.fixture.patch_role(
            "source_objects",
            lambda row: row.update(
                adapter_context_sha256=fixture_module.digest(
                    fixture_module.encoded(self.fixture.inputs)
                ),
                builder=self.fixture.inputs["builder"],
                context_sha256="f" * 64,
            ),
        )
        with self.assertRaises(self.reader.ReviewError):
            self._v2_selection().load_receipts(self.fixture.review)

    def test_v2_full_graph_returns_explicitly_bounded_scope(self):
        selected = self.select()
        self.assertEqual(
            selected["selected_symbol_scope"], "STATIC_SELECTED_SYMBOL_BINDING_ONLY"
        )
        self.assertTrue(selected["unresolved_outside_scope"])
        self.assertIs(selected["general_call_graph_closure"], False)
        self.assertIs(selected["host_qualification_from_build_review"], False)
        self.assertIs(selected["profile_acceptance_from_build_review"], False)

    def test_v2_empty_or_malformed_outside_unknowns_are_not_completion(self):
        for value in [[], [""], [None]]:
            selected = self._v2_selection()
            selected.receipts["source_calls"]["details"]["unresolved_outside_scope"] = (
                value
            )
            with self.subTest(value=value), self.assertRaises(self.reader.ReviewError):
                selected.sdk_and_calls(self.fixture.review)

    def _undefined_retention(self):
        f = self.fixture
        names = fixture_module.CATALOG["Rust_providers"]
        aliases = fixture_module.CATALOG["delegated_original_aliases"]
        tool = fixture_module.ref(
            f.write(f.external / "synthetic-nm", b"SYNTHETIC nm never executed\n")
        )
        output = fixture_module.ref(
            f.write(
                f.external / "synthetic-host-defined.txt",
                "".join(
                    name + " T 100 1\n"
                    for name in [*names, *aliases, "additional_real_c_export"]
                ).encode(),
            )
        )
        symbols = f.json(
            f.external / "synthetic-host-symbols.json",
            {
                "schema": "lighttpd-rust-host-abi2-nm-defined/v1",
                "subject": f.artifacts["lighttpd"],
                "tool": tool,
                "argv": [
                    tool["path"],
                    "--format=posix",
                    "--extern-only",
                    "--defined-only",
                    f.artifacts["lighttpd"]["path"],
                ],
                "exit_code": 0,
                "stdout": output,
            },
        )

        def change(doc):
            path = Path(doc["command"]["path"])
            command = json.loads(path.read_text())
            args = [
                arg
                for arg in command["argv"]
                if arg not in {"-Wl,--whole-archive", "-Wl,--no-whole-archive"}
            ]
            index = args.index(f.staticlib["path"])
            args[index:index] = ["-Wl,--undefined=" + name for name in names]
            command["argv"] = args
            doc["command"] = f.json(path, command)
            doc["rust_retention"] = {
                "method": "undefined-export-roots",
                "archive": f.staticlib,
                "exports": names[:],
                "symbols": symbols,
            }

        f.patch_link("lighttpd", change)
        return symbols

    def _patch_nm(self, symbols, change):
        path = Path(symbols["path"])
        doc = json.loads(path.read_text())
        change(doc)
        updated = self.fixture.json(path, doc)
        self.fixture.patch_link(
            "lighttpd",
            lambda link: link["rust_retention"].__setitem__("symbols", updated),
        )

    def test_retention_ordinary_archive_and_exact_33_roots_select_build_only(self):
        self._undefined_retention()
        try:
            selected = self.select()
        except self.reader.ReviewError as error:
            self.fail(
                "ordinary archive with all33 genuine roots must be supported: "
                + str(error)
            )
        self.assertEqual(selected["admission_scope"], "BUILD_ONLY")
        self.assertIs(selected["runtime_qualified"], False)
        self.assertIs(selected["profile_acceptance_from_build_review"], False)
        self.assertEqual(
            selected["host"], Path(self.fixture.artifacts["lighttpd"]["path"])
        )

    def test_retention_preserves_relative_object_operands_after_cwd_resolution(self):
        self._undefined_retention()

        def change(doc):
            path = Path(doc["command"]["path"])
            command = json.loads(path.read_text())
            cwd = Path(command["cwd"])
            command["argv"] = [
                str(Path(arg).relative_to(cwd)) if arg.endswith(".o") else arg
                for arg in command["argv"]
            ]
            doc["command"] = self.fixture.json(path, command)

        self.fixture.patch_link("lighttpd", change)
        try:
            selected = self.select()
        except self.reader.ReviewError as error:
            self.fail("bound relative object operands must stay valid: " + str(error))
        self.assertEqual(
            selected["host"], Path(self.fixture.artifacts["lighttpd"]["path"])
        )

    def test_retention_missing_foreign_or_duplicate_export_root_is_rejected(self):
        self._undefined_retention()
        link = json.loads(
            Path(self.fixture.receipts["final_link"]["path"]).read_text()
        )["outputs"]["links"]["lighttpd"]
        original = json.loads(Path(link["path"]).read_text())
        command_path = Path(original["command"]["path"])
        command = json.loads(command_path.read_text())
        for variant in ("missing", "foreign", "duplicate"):
            with self.subTest(variant=variant):
                changed = copy.deepcopy(command)
                root = next(
                    arg for arg in changed["argv"] if arg.startswith("-Wl,--undefined=")
                )
                if variant == "missing":
                    changed["argv"].remove(root)
                elif variant == "foreign":
                    changed["argv"].append("-Wl,--undefined=foreign_export")
                else:
                    changed["argv"].append(root)
                record = self.fixture.json(command_path, changed)
                self.fixture.patch_link(
                    "lighttpd", lambda doc: doc.__setitem__("command", record)
                )
                self.rejected()

    def test_retention_archive_identity_is_exact(self):
        self._undefined_retention()
        self.fixture.patch_link(
            "lighttpd",
            lambda doc: doc["rust_retention"]["archive"].__setitem__(
                "sha256", "0" * 64
            ),
        )
        self.rejected()

    def test_retention_nm_subject_argv_and_success_are_bound(self):
        symbols = self._undefined_retention()
        original = json.loads(Path(symbols["path"]).read_text())
        for variant in ("subject", "argv", "exit"):
            with self.subTest(variant=variant):
                doc = copy.deepcopy(original)
                if variant == "subject":
                    doc["subject"] = self.fixture.artifacts["rust_module"]
                elif variant == "argv":
                    doc["argv"][-1] = self.fixture.artifacts["rust_module"]["path"]
                else:
                    doc["exit_code"] = 1
                record = self.fixture.json(Path(symbols["path"]), doc)
                self.fixture.patch_link(
                    "lighttpd",
                    lambda link: link["rust_retention"].__setitem__("symbols", record),
                )
                self.rejected()

    def test_retention_nm_each_rust_and_c_alias_is_unique_global_T(self):
        symbols = self._undefined_retention()
        original = json.loads(Path(symbols["path"]).read_text())
        text = Path(original["stdout"]["path"]).read_text()
        provider = fixture_module.CATALOG["Rust_providers"][0]
        alias = fixture_module.CATALOG["delegated_original_aliases"][0]
        for variant in ("missing-alias", "duplicate-provider", "local-provider"):
            with self.subTest(variant=variant):
                if variant == "missing-alias":
                    changed = "".join(
                        line
                        for line in text.splitlines(keepends=True)
                        if not line.startswith(alias + " ")
                    )
                elif variant == "duplicate-provider":
                    changed = text + provider + " T 200 1\n"
                else:
                    changed = text.replace(provider + " T ", provider + " t ", 1)
                output = fixture_module.ref(
                    self.fixture.write(
                        Path(original["stdout"]["path"]), changed.encode()
                    )
                )
                doc = copy.deepcopy(original)
                doc["stdout"] = output
                record = self.fixture.json(Path(symbols["path"]), doc)
                self.fixture.patch_link(
                    "lighttpd",
                    lambda link: link["rust_retention"].__setitem__("symbols", record),
                )
                self.rejected()

    def test_retention_explicit_whole_archive_variant_keeps_legacy_mapping(self):
        self.fixture.patch_link(
            "lighttpd",
            lambda doc: doc.__setitem__(
                "rust_retention",
                {"method": "whole-archive", "archive": self.fixture.staticlib},
            ),
        )
        self.assertEqual(
            self.select()["host"], Path(self.fixture.artifacts["lighttpd"]["path"])
        )

    def test_retention_still_requires_real_link_cwd_and_time_interval(self):
        self._undefined_retention()
        link = json.loads(
            Path(self.fixture.receipts["final_link"]["path"]).read_text()
        )["outputs"]["links"]["lighttpd"]
        original = json.loads(Path(link["path"]).read_text())
        self.fixture.patch_link("lighttpd", lambda doc: doc.pop("started_wall_ns"))
        self.rejected()
        self.fixture.patch_link("lighttpd", lambda doc: doc.update(original))
        command_path = Path(original["command"]["path"])
        command = json.loads(command_path.read_text())
        command.pop("cwd")
        record = self.fixture.json(command_path, command)
        self.fixture.patch_link(
            "lighttpd", lambda doc: doc.__setitem__("command", record)
        )
        self.rejected()


if __name__ == "__main__":
    Path(tempfile.gettempdir()).mkdir(mode=0o700, exist_ok=True)
    unittest.main(verbosity=2)
