"""Rust source availability only; these units never execute Rust or select cases."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

FRAMEWORK = Path(__file__).resolve().parents[2]
AUTHOR = (
    FRAMEWORK / "connector_suite/modsecurity_connector_ci/tools/update-test-archive.py"
)
SPEC = importlib.util.spec_from_file_location("rust_fixture_archive_author", AUTHOR)
assert SPEC is not None and SPEC.loader is not None
archive = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(archive)


class RustFixtureArchiveTests(unittest.TestCase):
    def definitions(self, source):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.rs"
            path.write_text(source, encoding="utf-8")
            definitions, selected = archive._retained_definitions(
                path,
                "connector_native_tests/fixtures/fixture.rs",
                "framework/connector_native_tests/fixtures/fixture.rs",
                set(),
                set(),
            )
        self.assertEqual(selected, [])
        return definitions

    def test_real_mtp1_client_retains_all_four_source_definitions(self):
        physical = "connector_native_tests/fixtures/traefik_mtp1/client.rs"
        definitions, selected = archive._retained_definitions(
            FRAMEWORK / physical, physical, "framework/" + physical, set(), set()
        )
        self.assertEqual(
            definitions,
            [
                "tests::complete_reply_keeps_exact_status_and_body",
                "tests::incomplete_extra_or_ambiguous_http_entity_is_rejected",
                "tests::private_selectors_are_removed_before_upstream_and_public_reply",
                "tests::unexpected_disruptive_decision_cannot_be_accepted_as_allow",
            ],
        )
        self.assertEqual(selected, [])

    def test_comments_and_all_literal_families_cannot_forge_definitions(self):
        source = r"""
            // #[test] fn line_fake() {}
            /* outer /* nested */ #[test] fn block_fake() {} */
            const NORMAL: &str = "escaped\" #[test] fn string_fake() {}";
            const RAW: &str = r###"#[test] fn raw_fake() {}"###;
            const BYTE: &[u8] = br##"#[test] fn raw_byte_fake() {}"##;
            const C: &std::ffi::CStr = cr#"#[test] fn raw_c_fake() {}"#;
            const B: &[u8] = b"#[test] fn byte_fake() {}";
            const CS: &std::ffi::CStr = c"#[test] fn c_fake() {}";
            const CH: char = '\'';
            const HEX: u8 = b'\x23';
            const UNI: char = '\u{23}';
            #[test] fn actual() {}
        """
        self.assertEqual(self.definitions(source), ["actual"])

    def test_stacked_attributes_visibility_raw_names_and_inline_modules(self):
        source = """
            #[cfg(test)] pub(crate) mod outer {
                #[test] #[ignore = "availability, not execution"]
                pub(crate) fn first() -> Result<(), ()> { Ok(()) }
                #[cfg(unix)] #[test] fn r#type() {}
                #[cfg_attr(test, test)] fn conditional_macro() {}
                #[tokio::test] async fn custom_attribute() {}
                mod inner { #[test] fn first() {} }
            }
        """
        self.assertEqual(
            self.definitions(source),
            ["outer::first", "outer::type", "outer::inner::first"],
        )

    def test_unexpanded_macros_and_inner_function_items_are_not_harness_tests(self):
        source = """
            macro_rules! generated { () => { #[test] fn macro_body() {} }; }
            generated!(#[test] fn macro_argument() {});
            fn helper<'a>(_: &'a str) { #[test] fn inner_item() {} }
            #[test] fn actual() { let _ = "#[test] fn inside_literal() {}"; }
        """
        self.assertEqual(self.definitions(source), ["actual"])

    def test_same_test_name_in_different_files_keeps_both_source_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = [
                "connector_native_tests/fixtures/one.rs",
                "connector_native_tests/fixtures/two.rs",
            ]
            content = "#[test] fn same() {}\n"
            for name in files:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            retained, native, catalogues = archive._archive_sources(
                root, files, {}, {"same"}, set()
            )
        self.assertEqual([row["framework_path"] for row in retained], files)
        self.assertEqual(
            [row["source"] for row in retained], ["framework/" + name for name in files]
        )
        self.assertEqual(
            [row["on_demand_definitions"] for row in retained], [["same"], ["same"]]
        )
        self.assertTrue(
            all(row["contains_selected_definitions"] == [] for row in retained)
        )
        self.assertTrue(
            all(
                row["source_sha256"] == hashlib.sha256(content.encode()).hexdigest()
                for row in retained
            )
        )
        self.assertEqual((native, catalogues), ([], []))

    def test_ordinary_rust_functions_and_rustlike_suffixes_are_not_tests(self):
        self.assertEqual(self.definitions("fn test_named_helper() {}\n"), [])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "fixture.rst"
            path.write_text("#[test] fn no_rust_source() {}\n", encoding="utf-8")
            self.assertEqual(
                archive._retained_definitions(path, path.name, path.name, set(), set()),
                ([], []),
            )

    def test_existing_python_go_native_and_yaml_availability_is_preserved(self):
        content = {
            "tests/test_fixture.py": "class Original:\n    def test_selected(self): pass\n",
            "fixtures/original_test.go": "func TestOriginal(t *testing.T) {}\n",
            "connector_native_tests/fixture.c": "int original(void) { return 0; }\n",
            "tests/cases/original.yaml": "name: original\n",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, text in content.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            target = "modsecurity_test_framework.selftests.test_fixture.Original.test_selected"
            retained, native, catalogues = archive._archive_sources(
                root, list(content), {}, {target}, set()
            )
        self.assertEqual(retained[0]["contains_selected_definitions"], [target])
        self.assertEqual(retained[0]["on_demand_definitions"], [])
        self.assertEqual(retained[1]["on_demand_definitions"], ["TestOriginal"])
        self.assertEqual(
            [row["framework_path"] for row in native],
            ["connector_native_tests/fixture.c"],
        )
        self.assertEqual(catalogues, ["tests/cases/original.yaml"])

    def test_unterminated_ignored_regions_reject_instead_of_inventing_tests(self):
        for source in (
            "/* #[test] fn hidden() {}",
            'r##"#[test] fn hidden() {}',
            '"#[test] fn hidden() {}',
        ):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    self.definitions(source)
