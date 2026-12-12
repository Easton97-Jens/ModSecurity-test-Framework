"""Inventory tests inspect metadata only; they never start NGINX or send traffic."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from modsecurity_test_framework.upstream_nginx_inventory import (
    CONTRACT_CATALOG, NO_CRS_CATALOG, InventoryError, build_inventory, load_configuration,
)


FRAMEWORK = Path(__file__).resolve().parents[2]
BENIGN_SOURCE = "tests/cases/ordinary.yaml"
BENIGN_ID = "yaml:tests:cases:ordinary"
BENIGN_YAML = """name: ordinary
portable: true
status: imported
rules: |
  SecRuleEngine Off
request:
  method: GET
  path: /
expect:
  status: 200
  intervention: pass
"""


def _record() -> dict:
    return {
        "framework_test_id": BENIGN_ID,
        "display_name": "ordinary",
        "required_capabilities": [],
        "expectation": {"kind": "http_status", "http_status": 200},
        "applicability": {"connector": None, "portable": True, "requires_crs": False},
        "catalogs": ["framework-yaml"],
        "sources": [{"kind": "yaml_case", "path": BENIGN_SOURCE}],
    }


def _write_fixture(root: Path, *, text: str = BENIGN_YAML, records: list | None = None) -> None:
    files = {
        CONTRACT_CATALOG: json.dumps({"schema_version": 1, "tests": [_record()] if records is None else records}),
        NO_CRS_CATALOG: json.dumps({"cases": []}),
        BENIGN_SOURCE: text,
    }
    for relative, content in files.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")


class CompleteCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inventory = build_inventory(FRAMEWORK)
        cls.by_id = {row["id"]: row for row in cls.inventory["cases"]}

    def test_every_canonical_id_and_yaml_source_is_accounted_for(self) -> None:
        catalog = json.loads((FRAMEWORK / CONTRACT_CATALOG).read_text(encoding="utf-8"))
        expected_ids = {row["framework_test_id"] for row in catalog["tests"]}
        self.assertEqual(expected_ids, self.by_id.keys())
        self.assertEqual(len(expected_ids), len(self.inventory["cases"]))
        expected_yaml = {path.relative_to(FRAMEWORK).as_posix()
                         for path in (FRAMEWORK / "tests/cases").rglob("*.yaml")}
        observed_yaml = {source["path"] for row in self.inventory["cases"] for source in row["sources"]
                         if source["kind"] in {"yaml_case", "native_operation_fixture"}}
        self.assertEqual(expected_yaml, observed_yaml)
        self.assertEqual(len(expected_yaml), self.inventory["corpus"]["yaml_sources"])
        self.assertEqual(sum(self.inventory["status_counts"].values()), len(expected_ids))

    def test_native_fixture_source_does_not_replace_generic_catalog_contract(self) -> None:
        row = self.by_id["no-crs-baseline:phase4_body_reject"]
        self.assertEqual("not_executable", row["status"])
        self.assertEqual("native_fixture_is_not_executor", row["reason_code"])
        self.assertTrue(row["required"])
        self.assertIn("native_operation_fixture", {source["kind"] for source in row["sources"]})

    def test_foreign_catalog_connector_scope_survives_public_projection(self) -> None:
        raw = json.loads((FRAMEWORK / NO_CRS_CATALOG).read_text(encoding="utf-8"))
        foreign = [case for case in raw["cases"]
                   if case.get("connectors") and "nginx" not in case["connectors"]]
        self.assertTrue(foreign)
        for case in foreign:
            with self.subTest(case=case["case_id"]):
                row = self.by_id["no-crs-baseline:" + case["case_id"]]
                self.assertEqual("not_applicable", row["status"])
                self.assertFalse(row["required"])

    def test_deprecated_aliases_remain_visible_without_duplicate_execution(self) -> None:
        raw = json.loads((FRAMEWORK / NO_CRS_CATALOG).read_text(encoding="utf-8"))
        aliases = [case for case in raw["cases"] if case.get("deprecated_alias_for")]
        self.assertTrue(aliases)
        for case in aliases:
            row = self.by_id["no-crs-baseline:" + case["case_id"]]
            self.assertEqual("no-crs-baseline:" + case["deprecated_alias_for"], row["alias_of"])
            self.assertIn(row["alias_of"], self.by_id)
            self.assertEqual("not_applicable", row["status"])
            self.assertFalse(row["required"])

    def test_missing_native_observations_are_required_blockers(self) -> None:
        row = self.by_id["no-crs-baseline:deny_header_marker_403"]
        self.assertEqual("not_executable", row["status"])
        self.assertEqual("native_event_collector_required", row["reason_code"])
        self.assertTrue(row["required"])
        self.assertGreater(self.inventory["required_not_executable_count"], 0)
        self.assertEqual(self.inventory["required_count"],
                         sum(row["required"] for row in self.inventory["cases"]))

    def test_optional_crs_does_not_disappear_and_becomes_required_when_selected(self) -> None:
        with_crs = {row["id"]: row for row in build_inventory(FRAMEWORK, with_crs=True)["cases"]}
        self.assertEqual(self.by_id.keys(), with_crs.keys())
        crs_rows = [row for row in self.inventory["cases"] if row["requires_crs"]]
        self.assertTrue(crs_rows)
        for row in crs_rows:
            self.assertEqual("not_applicable", row["status"])
            self.assertFalse(row["required"])
            self.assertEqual("ready", with_crs[row["id"]]["status"])
            self.assertTrue(with_crs[row["id"]]["required"])

    def test_configuration_rejection_uses_canonical_descriptor(self) -> None:
        row = self.by_id["no-crs-baseline:missing_rules_file"]
        self.assertEqual("configuration", row["kind"])
        self.assertEqual("ready", row["status"])
        self.assertTrue(row["required"])
        descriptor = load_configuration(FRAMEWORK, row["id"])
        self.assertEqual("configtest", descriptor["operation"])
        self.assertEqual("config_rejected", descriptor["expected_outcome"])
        self.assertEqual("modsecurity_rules_file", descriptor["directive"])
        self.assertNotIn("value", row["descriptor"])
        self.assertNotIn("diagnostic_fragments", row["descriptor"])

    def test_unknown_directive_rejection_is_distinct_from_fork_feature_test(self) -> None:
        unknown = self.by_id["no-crs-baseline:unknown_config_key"]
        fork = self.by_id["no-crs-baseline:unsafe_event_path"]
        self.assertEqual("ready", unknown["status"])
        self.assertEqual("not_executable", fork["status"])
        self.assertFalse(fork["required"])
        self.assertEqual("fork_configuration_contract", fork["reason_code"])

    def test_empty_event_list_preserves_benign_allow_case(self) -> None:
        row = self.by_id["no-crs-baseline:allow_without_marker"]
        self.assertEqual("ready", row["status"])
        self.assertTrue(row["required"])


class InventoryAdmissionTests(unittest.TestCase):
    def test_report_contains_no_rule_request_response_or_absolute_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = "PRIVATE_FIXTURE_SENTINEL"
            text = BENIGN_YAML.replace("  path: /", "  path: /\n  body: " + marker)
            _write_fixture(root, text=text)
            inventory = build_inventory(root)
            output = json.dumps(inventory)
            self.assertEqual(1, inventory["selected_count"])
            self.assertNotIn(marker, output)
            self.assertNotIn("SecRuleEngine Off", output)
            self.assertNotIn(str(root), output)

    def test_eligible_metadata_is_not_filtered_by_historical_status_or_filename(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_fixture(root, text=BENIGN_YAML.replace("status: imported", "status: future"))
            row = build_inventory(root)["cases"][0]
            self.assertEqual("ready", row["status"])
            self.assertEqual("future", row["declared_status"])

    def test_new_yaml_without_canonical_identity_blocks_incomplete_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_fixture(root)
            (root / "tests/cases/unregistered.yaml").write_text(BENIGN_YAML, encoding="utf-8")
            with self.assertRaisesRegex(InventoryError, "complete YAML corpus"):
                build_inventory(root)

    def test_duplicate_canonical_id_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_fixture(root, records=[_record(), copy.deepcopy(_record())])
            with self.assertRaisesRegex(InventoryError, "duplicate canonical"):
                build_inventory(root)

    def test_source_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = _record()
            record["sources"][0]["path"] = "tests/cases/../ordinary.yaml"
            _write_fixture(root, records=[record])
            with self.assertRaisesRegex(InventoryError, "relative source path"):
                build_inventory(root)

    def test_symlinked_source_is_rejected_before_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_fixture(root)
            source = root / BENIGN_SOURCE
            original = root / "original.yaml"
            source.rename(original)
            source.symlink_to(original)
            with self.assertRaisesRegex(InventoryError, "symlinked"):
                build_inventory(root)

    def test_new_assertion_is_a_visible_required_gap(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_fixture(root, text=BENIGN_YAML + "  new_observer: true\n")
            row = build_inventory(root)["cases"][0]
            self.assertEqual("not_executable", row["status"])
            self.assertEqual("unsupported_assertion", row["reason_code"])
            self.assertTrue(row["required"])

    def test_duplicate_json_field_cannot_override_corpus(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _write_fixture(root)
            (root / CONTRACT_CATALOG).write_text(
                '{"schema_version":1,"schema_version":2,"tests":[]}', encoding="utf-8")
            with self.assertRaisesRegex(InventoryError, "duplicate JSON"):
                build_inventory(root)


if __name__ == "__main__":
    unittest.main()
