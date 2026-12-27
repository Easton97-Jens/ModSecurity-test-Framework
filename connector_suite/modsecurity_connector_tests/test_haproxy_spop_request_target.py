"""Regression contracts for lossless and reject-before-transaction SPOP targets."""
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import (
    definition_index, expand_runtime_text, write_runtime_unity_header,
)

from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE_PATH = source_path("connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c")
HARNESS_PATH = source_path("tests/haproxy_spop_request_target_test.c")
SOURCE = expand_runtime_text(SOURCE_PATH)
HARNESS = HARNESS_PATH.read_text(encoding="utf-8")


def test_targets_use_canonical_storage_and_target_specific_validation() -> None:
    assert "char path[MSCONNECTOR_MAX_PATH_LENGTH + 1U];" in SOURCE
    assert "char uri[MSCONNECTOR_MAX_PATH_LENGTH + 1U];" in SOURCE

    start = SOURCE.index("static int read_typed_target_to_buffer(")
    end = SOURCE.index("/* Correlation identifiers", start)
    helper = SOURCE[start:end]
    assert "value_len > MSCONNECTOR_MAX_PATH_LENGTH" in helper
    assert "memchr(value, '\\0', value_len)" in helper
    assert "memcpy(out, value, value_len)" in helper
    assert "out[value_len] = '\\0';" in helper


def test_path_and_uri_route_through_target_parser_without_changing_generic_copy() -> None:
    parser_start = SOURCE.index("static int parse_notify_string_argument(")
    parser_end = SOURCE.index("static int parse_notify_uint_argument(", parser_start)
    parser = SOURCE[parser_start:parser_end]
    assert "if (index == 4U || index == 5U)" in parser
    assert "read_typed_target_to_buffer" in parser
    assert "read_typed_string_to_buffer" in parser

    generic_start = definition_index(SOURCE, "void copy_spop_string(")
    generic_end = definition_index(SOURCE, "void copy_cstring(", generic_start)
    generic = SOURCE[generic_start:generic_end]
    assert "if (copy_len >= out_len)" in generic
    assert "copy_len = out_len - 1U;" in generic


def test_executable_harness_covers_1023_and_post_1023_mapper_marker() -> None:
    assert 'const unsigned char message[] = "check-request";' in HARNESS
    assert '{"path_lossless_1023", TARGET_LOSSLESS, "path", 1023}' in HARNESS
    assert '{"uri_lossless_1023", TARGET_LOSSLESS, "uri", 1023}' in HARNESS
    assert '{"path_mapper_marker", TARGET_MAPPER, "path", 0}' in HARNESS
    assert '{"uri_mapper_marker", TARGET_MAPPER, "uri", 0}' in HARNESS
    assert "assert_lossless(scenario->key, scenario->length)" in HARNESS
    assert "assert_marker_reaches_mapper(scenario->key)" in HARNESS
    assert "value[1023U] = 'Z';" in HARNESS
    assert "build_modsecurity_request_from_notify" in HARNESS
    assert "mapped.uri[1023U] != 'Z'" in HARNESS
    assert "memchr(value, '\\0', value_len)" in SOURCE


NATIVE_SCENARIO_IDS = (
    "path_lossless_1023", "path_lossless_1024", "path_lossless_max",
    "uri_lossless_1023", "uri_lossless_1024", "uri_lossless_max",
    "path_mapper_marker", "uri_mapper_marker",
    "path_over_limit", "uri_over_limit",
    "path_embedded_nul", "uri_embedded_nul",
)


class ProductionParserHarnessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="haproxy-spop-request-target-")
        cls.addClassCleanup(temporary.cleanup)
        cls.binary = Path(temporary.name) / "haproxy-spop-request-target-test"
        _compile_production_parser_harness(cls.binary)
        discovered = subprocess.run(
            [str(cls.binary), "--list"], check=True, text=True,
            capture_output=True, timeout=30,
        ).stdout.splitlines()
        if discovered != list(NATIVE_SCENARIO_IDS):
            raise AssertionError("native scenario registry differs from the declared selection")
        unknown = subprocess.run([str(cls.binary), "unknown-scenario"], timeout=30)
        if unknown.returncode != 2:
            raise AssertionError("native harness must reject unknown scenario IDs")

    def test_production_parser_harness_executes_lossless_and_reject_paths(self):
        for case_id in NATIVE_SCENARIO_IDS:
            with self.subTest(case_id=case_id):
                observed = subprocess.run(
                    [str(self.binary), case_id], check=True, text=True,
                    capture_output=True, timeout=30,
                )
                self.assertEqual(observed.stdout.splitlines(), [case_id])


def _compile_production_parser_harness(binary: Path) -> None:
    write_runtime_unity_header(SOURCE_PATH, binary.parent)
    subprocess.run(
        [
            "cc",
            "-std=c17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            "-I", str(binary.parent),
            "-I", str(connector_root()),
            "-I", str(source_path("common/include")),
            "-I", str(source_path("connectors/haproxy/src")),
            str(HARNESS_PATH),
            str(source_path("common/src/transaction_state.c")),
            "-o",
            str(binary),
            "-pthread",
        ],
        check=True,
        timeout=60,
    )


def test_parse_failure_precedes_both_notify_transaction_sinks() -> None:
    parse_start = SOURCE.index("static int handle_notify_frame(")
    parse_end = SOURCE.index("static int handle_connection(", parse_start)
    handler = SOURCE[parse_start:parse_end]
    assert handler.index("parse_notify_payload") < handler.index("process_production_notify")
    assert handler.index("parse_notify_payload") < handler.index("process_legacy_notify")

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
