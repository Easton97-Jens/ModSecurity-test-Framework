"""Compile exact productive lighttpd callers; replace only host/native seams.

These checks observe host return/status/socket output, not live lighttpd or
client transport reset. Pinned native host headers are not required.
"""
from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path
from modsecurity_test_framework.storage import storage_root
import os
import runpy
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from modsecurity_connector_tests.c_source_contract import holds_responses
MATERIALIZER = runpy.run_path(str(test_root() / "ci/checks/analysis/native-cfamily-recipes.py"))
ROOT = connector_root()
NATIVE = source_path('connectors/lighttpd/module/mod_msconnector.c', root=ROOT)

class LighttpdI10AdapterErrors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="lighttpd-i10-", dir=storage_root("lighttpd-i10"))
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        source = NATIVE.read_text()
        parts = MATERIALIZER["lighttpd_parts"](native=source)
        MATERIALIZER["write_lighttpd_includes"](parts, cls.directory)
        fixture = (source_path('tests/fixtures/lighttpd_i10_native.c', root=ROOT)).read_text()
        fixture = fixture.replace('#include "native-lighttpd-definitions.inc"', parts["native-lighttpd-definitions.inc"])
        cls.binaries = {}
        started, never = "if (r->write_queue.bytes_out > 0", "if (r->write_queue.bytes_out < 0"
        if holds_responses(ROOT):
            started, never = "if (mod_msconnector_response_started(r)", "if (r->write_queue.bytes_out < 0"
        variants = {"current": fixture,
                    "swallow-error": fixture.replace("return PLUGIN_BODY_HOOK_ERROR;", "return PLUGIN_BODY_HOOK_CONTINUE;"),
                    "retry-native": fixture.replace("if (ctx != NULL && (ctx->technical_failed || ctx->api_failed)) return PLUGIN_BODY_HOOK_ERROR;", "if (ctx != NULL && ctx->technical_failed) ctx->technical_failed = 0;"),
                    "second-response": fixture.replace(started + " ||", never + " ||")}
        for name, guard in (("downgrade-native-reject", "msconnector_decision_is_body_limit(&decision)"),
                            ("downgrade-native-error", "decision.status == MSCONNECTOR_STATUS_ERROR")):
            anchor = "if (" + guard + ") {"
            if fixture.count(anchor) != 1:
                raise AssertionError(name + " mutation anchor drifted")
            variants[name] = fixture.replace(anchor, "if (0) {", 1)
        variants["reset-success"] = fixture.replace("handler_ctx_destroy(ctx_slot);\n    return result;", "handler_ctx_destroy(ctx_slot);\n    (void)result;\n    return HANDLER_GO_ON;")
        for variant, text in variants.items():
            if variant != "current" and text == fixture:
                raise AssertionError(variant + " mutation did not alter productive extraction")
            path = cls.directory / (variant + ".c")
            path.write_text(text)
            if variant == "current":
                path = source_path('tests/fixtures/lighttpd_i10_native.c', root=ROOT)
            binary = cls.directory / variant
            command = shlex.split(os.environ.get("CC", "cc")) + ["-std=c17", "-Wall", "-Wextra", "-Werror", "-pthread", "-I", str(cls.directory), "-I", str(ROOT), "-I", str(source_path('common/include', root=ROOT)), str(path)]
            command += [str(source_path('common/src', root=ROOT) / name) for name in ("decision.c", "decision_action.c", "intervention.c", "block_statuses.c", "error.c", "status.c", "late_intervention.c", "http_status.c", "event.c", "json_escape.c", "transaction_state.c")]
            command += [str(source_path('connectors/profile_registry.c', root=ROOT)), "-o", str(binary)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            if result.returncode: raise AssertionError(result.stderr)
            cls.binaries[variant] = binary

    def call(self, mode, commitment, operation, fault, variant="current"):
        return subprocess.run([str(self.binaries[variant]), str(mode), str(commitment), str(operation), str(fault)], capture_output=True, text=True, timeout=10)

    def test_native_off_safe_errors_and_reentry(self):
        for mode in (0, 1):
            for commitment in (0, 1, 2):
                for operation in range(8):
                    for fault in (1, 2, 4, 5, 6, 7, 8):
                        with self.subTest(mode=mode, commitment=commitment, operation=operation, fault=fault):
                            result = self.call(mode, commitment, operation, fault)
                            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_allocation_failure_cannot_restart_transaction(self):
        for commitment in range(3):
            result = self.call(1, commitment, 5, 9)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_failed_host_action_or_ack_cannot_restart_or_select_second_response(self):
        for operation, fault in ((8, 10), (9, 11)):
            result = self.call(1, 0, operation, fault)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_reset_finish_ack_failure_is_terminal_after_one_cleanup(self):
        for commitment in range(3):
            for operation, fault in ((10, 12), (11, 13)):
                result = self.call(1, commitment, operation, fault)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_reject_and_errors_never_use_safe_rule_downgrade(self):
        for mode in (0, 1, 2):
            for commitment in (0, 1, 2):
                for operation in (12, 13, 14):
                    with self.subTest(mode=mode, commitment=commitment, operation=operation):
                        value = self.call(mode, commitment, operation, 0)
                        self.assertEqual(value.returncode, 0, value.stderr)

    def test_removing_native_reject_or_error_guard_reproduces_safe_downgrade(self):
        for variant, operation in (("downgrade-native-reject", 12), ("downgrade-native-error", 14)):
            value = self.call(1, 2, operation, 0, variant)
            self.assertNotEqual(value.returncode, 0, "native-limit/error guard mutation escaped assertions")

    def test_committed_abort_or_ack_failure_is_terminal(self):
        for mode, operation in ((0, 12), (1, 12), (2, 12), (2, 13)):
            for fault in (11, 15):
                with self.subTest(mode=mode, operation=operation, fault=fault):
                    value = self.call(mode, 2, operation, fault)
                    self.assertEqual(value.returncode, 0, value.stderr)

    def test_native_successful_control(self):
        for mode in (0, 1):
            for commitment in (0, 1, 2):
                for operation in range(3):
                    result = self.call(mode, commitment, operation, 0)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_mutations_are_red(self):
        for variant in ("swallow-error", "retry-native", "second-response"):
            with self.subTest(variant=variant):
                result = self.call(1, 2, 1, 1, variant)
                self.assertNotEqual(result.returncode, 0, "mutation escaped executable assertions")
        result = self.call(1, 2, 10, 12, "reset-success")
        self.assertNotEqual(result.returncode, 0, "reset success mutation escaped executable assertions")


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__": unittest.main()
