"""Regressions for the helper-aware HAProxy Rule-ID adoption check.

Mutate isolated source snapshots, not the working tree. These checks complement
compiled decoder tests; they are not live host or engine evidence.
"""
from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from modsecurity_connector_tests.checker_fixture_repository import fixture_environment

ROOT = connector_root()
CHECKER = Path("ci/checks/connectors/haproxy/check-haproxy-common-adoption.py")
BINDING = Path("connectors/haproxy/src/haproxy_modsecurity_binding.c")
BOUNDED_MESSAGE = "rule-id extraction only uses positive results"
INITIALIZED_MESSAGE = "rule-id buffer is initialized before extraction"
# Each reviewed part of the rule-ID path in its older and its corrected form. The
# corrected one passes the native transaction, so the Common helper can ask the
# engine about an ambiguous record.
SIGNATURE_FORMS = (
    "static void capture_log_rule_id(haproxy_modsecurity_decision *decision,\n        const char *log) {",
    "static void capture_log_rule_id(const Transaction *transaction,\n        haproxy_modsecurity_decision *decision, const char *log) {",
)
GUARD_FORMS = (
    "if (msconnector_rule_id_extract_from_message(log, common_rule_id,\n            sizeof(common_rule_id)) <= 0) {\n        return;\n    }",
    "if (msconnector_rule_id_extract_for_transaction(transaction, log,\n            common_rule_id, sizeof(common_rule_id)) <= 0) {\n        return;\n    }",
)
DETAILS_FORMS = (
    "static int capture_intervention_details(\n        const ModSecurityIntervention *intervention,",
    "static int capture_intervention_details(\n        const Transaction *transaction,\n        const ModSecurityIntervention *intervention,",
)
DECODE_CALL_FORMS = (
    "capture_log_rule_id(decision, intervention->log);",
    "capture_log_rule_id(transaction, decision, intervention->log);",
)
APPEND_FORMS = (
    "if (msconnector_rule_id_extract_from_message(intervention->log,\n            rule_id, sizeof(rule_id)) < 0",
    "if (msconnector_rule_id_extract_for_transaction(transaction,\n            intervention->log, rule_id, sizeof(rule_id)) < 0",
)
DETAILS_CALL_FORMS = (
    "capture_intervention_details(&intervention, phase, decision,\n            response_append_active, response_body_eos) != 0)",
    "capture_intervention_details(transaction, &intervention, phase,\n            decision, response_append_active, response_body_eos) != 0)",
)
RULE_ID_PATH_FORMS = (SIGNATURE_FORMS, GUARD_FORMS, DETAILS_FORMS,
                      DECODE_CALL_FORMS, APPEND_FORMS, DETAILS_CALL_FORMS)
FORM = int(SIGNATURE_FORMS[1] in source_path(str(BINDING), root=ROOT).read_text(encoding="utf-8"))
DECODE_CALL = DECODE_CALL_FORMS[FORM]
DETAILS_CALL = DETAILS_CALL_FORMS[FORM]


class HaproxyRuleIdAdoptionTests(unittest.TestCase):
    def run_checker(self, *mutations: tuple[str, str]) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="haproxy-rule-id-check-") as temporary:
            root = Path(temporary)
            (root / "Makefile").write_text("# isolated checker fixture\n", encoding="utf-8")
            shutil.copytree(source_path('connectors/haproxy', root=ROOT), root / "connectors/haproxy")
            shutil.copytree(source_path("common/include", root=ROOT), root / "common/include")
            (root / CHECKER).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_path(str(CHECKER), root=ROOT), root / CHECKER)
            path = root / BINDING
            source = path.read_text(encoding="utf-8")
            for old, new in mutations:
                self.assertEqual(source.count(old), 1, "expected one mutation target")
                source = source.replace(old, new, 1)
            path.write_text(source, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(root / CHECKER)], cwd=root,
                env=fixture_environment(root),
                capture_output=True, text=True, timeout=30, check=False,
            )

    def assert_rejected(self, old: str, new: str, message: str = BOUNDED_MESSAGE) -> None:
        self.assert_mutations_rejected((old, new), message=message)

    def assert_mutations_rejected(self, *mutations: tuple[str, str], message: str = BOUNDED_MESSAGE) -> None:
        result = self.run_checker(*mutations)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL: " + message, result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_current_helper_passes(self) -> None:
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS: " + INITIALIZED_MESSAGE, result.stdout)
        self.assertIn("PASS: " + BOUNDED_MESSAGE, result.stdout)

    def test_both_reviewed_forms_pass_but_no_mixture(self) -> None:
        other_form = [(forms[FORM], forms[1 - FORM]) for forms in RULE_ID_PATH_FORMS]
        result = self.run_checker(*other_form)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS: " + BOUNDED_MESSAGE, result.stdout)
        for index, mutation in enumerate(other_form):
            with self.subTest(left_out=mutation[0]):
                self.assert_mutations_rejected(*other_form[:index], *other_form[index + 1:])

    def test_corrected_form_must_pass_the_real_transaction(self) -> None:
        corrected = [(forms[FORM], forms[1]) for forms in RULE_ID_PATH_FORMS]
        for index, (current, target) in enumerate(corrected):
            if target in (SIGNATURE_FORMS[1], DETAILS_FORMS[1]):
                continue
            broken = (current, target.replace("(transaction,", "(0,"))
            with self.subTest(target=target):
                self.assertNotEqual(broken[1], target)
                self.assert_mutations_rejected(*corrected[:index], broken, *corrected[index + 1:])

    def test_uninitialized_buffer_is_rejected(self) -> None:
        self.assert_rejected("char common_rule_id[64] = {0};", "char common_rule_id[64];", INITIALIZED_MESSAGE)

    def test_zero_extraction_cannot_reach_conversion(self) -> None:
        self.assert_rejected("sizeof(common_rule_id)) <= 0)", "sizeof(common_rule_id)) < 0)")

    def test_inverted_extraction_guard_is_rejected(self) -> None:
        self.assert_rejected("sizeof(common_rule_id)) <= 0)", "sizeof(common_rule_id)) > 0)")

    def test_comment_cannot_supply_the_guard(self) -> None:
        guard = GUARD_FORMS[FORM]
        self.assert_rejected(guard, "/* " + guard + " */")

    def test_missing_conversion_bounds_are_rejected(self) -> None:
        for old, new in (
            ("parsed >= 0L && parsed <= (long)INT_MAX", "parsed >= 0L"),
            ("*end == '\\0' &&", "*end != '\\0' &&"),
            ("end != common_rule_id &&", "end == common_rule_id &&"),
        ):
            with self.subTest(bound=old):
                self.assert_rejected(old, new)

    def test_early_return_is_rejected(self) -> None:
        self.assert_rejected("char common_rule_id[64] = {0};", "char common_rule_id[64] = {0};\n    return;")

    def test_missing_helper_call_is_rejected(self) -> None:
        self.assert_rejected(DECODE_CALL, "/* " + DECODE_CALL + " */")


    def test_native_collector_must_check_and_forward_the_real_intervention(self) -> None:
        mutations = (
            ("if (native_result == 1 &&", "if (native_result != 1 &&"),
            (DETAILS_CALL, DETAILS_CALL.replace("&intervention", "0")),
            (DETAILS_CALL, DETAILS_CALL.replace("!= 0)", "== 0)")),
            ("native_result = msc_intervention(transaction, &intervention);", "native_result = 1;"),
            ("(native_result != 0 && native_result != 1)", "(native_result < 0)"),
        )
        for old, new in mutations:
            with self.subTest(mutation=old):
                self.assert_rejected(old, new)

    def test_details_early_return_and_dead_decode_are_rejected(self) -> None:
        for changed in ("return 0; " + DECODE_CALL, "if (0) { " + DECODE_CALL + " }", "/* " + DECODE_CALL + " */",
                        DECODE_CALL.replace("intervention->log", "0")):
            with self.subTest(changed=changed):
                self.assert_rejected(DECODE_CALL, changed)

    def test_details_cannot_overwrite_or_bypass_the_decoded_decision(self) -> None:
        for suffix in (
            " decision->rule_id = 42;",
            " init_decision(decision, phase);",
            " memset(decision, 0, sizeof(*decision));",
            " return 0;",
            " if (phase == 4) { return 0; }",
        ):
            with self.subTest(suffix=suffix):
                self.assert_rejected(DECODE_CALL, DECODE_CALL + suffix)

    def test_details_enforcement_and_native_cleanup_cannot_be_bypassed(self) -> None:
        mutations = (
            ("intervention->disruptive && !decision->body_limit)",
             "intervention->disruptive && decision->body_limit)"),
            ("if (capture_intervention_action(intervention, body_limit, decision) != 0)",
             "if (capture_intervention_action(intervention, body_limit, decision) == 0)"),
            ("decision->disruptive = intervention->disruptive;", "decision->disruptive = 0;"),
            ("decision->status = intervention->status;", "decision->status = 200;"),
            (DETAILS_CALL + " {\n        msc_intervention_cleanup(&intervention);", DETAILS_CALL + " {"),
        )
        for old, new in mutations:
            with self.subTest(mutation=old):
                self.assert_rejected(old, new)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
