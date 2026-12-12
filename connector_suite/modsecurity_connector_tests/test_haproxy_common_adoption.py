#!/usr/bin/env python3
"""Mutation coverage for HAProxy's global Common-adoption checker."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool
from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import runtime_file_containing
import os
import re

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from modsecurity_connector_tests.checker_fixture_repository import fixture_environment


ROOT = connector_root()
CHECKER_DIRECTORY = source_path('ci/checks/connectors/haproxy', root=ROOT)
HAPROXY_DIRECTORY = source_path('connectors/haproxy', root=ROOT)
MAPPER_RELATIVE_PATH = Path("connectors/haproxy/src/haproxy_modsecurity_mapper.c")


def replace_once(path: Path, old: str, new: str) -> None:
    """Replace one expected source fragment or fail the test setup loudly."""
    source = path.read_text(encoding="utf-8")
    if source.count(old) != 1:
        raise AssertionError(f"expected one mutable fragment in {path}: {old!r}")
    path.write_text(source.replace(old, new, 1), encoding="utf-8")


PHASE4_PREDICATE = """static int decision_log_phase4_disruptive(
        const notify_request *request,
        const haproxy_modsecurity_decision *decision,
        int modsecurity_processed) {
    return modsecurity_processed && request->http_metadata.is_response_body &&
        decision->phase == 4 && decision->disruptive != 0 &&
        decision->error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE;
}

"""
PHASE4_INLINE = """phase4_disruptive = modsecurity_processed && request->http_metadata.is_response_body &&
        decision->phase == 4 && decision->disruptive != 0 &&
        decision->error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE;"""
PHASE4_HELPER_ASSIGNMENT = """phase4_disruptive = decision_log_phase4_disruptive(
        request, decision, modsecurity_processed);"""
PHASE4_RENDERER_ASSIGNMENT = 'const int ' + PHASE4_HELPER_ASSIGNMENT


def renderer_source(mapper: Path) -> Path:
    runtime = mapper.with_name("haproxy_spop_diagnostic_runtime.c")
    return runtime_file_containing(runtime, 'static void decision_log_render_metadata(')


def use_derived_phase4_renderer(mapper: Path) -> Path:
    """Exercise the derived form against either supported Parent source shape."""
    path = renderer_source(mapper)
    source = path.read_text(encoding="utf-8")
    if 'static int decision_log_phase4_disruptive(' in source:
        return path
    replace_once(path, 'static void decision_log_render_metadata(',
                 PHASE4_PREDICATE + 'static void decision_log_render_metadata(')
    signature = re.search(r'static void decision_log_render_metadata\([\s\S]*?\) \{', source)
    if signature is None:
        raise AssertionError('expected one renderer definition')
    old_signature = signature.group(0)
    new_signature = old_signature.replace('        int phase4_disruptive,\n', '')
    if new_signature == old_signature:
        new_signature = old_signature.replace(',\n        int phase4_disruptive)', ')')
    if new_signature == old_signature:
        raise AssertionError('expected explicit renderer Phase4 parameter')
    replace_once(path, old_signature, new_signature)
    replace_once(path, '    const char *actual_action = NULL;\n',
                 '    const char *actual_action = NULL;\n    ' + PHASE4_RENDERER_ASSIGNMENT + '\n')
    replace_once(path, PHASE4_INLINE, PHASE4_HELPER_ASSIGNMENT)
    replace_once(path, 'modsecurity_processed, decision_text, phase4_disruptive',
                 'modsecurity_processed, decision_text')
    return path


def use_explicit_phase4_renderer(mapper: Path) -> None:
    """Keep the former renderer call contract covered after Parent refactoring."""
    path = renderer_source(mapper)
    source = path.read_text(encoding="utf-8")
    if PHASE4_RENDERER_ASSIGNMENT not in source:
        return
    replace_once(path, '    ' + PHASE4_RENDERER_ASSIGNMENT + '\n', '')
    replace_once(path, PHASE4_HELPER_ASSIGNMENT, PHASE4_INLINE)
    signature = re.search(r'static void decision_log_render_metadata\([\s\S]*?\) \{', source)
    if signature is None:
        raise AssertionError('expected one renderer definition')
    old_signature = signature.group(0)
    new_signature = old_signature.replace('const char *decision_text',
                                         'const char *decision_text,\n        int phase4_disruptive')
    replace_once(path, old_signature, new_signature)
    call = re.search(r'decision_log_render_metadata\(file, state, request, decision,\s*'
                     r'modsecurity_processed, decision_text(?:, request_body_event)?\);', source)
    if call is None:
        raise AssertionError('expected derived renderer call')
    replace_once(path, call.group(0), call.group(0).replace(
        'modsecurity_processed, decision_text',
        'modsecurity_processed, decision_text, phase4_disruptive'))


class HaproxyCommonAdoptionCheckerTests(unittest.TestCase):
    """Exercise current mapper controls through isolated checker mutations."""

    def _copy_repository(self, destination: Path) -> Path:
        (destination / "Makefile").write_text(
            "# synthetic checker repository\n", encoding="utf-8"
        )
        checker_destination = destination / "ci" / "checks" / "connectors" / "haproxy"
        checker_destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(CHECKER_DIRECTORY, checker_destination)
        haproxy_destination = destination / "connectors" / "haproxy"
        haproxy_destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(HAPROXY_DIRECTORY, haproxy_destination)
        shutil.copytree(source_path("common/include", root=ROOT), destination / "common/include")
        return destination / MAPPER_RELATIVE_PATH

    def _run_checker(self, mutate=None) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="haproxy-common-adoption-") as temporary:
            repository = Path(temporary)
            mapper = self._copy_repository(repository)
            if mutate is not None:
                mutate(mapper)
            environment = fixture_environment(repository)
            return subprocess.run(
                [
                    sys.executable,
                    str(
                        repository
                        / "ci"
                        / "checks"
                        / "connectors"
                        / "haproxy"
                        / "check-haproxy-common-adoption.py"
                    ),
                ],
                cwd=repository,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

    def _assert_rejected(self, mutate, message: str) -> None:
        result = self._run_checker(mutate)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stdout + result.stderr)

    def test_current_host_contract_is_accepted(self) -> None:
        result = self._run_checker()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_predicted_pre_ack_action_is_rejected_despite_comment(self) -> None:
        def mutate(mapper: Path) -> None:
            runtime = mapper.with_name("haproxy_spop_diagnostic_runtime.c")
            replace_once(runtime_file_containing(runtime, 'actual_action = "";'), 'actual_action = "";', 'actual_action = "deny";')
            with runtime.open("a", encoding="utf-8") as source:
                source.write('\n/* actual_action = ""; */\n')

        self._assert_rejected(
            mutate,
            "HAProxy pre-ACK response metadata leaves actual host action and transport unobserved",
        )

    def test_predicted_pre_ack_transport_is_rejected_despite_comment(self) -> None:
        def mutate(mapper: Path) -> None:
            runtime = mapper.with_name("haproxy_spop_diagnostic_runtime.c")
            guard = 'JSON_FIELD_STRING("transport_result", "not_observable");'
            replace_once(runtime_file_containing(runtime, guard), guard,
                         'JSON_FIELD_STRING("transport_result", "status_returned");')
            with runtime.open("a", encoding="utf-8") as source:
                source.write(f'\n/* {guard} */\n')

        self._assert_rejected(
            mutate,
            "HAProxy pre-ACK response metadata leaves actual host action and transport unobserved",
        )

    def test_removed_metadata_renderer_call_is_rejected_despite_foreign_decoys(self) -> None:
        def mutate(mapper: Path) -> None:
            runtime = mapper.with_name("haproxy_spop_diagnostic_runtime.c")
            path = renderer_source(mapper)
            source = path.read_text(encoding="utf-8")
            match = re.search(
                r'decision_log_render_metadata\(file, state, request, decision,\s*'
                r'modsecurity_processed, decision_text(?:, phase4_disruptive)?'
                r'(?:, request_body_event)?\);', source)
            self.assertIsNotNone(match, "expected one live renderer call")
            call = match.group(0)
            replace_once(path, call, "/* renderer omitted */")
            with runtime.open("a", encoding="utf-8") as source:
                source.write(f"\n/* {call} */\nstatic void foreign_renderer_decoy(void) {{\n{call}\n}}\n")

        self._assert_rejected(
            mutate,
            "HAProxy mandatory decision writer invokes the metadata renderer with current operation state",
        )

    def test_derived_phase4_renderer_is_accepted(self) -> None:
        result = self._run_checker(use_derived_phase4_renderer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_explicit_phase4_renderer_is_accepted(self) -> None:
        result = self._run_checker(use_explicit_phase4_renderer)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_altered_derived_phase4_predicate_is_rejected_despite_comment(self) -> None:
        conditions = (
            'modsecurity_processed && ',
            'request->http_metadata.is_response_body &&',
            'decision->phase == 4 && ',
            'decision->disruptive != 0 &&',
            'decision->error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE',
        )
        for condition in conditions:
            with self.subTest(condition=condition):
                def mutate(mapper: Path) -> None:
                    path = use_derived_phase4_renderer(mapper)
                    replacement = '1' if condition == conditions[-1] else ''
                    predicate = PHASE4_PREDICATE.rstrip()
                    replace_once(path, predicate, predicate.replace(condition, replacement, 1))
                    with path.open("a", encoding="utf-8") as source:
                        source.write('\n/* ' + PHASE4_PREDICATE + ' */\n')

                self._assert_rejected(
                    mutate,
                    "HAProxy derived Phase4 state uses the complete native predicate in writer and renderer",
                )

    def test_missing_derived_phase4_predicate_is_rejected_despite_comment(self) -> None:
        def mutate(mapper: Path) -> None:
            path = use_derived_phase4_renderer(mapper)
            replace_once(path, PHASE4_PREDICATE.rstrip(), '/* predicate omitted */')
            with path.open("a", encoding="utf-8") as source:
                source.write('\n/* ' + PHASE4_PREDICATE + ' */\n')

        self._assert_rejected(
            mutate,
            "HAProxy derived Phase4 state uses the complete native predicate in writer and renderer",
        )

    def test_unbound_derived_phase4_state_is_rejected(self) -> None:
        for owner in ('writer', 'renderer'):
            with self.subTest(owner=owner):
                def mutate(mapper: Path) -> None:
                    path = use_derived_phase4_renderer(mapper)
                    if owner == 'renderer':
                        replace_once(path, PHASE4_RENDERER_ASSIGNMENT, 'const int phase4_disruptive = 1;')
                    else:
                        source = path.read_text(encoding="utf-8")
                        fragment = '    ' + PHASE4_HELPER_ASSIGNMENT
                        if source.count(fragment) != 1:
                            raise AssertionError('expected one writer predicate assignment')
                        path.write_text(source.replace(fragment, '    phase4_disruptive = 1;', 1), encoding="utf-8")

                self._assert_rejected(
                    mutate,
                    "HAProxy derived Phase4 state uses the complete native predicate in writer and renderer",
                )

    def test_predicted_common_event_action_is_rejected_despite_safe_renderer(self) -> None:
        def mutate(mapper: Path) -> None:
            runtime = mapper.with_name("haproxy_spop_diagnostic_runtime.c")
            action = 'phase4_requested_action(decision, decision_text), "",'
            replace_once(runtime_file_containing(runtime, action), action, action.replace('""', '"deny"'))
            with runtime.open("a", encoding="utf-8") as source:
                source.write(f"\n/* {action} */\n")

        self._assert_rejected(
            mutate,
            "HAProxy pre-ACK response metadata leaves actual host action and transport unobserved",
        )

    def test_removed_preallocation_host_rejection_is_rejected_despite_decoys(self) -> None:
        def mutate(mapper: Path) -> None:
            replace_once(
                mapper,
                "haproxy_validate_source_headers(src->headers, src->header_count, 1,",
                "haproxy_validate_source_headers(src->headers, src->header_count, 0,",
            )
            with mapper.open("a", encoding="utf-8") as source:
                source.write(
                    "\n/* haproxy_validate_source_headers(src->headers, src->header_count, 1, */\n"
                    "static int foreign_host_validation_decoy(void)\n"
                    "{\n"
                    "    return haproxy_validate_source_headers(0, 0U, 1, 0, 0U);\n"
                    "}\n"
                )

        self._assert_rejected(
            mutate,
            "request mapper validates exactly one Host before owned-header allocation",
        )

    def test_ignored_preallocation_host_rejection_is_rejected_despite_comment(self) -> None:
        def mutate(mapper: Path) -> None:
            guard = (
                "if (haproxy_validate_source_headers(src->headers, src->header_count, 1,\n"
                "            error, error_len) != 1) {\n"
                "        return 0;\n"
                "    }\n"
            )
            replace_once(
                mapper,
                guard,
                "(void)haproxy_validate_source_headers(src->headers, src->header_count, 1,\n"
                "            error, error_len);\n",
            )
            with mapper.open("a", encoding="utf-8") as source:
                source.write(f"\n/* {guard} */\n")

        self._assert_rejected(
            mutate,
            "request mapper validates exactly one Host before owned-header allocation",
        )

    def test_removed_empty_host_cleanup_rejection_is_rejected_despite_comment(self) -> None:
        def mutate(mapper: Path) -> None:
            replace_once(
                mapper,
                "if (host_header == 0 || host_header->value == 0 ||\n"
                "            host_header->value_size == 0U) {\n",
                "if (host_header == 0) {\n",
            )
            with mapper.open("a", encoding="utf-8") as source:
                source.write(
                    "\n/* if (host_header == 0 || host_header->value == 0 ||\n"
                    "            host_header->value_size == 0U) {\n"
                    "        haproxy_modsecurity_mapped_request_cleanup(out);\n"
                    "        return 0;\n"
                    "    } */\n"
                )

        self._assert_rejected(
            mutate,
            "request mapper rejects empty Host and cleans allocated mapper state",
        )

    def test_reintroduced_server_ip_hostname_fallback_is_rejected_despite_decoys(self) -> None:
        def mutate(mapper: Path) -> None:
            replace_once(
                mapper,
                "out->request.hostname = host_header->value;",
                "out->request.hostname = src->server_ip;",
            )
            with mapper.open("a", encoding="utf-8") as source:
                source.write(
                    "\n/* out->request.hostname = host_header->value; */\n"
                    "static void foreign_hostname_decoy(void)\n"
                    "{\n"
                    "    out->request.hostname = host_header->value;\n"
                    "}\n"
                )

        self._assert_rejected(
            mutate,
            "request mapper derives hostname from validated Host and keeps server_ip as server address",
        )

    def test_inverted_common_validation_return_is_rejected_despite_comment(self) -> None:
        def mutate(mapper: Path) -> None:
            replace_once(
                mapper,
                "rc = msconnector_request_mapper_validate_output(contract, &out->request, error, error_len);\n"
                "    if (rc != 1) {",
                "rc = msconnector_request_mapper_validate_output(contract, &out->request, error, error_len);\n"
                "    if (rc == 1) {",
            )
            with mapper.open("a", encoding="utf-8") as source:
                source.write("\n/* if (rc != 1) { return 0; } */\n")

        self._assert_rejected(
            mutate,
            "request mapper evaluates Common validation returns and cleans failures",
        )

    def test_inverted_response_validation_is_rejected_despite_comment_decoy(self) -> None:
        def mutate(mapper: Path) -> None:
            validation = (
                "rc = msconnector_response_mapper_validate_output(contract, &out->response, error, error_len);\n"
                "    if (rc != 1) {\n"
                "        haproxy_modsecurity_mapped_response_cleanup(out);\n"
                "        return 0;\n"
                "    }\n"
            )
            replace_once(
                mapper,
                validation,
                validation.replace("if (rc != 1)", "if (rc == 1)"),
            )
            with mapper.open("a", encoding="utf-8") as source:
                source.write(f"\n/* {validation} */\n")

        self._assert_rejected(
            mutate,
            "response mapper evaluates Common validation returns and cleans failures",
        )

    def test_inverted_config_merge_is_rejected_despite_comment_decoy(self) -> None:
        def mutate(mapper: Path) -> None:
            binding = mapper.parent / "haproxy_modsecurity_binding.c"
            merge_guard = (
                "if (msconnector_config_merge(&created->common_config, &created->common_config,\n"
                "                &config->common_config) != 1 ||\n"
                "                msconnector_config_validate(&created->common_config, config_error,\n"
                "                    sizeof(config_error)) != 1) {\n"
                "            copy_message(decision->log_message, sizeof(decision->log_message),\n"
                "                config_error[0] != '\\0' ? config_error : \"Common config validation failed\");\n"
                "            haproxy_modsecurity_engine_destroy(created);\n"
                "            return 1;\n"
                "        }\n"
            )
            replace_once(
                binding,
                merge_guard,
                merge_guard.replace(
                    "&config->common_config) != 1 ||",
                    "&config->common_config) == 1 ||",
                ),
            )
            with binding.open("a", encoding="utf-8") as source:
                source.write(f"\n/* {merge_guard} */\n")

        self._assert_rejected(
            mutate,
            "engine configuration treats Common merge and validation return 1 as success",
        )



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
