"""Bounded unit tests for the standalone upstream-NGINX adapter.

These tests use ordinary configuration strings and simulated host processes.
They do not execute the Framework's HTTP case corpus or claim host coverage.
"""

from __future__ import annotations

from contextlib import ExitStack, nullcontext
import http.client
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from modsecurity_test_framework import upstream_nginx_runtime as runtime_module
from modsecurity_test_framework.upstream_nginx_runtime import (
    NginxRuntime,
    RuntimeBlocked,
    RuntimeConfig,
    fixture_server,
    quote_nginx,
    render_config,
    send_request,
)


FRAMEWORK_ROOT = Path(__file__).resolve().parents[2]


def harmless_case() -> dict:
    return {
        "name": "upstream_adapter_unit_fixture",
        "rules": "SecRuleEngine On\n",
        "request": {"method": "GET", "path": "/"},
        "response": {"body": "fixture response\n"},
        "expect": {"status": 200},
    }


class _NginxFixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="nginx-upstream-unit-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.case_root = self.root / "case"
        self.case_root.mkdir()
        self.binary = self.root / "nginx"

    def config(self, **overrides) -> RuntimeConfig:
        arguments = {
            "binary": self.binary,
            "output_root": self.root,
            "framework_root": FRAMEWORK_ROOT,
        }
        arguments.update(overrides)
        return RuntimeConfig(**arguments)


class NginxConfigurationTests(_NginxFixture):
    def test_builtin_mode_uses_existing_module_without_load_module(self) -> None:
        rendered = render_config(harmless_case(), self.config(), self.case_root, 18080, 19090)
        self.assertNotIn("load_module", rendered)
        self.assertIn("modsecurity on;", rendered)
        self.assertIn("127.0.0.1:18080", rendered)
        self.assertIn("http://127.0.0.1:19090", rendered)

    def test_dynamic_mode_uses_the_explicit_module_path(self) -> None:
        module = self.root / "module folder" / "ngx_http_modsecurity_module.so"
        module.parent.mkdir()
        module.write_bytes(b"unit-test placeholder")
        rendered = render_config(
            harmless_case(),
            self.config(module_mode="dynamic", module_path=module),
            self.case_root,
            18080,
            19090,
        )
        self.assertIn("load_module " + quote_nginx(str(module)) + ";", rendered)
        self.assertIn("modsecurity on;", rendered)

    def test_generated_listener_and_proxy_are_loopback_only(self) -> None:
        rendered = render_config(harmless_case(), self.config(), self.case_root, 18080, 19090)
        self.assertNotIn("0.0.0.0", rendered)
        self.assertNotIn("listen 18080", rendered)
        self.assertIn("127.0.0.1:18080", rendered)
        self.assertIn("127.0.0.1:19090", rendered)

    def test_quoted_path_preserves_spaces_quotes_backslashes_and_dollars(self) -> None:
        value = 'a folder/"quoted"/back\\slash/$name'
        quoted = quote_nginx(value)
        self.assertTrue(quoted.startswith('"') and quoted.endswith('"'))
        self.assertIn('a folder/', quoted)
        self.assertIn('\\"quoted\\"', quoted)
        self.assertIn('back\\\\slash', quoted)
        self.assertIn('\\$name', quoted)

    def test_control_characters_cannot_enter_quoted_config_values(self) -> None:
        for character in ("\n", "\r", "\x00"):
            with self.subTest(character=repr(character)):
                with self.assertRaises((ValueError, RuntimeError)):
                    quote_nginx("ordinary" + character + "path")


class NginxLifecycleTests(_NginxFixture):
    def setUp(self) -> None:
        super().setUp()
        self.binary.write_bytes(b"nonexecuted unit-test binary placeholder")
        self.binary.chmod(0o700)
        for name in ("audit", "client-body", "proxy-temp"):
            (self.case_root / name).mkdir(mode=0o700)

    def run_stubbed(self, case: dict, *, body: bytes = b"fixture response\n",
                    config_status: int = 0, ready_error=None, stop_error=None,
                    before_request=None, process=None, use_real_stop=False):
        runtime = NginxRuntime(self.config())
        if process is None:
            process = Mock(name="unit-test nginx process")
            process.pid = 123456789

        def respond(*_args):
            if before_request is not None:
                before_request()
            return {"status": 200, "transport": "http_status", "header_names": ["content-type"]}, body

        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime, "_case_directory", return_value=self.case_root))
            stack.enter_context(patch.object(runtime_module, "fixture_server", return_value=nullcontext(19090)))
            stack.enter_context(patch.object(runtime_module, "_free_port", return_value=18080))
            stack.enter_context(patch.object(
                runtime, "_check_config", return_value=subprocess.CompletedProcess([], config_status, "unit fixture")
            ))
            started = stack.enter_context(patch.object(runtime, "_start", return_value=process))
            stack.enter_context(patch.object(runtime, "_wait_ready", side_effect=ready_error))
            stop_patch = (patch.object(runtime, "_stop", wraps=runtime._stop) if use_real_stop
                          else patch.object(runtime, "_stop", side_effect=stop_error, return_value=(0, False)))
            stopped = stack.enter_context(stop_patch)
            sent = stack.enter_context(patch.object(runtime_module, "send_request", side_effect=respond))
            result = runtime.run_case(case, "yaml:unit:ordinary-case")
        return result, started, stopped, sent, process

    def test_correct_status_does_not_hide_wrong_response_body(self) -> None:
        case = harmless_case()
        case["expect"]["response_contains"] = "expected unit content"
        result, _, stopped, _, process = self.run_stubbed(case, body=b"different unit content")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["observations"]["http_status"], 200)
        stopped.assert_called_once_with(process)
        self.assertNotIn("expected unit content", str(result))
        self.assertIn("expected unit content", (self.case_root / "assertions.log").read_text())

    def test_declared_rule_id_requires_an_observed_record(self) -> None:
        case = harmless_case()
        case["expect"]["rule_id"] = 42
        result, _, _, _, _ = self.run_stubbed(case)
        self.assertEqual(result["status"], "fail")
        self.assertNotIn(42, result.get("observations", {}).get("rule_ids", []))

    def test_explicit_none_rule_id_remains_a_pass_through_expectation(self) -> None:
        case = harmless_case()
        case["expect"]["rule_id"] = "none"
        result, _, _, _, _ = self.run_stubbed(case)
        self.assertEqual(result["status"], "pass")

    def test_rule_identity_comes_from_the_observed_log(self) -> None:
        case = harmless_case()
        case["expect"]["rule_id"] = 42

        def write_log():
            (self.case_root / "error.log").write_text(
                'ModSecurity: Warning. [id "42"] [msg "ordinary unit marker"]\n', encoding="utf-8"
            )

        result, _, _, _, _ = self.run_stubbed(case, before_request=write_log)
        self.assertEqual(result["status"], "pass")
        self.assertIn(42, result["observations"].get("rule_ids", []))

    def test_audit_file_is_checked_after_the_host_has_stopped(self) -> None:
        case = harmless_case()
        case["rules"] += (
            "SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts ABHZ\n"
            'SecAuditLog "@@AUDIT_LOG@@"\nSecAuditLogStorageDir "@@AUDIT_LOG_DIR@@"\n'
        )
        case["expect"]["audit_log"] = {"required": True, "message": "unit audit message"}

        def write_audit():
            (self.case_root / "audit.log").write_text("unit audit message\n", encoding="utf-8")

        result, _, stopped, _, process = self.run_stubbed(case, before_request=write_audit)
        self.assertEqual(result["status"], "pass")
        stopped.assert_called_once_with(process)
        self.assertNotIn("unit audit message", str(result))
        self.assertEqual((self.case_root / "response.body").read_bytes(), b"fixture response\n")

    def test_configuration_rejection_does_not_start_a_host(self) -> None:
        result, started, stopped, sent, _ = self.run_stubbed(harmless_case(), config_status=1)
        self.assertEqual(result["status"], "fail")
        self.assertIn("nginx_config_rejected", result["errors"])
        started.assert_not_called()
        stopped.assert_not_called()
        sent.assert_not_called()

    def test_readiness_failure_stops_the_owned_process_and_sends_no_case(self) -> None:
        result, started, stopped, sent, process = self.run_stubbed(
            harmless_case(), ready_error=RuntimeBlocked("unit_readiness_timeout")
        )
        self.assertEqual(result["status"], "blocked")
        self.assertIn("unit_readiness_timeout", result["errors"])
        stopped.assert_called_once_with(process)
        sent.assert_not_called()
        self.assertTrue(started.call_args.args[1].closed)

    def test_stop_failure_keeps_result_failed_and_retries_cleanup(self) -> None:
        result, _, stopped, _, _ = self.run_stubbed(
            harmless_case(), stop_error=[OSError("unit shutdown failure"), (0, False)]
        )
        self.assertEqual(result["status"], "fail")
        self.assertGreaterEqual(stopped.call_count, 2)

    def test_valid_response_does_not_hide_process_exit_failure(self) -> None:
        for already_exited in (True, False):
            with self.subTest(already_exited=already_exited):
                process = Mock(name="simulated failed nginx process")
                process.poll.return_value = -signal.SIGTERM if already_exited else None
                process.wait.return_value = -signal.SIGTERM
                result, _, _, sent, _ = self.run_stubbed(
                    harmless_case(), process=process, use_real_stop=True
                )
                sent.assert_called_once()
                self.assertEqual(result["observations"]["http_status"], 200)
                self.assertEqual(result["observations"]["nginx_exit_code"], -signal.SIGTERM)
                self.assertFalse(result["observations"]["nginx_forced_shutdown"])
                self.assertEqual(result["status"], "fail")
                self.assertIn("nginx_exited_unsuccessfully", result["errors"])
                if already_exited:
                    process.send_signal.assert_not_called()
                    process.wait.assert_not_called()
                else:
                    process.send_signal.assert_called_once_with(signal.SIGQUIT)

    def test_shutdown_timeout_fails_even_if_final_exit_code_is_zero(self) -> None:
        process = Mock(name="simulated slow nginx process")
        process.pid = 123456789
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired(["unit fixture"], 2), 0]
        with patch.object(runtime_module.os, "killpg") as kill_group:
            result, _, _, sent, _ = self.run_stubbed(
                harmless_case(), process=process, use_real_stop=True
            )
        sent.assert_called_once()
        kill_group.assert_called_once_with(process.pid, signal.SIGKILL)
        self.assertEqual(result["observations"]["http_status"], 200)
        self.assertEqual(result["observations"]["nginx_exit_code"], 0)
        self.assertTrue(result["observations"]["nginx_forced_shutdown"])
        self.assertEqual(result["status"], "fail")
        self.assertIn("nginx_shutdown_timeout", result["errors"])

    def test_no_crs_variant_is_explicit_and_restored_after_failure(self) -> None:
        with patch.dict(os.environ, {"MODSECURITY_TEST_VARIANT": "with-crs"}):
            result, _, _, _, _ = self.run_stubbed(harmless_case(), config_status=1)
            self.assertEqual(result["status"], "fail")
            self.assertEqual(os.environ["MODSECURITY_TEST_VARIANT"], "with-crs")

    def test_inherited_crs_variant_does_not_change_no_crs_expectation(self) -> None:
        case = harmless_case()
        case["expect"]["variants"] = {"with-crs": {"status": 403}}
        with patch.dict(os.environ, {"MODSECURITY_TEST_VARIANT": "with-crs"}):
            result, _, _, _, _ = self.run_stubbed(case)
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["observations"]["http_status"], 200)
            self.assertEqual(os.environ["MODSECURITY_TEST_VARIANT"], "with-crs")

    def test_no_crs_baseline_uses_the_canonical_rules_preamble(self) -> None:
        case = harmless_case()
        case["no_crs_baseline"] = True
        result, _, _, _, _ = self.run_stubbed(case)
        self.assertEqual(result["status"], "pass")
        expected = (FRAMEWORK_ROOT / "tests/rules/no-crs-baseline.conf").read_text(encoding="utf-8")
        self.assertTrue((self.case_root / "rules.conf").read_text(encoding="utf-8").startswith(expected))

    def test_case_directories_are_private_and_use_hashed_identifiers(self) -> None:
        runtime = NginxRuntime(self.config())
        created = runtime._case_directory("yaml:unit:ordinary-case")
        self.assertTrue(created.is_relative_to(self.root))
        self.assertEqual(created.stat().st_mode & 0o777, 0o700)
        self.assertNotIn("ordinary-case", created.name)
        self.assertEqual((created / "audit").stat().st_mode & 0o777, 0o700)

    def test_start_uses_argument_list_and_its_own_process_session(self) -> None:
        runtime = NginxRuntime(self.config())
        with (self.case_root / "process.log").open("wb") as log:
            with patch.object(runtime_module.subprocess, "Popen") as popen:
                runtime._start(self.case_root, log)
        self.assertIsInstance(popen.call_args.args[0], list)
        self.assertEqual(popen.call_args.args[0][0], str(self.binary))
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        self.assertIsNot(popen.call_args.kwargs.get("shell"), True)

    def test_configuration_test_needs_matching_exit_code_and_diagnostics(self) -> None:
        runtime = NginxRuntime(self.config())
        descriptor = {
            "operation": "configtest", "directive": "modsecurity", "value": "ordinary-invalid-value",
            "expected_exit_code": 1, "diagnostic_fragments": ["unit diagnostic"],
        }
        for exit_status, output, expected in (
            (1, "unit diagnostic", "pass"),
            (0, "unit diagnostic", "fail"),
            (1, "unrelated message", "fail"),
        ):
            with self.subTest(exit_status=exit_status, output=output):
                with patch.object(runtime, "_check_config", return_value=subprocess.CompletedProcess([], exit_status, output)):
                    result = runtime.run_configuration(descriptor, "no-crs-baseline:unit-config")
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["evidence_type"], "configuration")


class OrdinaryHTTPFixtureTests(unittest.TestCase):
    def test_request_duplicate_names_and_empty_values_are_preserved(self) -> None:
        case = harmless_case()
        case["request"]["headers"] = [
            {"name": "X-Unit", "value": "one"},
            {"name": "X-Unit", "value": "two"},
            {"name": "X-Empty", "value": ""},
        ]
        connection = Mock()
        response = connection.getresponse.return_value
        response.status = 200
        response.getheaders.return_value = [("Content-Type", "text/plain")]
        response.read.return_value = b"ordinary response"
        with patch.object(runtime_module.http.client, "HTTPConnection", return_value=connection) as create:
            observed, body = send_request(case, 18080, 1.0)
        create.assert_called_once_with("127.0.0.1", 18080, timeout=1.0)
        self.assertEqual(
            [call.args for call in connection.putheader.call_args_list],
            [("X-Unit", "one"), ("X-Unit", "two"), ("X-Empty", "")],
        )
        self.assertEqual(observed["status"], 200)
        self.assertEqual(body, b"ordinary response")
        connection.close.assert_called_once()

    def test_declared_fixture_preserves_multivalue_headers_and_content_type(self) -> None:
        case = harmless_case()
        case["response"] = {
            "body": "ordinary fixture", "content_type": "text/x-unit-fixture",
            "headers": {"X-Unit": ["one", "two"]},
        }
        with fixture_server(case) as port:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                connection.request("GET", "/")
                response = connection.getresponse()
                headers = response.getheaders()
                body = response.read()
            finally:
                connection.close()
        self.assertEqual([value for name, value in headers if name.lower() == "x-unit"], ["one", "two"])
        self.assertIn(("Content-Type", "text/x-unit-fixture"), headers)
        self.assertEqual(body, b"ordinary fixture")

    def test_explicit_missing_content_type_remains_absent(self) -> None:
        case = harmless_case()
        case["response"]["omit_headers"] = ["Content-Type"]
        with fixture_server(case) as port:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                connection.request("GET", "/")
                response = connection.getresponse()
                headers = response.getheaders()
                response.read()
            finally:
                connection.close()
        self.assertNotIn("content-type", {name.lower() for name, _ in headers})


if __name__ == "__main__":
    unittest.main()
