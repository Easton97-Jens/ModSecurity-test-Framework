"""Unit tests for the P1-P4 lifecycle matrix; no host is started."""
import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from modsecurity_test_framework.runners import live_matrix as matrix
from modsecurity_test_framework.runners import live_matrix_hosts as hosts
from modsecurity_test_framework.runners import live_matrix_run as run


class MatrixShapeTest(unittest.TestCase):
    def test_every_phase_action_mode_and_protocol_is_covered(self):
        cases = list(matrix.cases())
        # 3 actions for P1-P3, plus 3 actions in two sizes for P4.
        self.assertEqual(len(cases), (9 + 6) * len(matrix.MODES) * len(matrix.PROTOCOLS))
        self.assertEqual(len({case.case_id for case in cases}), len(cases))
        seen = {(c.phase, c.action, c.mode, c.protocol) for c in cases}
        for phase in matrix.PHASES:
            for action in matrix.ACTIONS:
                for mode in matrix.MODES:
                    for protocol in matrix.PROTOCOLS:
                        self.assertIn((phase, action, mode, protocol), seen)

    def test_every_rule_has_its_own_id_and_phase(self):
        for (phase, action), rule_id in matrix.RULE_IDS.items():
            line = next(line for line in matrix.RULES.splitlines() if f"id:{rule_id}," in line)
            self.assertIn(f"phase:{phase},", line)
            self.assertIn("deny" if action == "deny" else "redirect:", line)


class ExpectationTest(unittest.TestCase):
    def test_held_response_gets_the_rule_result_in_every_mode(self):
        for mode in matrix.MODES:
            deny = matrix.Case(4, "deny", mode, "h1", "small").expected()
            self.assertEqual((deny["status"], deny["late"]), (403, False))
            redirect = matrix.Case(4, "redirect", mode, "h2", "small").expected()
            self.assertEqual(redirect["location"], "https://matrix.invalid/p4")

    def test_large_response_follows_the_mode(self):
        safe = matrix.Case(4, "deny", "safe", "h1", "large").expected()
        self.assertEqual((safe["status"], safe["complete"], safe["late"]), (200, True, True))
        for mode in ("off", "strict"):
            cut = matrix.Case(4, "deny", mode, "h1", "large").expected()
            self.assertEqual((cut["status"], cut["complete"]), (200, False))

    def test_allow_expects_the_complete_body(self):
        expected = matrix.Case(2, "allow", "strict", "h3").expected()
        self.assertEqual((expected["status"], expected["complete"], expected["rule_id"]), (200, True, None))

    def test_requests_place_the_trigger_in_the_inspected_part(self):
        self.assertIn("p1=deny", matrix.Case(1, "deny", "off", "h1").request()["path"])
        post = matrix.Case(2, "redirect", "off", "h1").request()
        self.assertEqual((post["method"], post["body"]), ("POST", "p2=redirect"))
        self.assertIn("p3=deny", matrix.Case(3, "deny", "off", "h1").request()["path"])


class BackendTest(unittest.TestCase):
    def test_marker_ends_a_body_of_the_exact_size(self):
        headers, body = matrix.backend_response({"p4": "deny", "size": "large"})
        self.assertEqual(len(body), matrix.LARGE_BODY)
        self.assertTrue(body.endswith(matrix.P4_MARKER["deny"].encode()))
        self.assertNotIn(matrix.P4_MARKER["deny"].encode(), body[: matrix.HOLD_LIMIT])
        self.assertEqual(headers["Content-Type"], "text/html")

    def test_phase3_trigger_is_a_response_header(self):
        headers, body = matrix.backend_response({"p3": "redirect"})
        self.assertEqual(headers["X-Matrix-P3"], "redirect")
        self.assertEqual(len(body), matrix.SMALL_BODY)


class EvaluateTest(unittest.TestCase):
    def test_cut_off_response_passes_in_strict(self):
        case = matrix.Case(4, "deny", "strict", "h2", "large")
        observed = {"status": 200, "bytes": 70000, "exit_code": 92, "http_version": "2"}
        self.assertEqual(matrix.evaluate(case, observed, {910401}), [])

    def test_complete_response_fails_in_strict(self):
        case = matrix.Case(4, "deny", "strict", "h1", "large")
        observed = {"status": 200, "bytes": matrix.LARGE_BODY, "exit_code": 0, "http_version": "1.1"}
        self.assertIn("response was not cut off", matrix.evaluate(case, observed, {910401}))

    def test_complete_body_with_curl_error_is_not_a_cut_off(self):
        for mode in ("strict", "off"):
            for exit_code in (18, 28, 56, 92, 95):
                with self.subTest(mode=mode, exit_code=exit_code):
                    case = matrix.Case(4, "deny", mode, "h2", "large")
                    observed = {
                        "status": 200, "bytes": matrix.LARGE_BODY,
                        "exit_code": exit_code, "http_version": "2",
                    }
                    self.assertIn("response was not cut off", matrix.evaluate(case, observed, {910401}))

    def test_partial_body_timeout_is_not_a_cut_off(self):
        case = matrix.Case(4, "deny", "strict", "h1", "large")
        observed = {"status": 200, "bytes": 70000, "exit_code": 28, "http_version": "1.1"}
        self.assertTrue(any("curl exit 28" in p for p in matrix.evaluate(case, observed, {910401})))

    def test_invalid_cut_off_observations_fail(self):
        case = matrix.Case(4, "deny", "strict", "h2", "large")
        for byte_count in (None, -1, True, matrix.LARGE_BODY + 1):
            with self.subTest(bytes=byte_count):
                observed = {"status": 200, "bytes": byte_count, "exit_code": 92, "http_version": "2"}
                self.assertIn("response was not cut off", matrix.evaluate(case, observed, {910401}))
        for exit_code in (None, -9, False):
            with self.subTest(exit_code=exit_code):
                observed = {"status": 200, "bytes": 70000, "exit_code": exit_code, "http_version": "2"}
                self.assertTrue(matrix.evaluate(case, observed, {910401}))

    def test_early_interventions_require_a_completed_transfer(self):
        for phase in matrix.PHASES:
            for action in ("deny", "redirect"):
                with self.subTest(phase=phase, action=action):
                    case = matrix.Case(phase, action, "safe", "h1")
                    expected = case.expected()
                    observed = {
                        "status": expected["status"], "bytes": 150, "exit_code": 28,
                        "http_version": "1.1", "location": expected["location"],
                    }
                    problems = matrix.evaluate(case, observed, {expected["rule_id"]})
                    self.assertTrue(any("curl exit 28" in p for p in problems))

    def test_wrong_protocol_and_missing_rule_are_reported(self):
        case = matrix.Case(1, "deny", "safe", "h3")
        observed = {"status": 403, "bytes": 150, "exit_code": 0, "http_version": "2"}
        problems = matrix.evaluate(case, observed, set())
        self.assertIn("rule 910101 not logged", problems)
        self.assertIn("protocol 2 != 3", problems)


class EdgeCaseTest(unittest.TestCase):
    def test_sizes_sit_on_both_sides_of_the_hold_limit(self):
        self.assertLess(matrix.SMALL_BODY, matrix.HOLD_LIMIT)
        self.assertGreater(matrix.LARGE_BODY, matrix.HOLD_LIMIT)
        self.assertFalse(matrix.Case(4, "deny", "strict", "h1", "small").expected()["late"])

    def test_empty_query_gives_a_small_clean_body(self):
        headers, body = matrix.backend_response({})
        self.assertEqual(len(body), matrix.SMALL_BODY)
        self.assertNotIn("X-Matrix-P3", headers)
        self.assertEqual(set(body), {ord("x")})

    def test_allow_post_still_sends_a_form_body(self):
        self.assertEqual(matrix.Case(2, "allow", "off", "h1").request()["body"], "p2=none")

    def test_missing_observation_fields_fail(self):
        case = matrix.Case(1, "allow", "off", "h1")
        problems = matrix.evaluate(case, {}, set())
        self.assertIn("status None != 200", problems)
        self.assertTrue(any(p.startswith("body incomplete") for p in problems))

    def test_missing_logs_read_as_empty(self):
        missing = Path("/nonexistent/live-matrix/log")
        self.assertEqual(run.jsonl_rules(missing), {})
        self.assertEqual(run.error_log_rules(missing), {})

    def test_allow_needs_no_log_in_any_target(self):
        for target in hosts.LOG_TARGETS:
            self.assertEqual(run.routing_problems(target, None, set(), set()), [])

    def test_malformed_jsonl_lines_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "phase4.jsonl"
            log.write_text('not json\n{"transaction_id":"a","rule_id":""}\n'
                           '{"transaction_id":"a","rule_id":"910401"}\n')
            self.assertEqual(run.jsonl_rules(log), {"a": {910401}})


class LogRoutingTest(unittest.TestCase):
    def test_each_target_requires_and_forbids_the_right_log(self):
        self.assertEqual(run.routing_problems("both", 910401, {910401}, {910401}), [])
        self.assertEqual(run.routing_problems("own", 910401, {910401}, set()), [])
        self.assertEqual(len(run.routing_problems("own", 910401, {910401}, {910401})), 1)
        self.assertEqual(run.routing_problems("general", 910401, set(), {910401}), [])
        self.assertEqual(run.routing_problems("none", 910401, set(), set()), [])
        self.assertEqual(len(run.routing_problems("none", 910401, {910401}, set())), 1)

    def test_error_log_rules_are_keyed_by_unique_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "error.log"
            log.write_text(
                '2026/12/25 [error] ModSecurity: Access denied with code 403 (phase 1). '
                '[id "910101"] [unique_id "safe-both-1-p1_deny_small_safe_h1"]\n'
                '2026/12/25 [notice] unrelated\n'
            )
            self.assertEqual(
                run.error_log_rules(log), {"safe-both-1-p1_deny_small_safe_h1": {910101}}
            )


class RendererTest(unittest.TestCase):
    def setup_for(self, target):
        work = Path("/var/tmp/matrix-test")
        return hosts.HostSetup(
            work=work, mode="strict", log_target=target, backend_port=9000,
            ports={"h1": 9001, "h2c": 9002, "h2": 9003, "h3": 9004},
            rules_file=work / "rules.conf", phase4_log=work / "logs" / "phase4.jsonl",
            tls_cert=work / "cert.pem", tls_key=work / "key.pem",
        )

    def test_nginx_log_switch_follows_the_target(self):
        own = hosts.render_nginx(self.setup_for("own"), Path("/m.so"))["nginx.conf"]
        self.assertIn("modsecurity_use_error_log off;", own)
        self.assertIn("modsecurity_phase4_log", own)
        general = hosts.render_nginx(self.setup_for("general"), Path("/m.so"))["nginx.conf"]
        self.assertIn("modsecurity_use_error_log on;", general)
        self.assertNotIn("modsecurity_phase4_log", general)

    def test_nginx_serves_each_protocol_on_its_port(self):
        conf = hosts.render_nginx(self.setup_for("both"), Path("/m.so"))["nginx.conf"]
        self.assertIn("listen 127.0.0.1:9004 quic;", conf)
        self.assertIn("listen 127.0.0.1:9003 ssl;", conf)
        self.assertEqual(conf.count("modsecurity_phase4_mode strict;"), 4)

    def test_apache_log_switch_and_protocols(self):
        setup = self.setup_for("own")
        setup = hosts.HostSetup(**{**setup.__dict__, "ports": {"h1": 9001, "h2c": 9002, "h2": 9003}})
        conf = hosts.render_apache(setup, Path("/m.so"))["httpd.conf"]
        self.assertIn("modsecurity_use_error_log off", conf)
        self.assertIn("modsecurity_phase4_log", conf)
        self.assertIn("H2Direct on", conf)
        self.assertIn("SSLEngine on", conf)
        self.assertEqual(conf.count("modsecurity_phase4_mode strict"), 1)

    def test_apache_refuses_native_http3(self):
        setup = self.setup_for("both")
        with self.assertRaises(ValueError):
            hosts.render_apache(setup, Path("/m.so"))
        self.assertNotIn("h3", hosts.HOSTS["apache"].protocols)
        self.assertTrue(hosts.HOSTS["apache"].worker_opens_log)
        self.assertFalse(hosts.HOSTS["nginx"].worker_opens_log)

    def test_unsafe_values_are_refused(self):
        with self.assertRaises(ValueError):
            hosts._quote('x"; include /etc/passwd')


class RunnerArgumentsTest(unittest.TestCase):
    def test_empty_selections_are_usage_errors_before_starting_any_server(self):
        base = [
            "--connector", "nginx", "--host-binary", "unused-host",
            "--module", "unused-module", "--output", "unused-output", "--protocols", "h1",
        ]
        for option in ("--modes", "--protocols", "--log-targets"):
            for value in ("", ","):
                with self.subTest(option=option, value=value), \
                        mock.patch.object(run, "BackendServer") as backend, \
                        mock.patch("sys.stderr", new_callable=io.StringIO), \
                        self.assertRaises(SystemExit) as caught:
                    run.main(base + [option, value])
                self.assertEqual(caught.exception.code, run.EXIT_USAGE)
                backend.assert_not_called()

    def test_relative_paths_are_resolved_before_host_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            binary, module, modules = work / "host", work / "connector.so", work / "modules"
            binary.touch()
            module.touch()
            modules.mkdir()
            seen = []

            def block(args, label, mode, target, cases, backend_port, tls, results):
                seen.append((args.host_binary, args.module, args.modules_dir))
                setup = hosts.HostSetup(
                    work=args.output / "host", mode=mode, log_target=target,
                    backend_port=backend_port, ports={"h1": 9001},
                    rules_file=args.output / "rules.conf", phase4_log=args.output / "phase4.jsonl",
                    extra={"modules_dir": str(args.modules_dir)},
                )
                conf = hosts.render_apache(setup, args.module)["httpd.conf"]
                self.assertIn(f'LoadModule security3_module "{module.resolve()}"', conf)
                self.assertIn(f'"{modules.resolve() / "mod_proxy.so"}"', conf)
                results.append({"result": "PASS"})

            argv = [
                "--connector", "apache", "--host-binary", os.path.relpath(binary),
                "--module", os.path.relpath(module), "--modules-dir", os.path.relpath(modules),
                "--output", str(work / "output"), "--modes", "safe",
                "--protocols", "h1", "--log-targets", "both",
            ]
            with mock.patch.object(run, "BackendServer") as backend, \
                    mock.patch.object(run.threading, "Thread"), \
                    mock.patch.object(run, "run_block", side_effect=block), \
                    mock.patch("sys.stdout", new_callable=io.StringIO):
                backend.return_value.server_address = ("127.0.0.1", 9000)
                self.assertEqual(run.main(argv), run.EXIT_PASS)
            self.assertEqual(seen, [(binary.resolve(), module.resolve(), modules.resolve())])
            backend.return_value.shutdown.assert_called_once()
            backend.return_value.server_close.assert_called_once()

    def test_no_executed_requests_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            binary, module = work / "host", work / "connector.so"
            binary.touch()
            module.touch()
            argv = [
                "--connector", "nginx", "--host-binary", str(binary), "--module", str(module),
                "--output", str(work / "output"), "--modes", "safe",
                "--protocols", "h1", "--log-targets", "both",
            ]
            with mock.patch.object(run, "BackendServer") as backend, \
                    mock.patch.object(run.threading, "Thread"), \
                    mock.patch.object(run, "run_block", return_value=None), \
                    mock.patch("sys.stdout", new_callable=io.StringIO), \
                    mock.patch("sys.stderr", new_callable=io.StringIO):
                backend.return_value.server_address = ("127.0.0.1", 9000)
                self.assertEqual(run.main(argv), run.EXIT_FAIL)


class CurlBoundaryTest(unittest.TestCase):
    def test_command_lines_and_missing_clients_are_rejected_without_execution(self):
        with mock.patch.object(run.subprocess, "run") as execute:
            for value in ("", "--version", "curl\n--config=other", "curl\r", "curl\x00"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    run.resolve_curl(value)
            with mock.patch.object(run.shutil, "which", return_value=None), self.assertRaises(ValueError):
                run.resolve_curl("curl --config other")
            execute.assert_not_called()

    def test_script_wrappers_and_other_program_names_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("curl", b"#!/bin/sh\nexit 0\n"), ("other", b"\x7fELF")):
                path = Path(tmp) / name
                path.write_bytes(content)
                path.chmod(0o700)
                with self.subTest(name=name), mock.patch.object(run.shutil, "which", return_value=str(path)), \
                        mock.patch.object(run.subprocess, "run") as execute, self.assertRaises(ValueError):
                    run.resolve_curl(str(path))
                execute.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and mode contract")
    def test_writable_binary_and_parent_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "client"
            directory.mkdir(mode=0o700)
            path = directory / "curl"
            path.write_bytes(b"\x7fELF")
            for file_mode, directory_mode in ((0o777, 0o700), (0o700, 0o777)):
                path.chmod(file_mode)
                directory.chmod(directory_mode)
                with self.subTest(file=file_mode, directory=directory_mode), \
                        mock.patch.object(run.shutil, "which", return_value=str(path)), self.assertRaises(ValueError):
                    run.resolve_curl(str(path))
            directory.chmod(0o700)

    def test_native_client_path_is_resolved_without_running_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ("curl.exe" if os.name == "nt" else "curl")
            path.write_bytes(b"MZ00" if os.name == "nt" else b"\x7fELF")
            path.chmod(0o700)
            with mock.patch.object(run.shutil, "which", return_value=str(path)), \
                    mock.patch.object(run.subprocess, "run") as execute:
                self.assertEqual(run.resolve_curl(str(path)), path.resolve())
            execute.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "POSIX ownership contract")
    def test_foreign_binary_and_parent_owners_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "curl"
            path.write_bytes(b"\x7fELF")
            path.chmod(0o700)
            original_stat = Path.stat
            for foreign in (path, path.parent):
                def fake_stat(component, *args, **kwargs):
                    result = original_stat(component, *args, **kwargs)
                    if component == foreign:
                        return SimpleNamespace(st_mode=result.st_mode, st_uid=os.geteuid() + 100000)
                    return result

                with self.subTest(foreign=foreign), \
                        mock.patch.object(run.shutil, "which", return_value=str(path)), \
                        mock.patch.object(Path, "stat", autospec=True, side_effect=fake_stat), \
                        self.assertRaises(ValueError):
                    run.resolve_curl(str(path))

    def test_http3_requires_success_and_an_exact_feature_token(self):
        for code, output, expected in (
            (0, "curl custom HTTP3\nFeatures: HTTP2\n", False),
            (0, "Features: HTTP2 HTTP3-fake\n", False),
            (1, "Features: HTTP3\n", False),
            (0, "Features: HTTP2 HTTP3 SSL\n", True),
        ):
            with self.subTest(code=code, output=output), \
                    mock.patch.object(run.subprocess, "run", return_value=SimpleNamespace(
                        returncode=code, stdout=output)) as execute:
                self.assertEqual(run.curl_has_http3(Path("/client/curl")), expected)
                self.assertEqual(execute.call_args.args[0], [str(Path("/client/curl")), "-q", "--version"])
                self.assertEqual(execute.call_args.kwargs["timeout"], 5)
                self.assertIs(execute.call_args.kwargs["shell"], False)

    def test_http3_probe_timeout_cannot_admit_a_client(self):
        with mock.patch.object(run.subprocess, "run", side_effect=run.subprocess.TimeoutExpired("curl", 5)):
            self.assertFalse(run.curl_has_http3(Path("/client/curl")))

    def test_form_data_uses_stdin_and_cannot_name_a_local_file(self):
        case = matrix.Case(2, "allow", "safe", "h1")
        request = {"method": "POST", "path": "/matrix", "body": "@/private/test-only"}
        with mock.patch.object(matrix.Case, "request", return_value=request), \
                mock.patch.object(run.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout='{"http_code":200}')) as execute:
            run.send(Path("/client/curl"), case, 12345, "safe-1", 15)
        command = execute.call_args.args[0]
        self.assertEqual(command[:2], [str(Path("/client/curl")), "-q"])
        self.assertEqual(command[command.index("--noproxy") + 1], "*")
        self.assertEqual(command[command.index("--data-binary") + 1], "@-")
        self.assertNotIn(request["body"], command)
        self.assertEqual(execute.call_args.kwargs["input"], request["body"])
        self.assertIs(execute.call_args.kwargs["shell"], False)
        self.assertEqual(command[-2:], ["--url", "http://127.0.0.1:12345/matrix"])

    def test_encrypted_protocols_require_and_use_the_local_ca(self):
        for protocol in ("h2", "h3"):
            case = matrix.Case(1, "allow", "safe", protocol)
            with self.subTest(protocol=protocol), mock.patch.object(run.subprocess, "run") as execute:
                with self.assertRaises(ValueError):
                    run.send(Path("/client/curl"), case, 12345, "safe-1", 15)
                execute.assert_not_called()
                execute.return_value = SimpleNamespace(returncode=0, stdout="{}")
                run.send(Path("/client/curl"), case, 12345, "safe-1", 15, Path("/matrix/cert.pem"))
                command = execute.call_args.args[0]
                self.assertNotIn("--insecure", command)
                self.assertEqual(command[command.index("--cacert") + 1], str(Path("/matrix/cert.pem")))

    def test_invalid_request_parameters_cannot_start_a_client(self):
        case = matrix.Case(1, "allow", "safe", "h1")
        for port, request_id, timeout in (
            (0, "safe", 15), (65536, "safe", 15), (True, "safe", 15),
            (12345, "a\r\nInjected: yes", 15), (12345, "", 15),
            (12345, "safe", 0), (12345, "safe", 301), (12345, "safe", True),
        ):
            with self.subTest(port=port, request_id=request_id, timeout=timeout), \
                    mock.patch.object(run.subprocess, "run") as execute, self.assertRaises(ValueError):
                run.send(Path("/client/curl"), case, port, request_id, timeout)
            execute.assert_not_called()

    def test_each_protocol_has_a_closed_loopback_command_without_redirect_following(self):
        flags = {"h1": "--http1.1", "h2c": "--http2-prior-knowledge",
                 "h2": "--http2", "h3": "--http3-only"}
        for protocol, flag in flags.items():
            case = matrix.Case(1, "redirect", "safe", protocol)
            with self.subTest(protocol=protocol), mock.patch.object(
                    run.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="{}")) as execute:
                run.send(Path("/client/curl"), case, 12345, "safe-1", 15, Path("/matrix/cert.pem"))
                command = execute.call_args.args[0]
                self.assertIn(flag, command)
                for forbidden in ("-L", "--location", "-k", "--insecure"):
                    self.assertNotIn(forbidden, command)
                self.assertEqual(command[-2:], ["--url", f"{run.SCHEME[protocol]}://127.0.0.1:12345{case.request()['path']}"])

    def test_https_redirect_expectations_cover_all_phases(self):
        for phase in matrix.PHASES:
            with self.subTest(phase=phase):
                self.assertEqual(matrix.Case(phase, "redirect", "safe", "h1").expected()["location"],
                                 f"https://matrix.invalid/p{phase}")

    def test_missing_tls_certificate_or_key_is_rejected(self):
        for cert, key in ((None, Path("/key.pem")), (Path("/cert.pem"), None)):
            setup = hosts.HostSetup(work=Path("/matrix"), mode="safe", log_target="both",
                                    backend_port=9000, ports={"h2": 9001},
                                    rules_file=Path("/rules.conf"), phase4_log=Path("/phase4.jsonl"),
                                    tls_cert=cert, tls_key=key)
            with self.subTest(cert=cert, key=key), self.assertRaises(ValueError):
                hosts.render_nginx(setup, Path("/connector.so"))


class HostCleanupTest(unittest.TestCase):
    def host(self, work):
        setup = hosts.HostSetup(
            work=work, mode="safe", log_target="both", backend_port=9000,
            ports={"h1": 9001}, rules_file=work / "rules.conf",
            phase4_log=work / "phase4-log" / "phase4.jsonl",
        )
        return run.Host("nginx", Path("/host"), Path("/connector.so"), setup)

    def test_host_starts_in_its_own_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self.host(Path(tmp))
            process = mock.Mock(pid=4242)
            process.poll.return_value = None
            with mock.patch.object(run.subprocess, "run") as check, \
                    mock.patch.object(run.subprocess, "Popen", return_value=process) as popen, \
                    mock.patch.object(run, "_listening", return_value=True), \
                    mock.patch.object(run.time, "sleep"):
                check.return_value.returncode = 0
                self.assertIsNone(host.start())
            self.assertTrue(popen.call_args.kwargs["start_new_session"])

    def test_timeout_kills_the_process_group_and_reaps_the_master(self):
        host = self.host(Path("/unused"))
        process = mock.Mock(pid=4242)
        process.wait.side_effect = [run.subprocess.TimeoutExpired("host", 10), 0]
        host.process = process
        with mock.patch.object(run.os, "killpg") as killpg:
            host.stop()
            host.stop()
        self.assertEqual(killpg.call_args_list, [
            mock.call(4242, hosts.HOSTS["nginx"].stop_signal), mock.call(4242, run.signal.SIGKILL),
        ])
        self.assertEqual(process.wait.call_args_list, [mock.call(timeout=10), mock.call()])
        process.kill.assert_not_called()
        self.assertIsNone(host.process)

    def test_exited_master_does_not_skip_worker_cleanup(self):
        host = self.host(Path("/unused"))
        process = mock.Mock(pid=4242)
        process.poll.return_value = 0
        host.process = process
        with mock.patch.object(run.os, "killpg") as killpg:
            host.stop()
        self.assertIn(mock.call(4242, run.signal.SIGKILL), killpg.call_args_list)
        process.wait.assert_any_call()

    def test_disappeared_group_is_harmless_and_master_is_reaped(self):
        host = self.host(Path("/unused"))
        process = mock.Mock(pid=4242)
        host.process = process
        with mock.patch.object(run.os, "killpg", side_effect=ProcessLookupError):
            host.stop()
        process.wait.assert_any_call()
        self.assertIsNone(host.process)

    def test_startup_exception_still_cleans_up_the_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(
                output=Path(tmp), connector="nginx", host_binary=Path("/host"),
                module=Path("/connector.so"), modules_dir=None,
            )
            with mock.patch.object(run, "Host") as host, \
                    mock.patch.object(run, "free_port", return_value=9001), \
                    mock.patch.object(run.os, "geteuid", return_value=1000):
                host.return_value.start.side_effect = RuntimeError("startup failed")
                with self.assertRaisesRegex(RuntimeError, "startup failed"):
                    run.run_block(args, "safe-both", "safe", "both", list(run.ROUTING_CASES),
                                  9000, None, [])
                host.return_value.stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
