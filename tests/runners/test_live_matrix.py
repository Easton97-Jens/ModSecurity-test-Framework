"""Unit tests for the P1-P4 lifecycle matrix; no host is started."""
import tempfile
import unittest
from pathlib import Path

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
            self.assertEqual(redirect["location"], "http://matrix.invalid/p4")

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
        with self.assertRaises(ValueError):
            hosts.render_apache(self.setup_for("both"), Path("/m.so"))
        self.assertNotIn("h3", hosts.HOSTS["apache"].protocols)
        self.assertTrue(hosts.HOSTS["apache"].worker_opens_log)
        self.assertFalse(hosts.HOSTS["nginx"].worker_opens_log)

    def test_unsafe_values_are_refused(self):
        with self.assertRaises(ValueError):
            hosts._quote('x"; include /etc/passwd')


if __name__ == "__main__":
    unittest.main()
