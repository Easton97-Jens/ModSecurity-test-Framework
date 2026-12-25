from __future__ import annotations

import contextlib
import copy
import http.client
import http.server
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("connector_parity", ROOT / "ci/checks/protocol/connector_parity.py")
assert SPEC is not None
assert SPEC.loader is not None
parity = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = parity
SPEC.loader.exec_module(parity)

CONTRACT = parity.load_contract()
CASES = {case["id"]: case for case in CONTRACT["cases"]}


class ModelHost(http.server.BaseHTTPRequestHandler):
    """Small proxy that follows the contract, so the real client and backend can be tested."""

    protocol_version = "HTTP/1.1"
    backend_port = 0
    mode = "safe"
    hold = True

    def log_message(self, format: str, *args: object) -> None:
        pass

    def _send(self, status: int, location: str = "") -> None:
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _request_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding") != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = b""
        while size := int(self.rfile.readline(), 16):
            body += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return body

    def _serve(self) -> None:
        body = self._request_body()
        smoke = self.headers.get("X-Modsec-Smoke")
        if smoke == "redirect":
            return self._send(302, "https://no-crs.invalid/redirect")
        if smoke or parity.REQUEST_MARKER in body:
            return self._send(429 if smoke == "alternative-status" else 403)
        connection = http.client.HTTPConnection("127.0.0.1", self.backend_port, timeout=10)
        try:
            connection.request(self.command, self.path)
            response = connection.getresponse()
            payload = response.read()
        except http.client.IncompleteRead:
            return self._send(502)
        finally:
            connection.close()
        if response.getheader("X-Modsec-Upstream") == "redirect":
            return self._send(302, "https://no-crs.invalid/phase3-redirect")
        if response.getheader("X-Modsec-Upstream"):
            return self._send(403)
        matched = parity.RESPONSE_MARKER in payload
        if matched and self.hold and len(payload) <= CONTRACT["hold_bytes"]:
            return self._send(403)
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if matched and self.mode != "safe":
            self.wfile.write(payload[:-1])
            self.close_connection = True
            return None
        self.wfile.write(payload)
        return None

    do_GET = do_HEAD = do_POST = _serve


class ModelServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512


def free_port() -> int:
    with http.server.HTTPServer(("127.0.0.1", 0), ModelHost) as server:
        return server.server_port


def run_against_model(mode: str, *, hold: bool = True, profile: str = "nginx") -> tuple[int, dict[str, str]]:
    port = free_port()
    handler = type("Handler", (ModelHost,), {"backend_port": port, "mode": mode, "hold": hold})
    server = ModelServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            code = parity.main(
                [
                    "--profile", profile, "--mode", mode, "--backend-port", str(port),
                    "--url", f"http://127.0.0.1:{server.server_port}", "--json",
                ]
            )
            document = json.loads(output.getvalue())
    finally:
        server.shutdown()
        server.server_close()
    return code, {item["case"]: item["result"] for item in document["results"]}


@unittest.skipUnless(shutil.which("curl"), "curl is required")
class ModelHostTest(unittest.TestCase):
    def test_host_that_follows_the_contract_passes_every_case(self) -> None:
        for mode in CONTRACT["modes"]:
            with self.subTest(mode=mode):
                code, results = run_against_model(mode)
                self.assertEqual({name for name, result in results.items() if result != "PASS"}, set())
                self.assertEqual(set(results), set(CASES))
                self.assertEqual(code, 0)

    def test_host_without_response_hold_fails_exactly_the_hold_cases(self) -> None:
        code, results = run_against_model("safe", hold=False)
        self.assertEqual(
            {name for name, result in results.items() if result == "FAIL"},
            {"p4-deny-small-length", "p4-deny-small-chunked", "p4-deny-at-hold-limit"},
        )
        self.assertEqual(code, parity.EXIT_FAIL)

    def test_limited_profile_is_reported_as_limited_and_not_as_pass(self) -> None:
        for profile in ("envoy-ext-authz", "traefik-forwardauth"):
            with self.subTest(profile=profile):
                code, results = run_against_model("safe", hold=False, profile=profile)
                self.assertEqual(results["p4-deny-small-length"], "LIMITED")
                self.assertEqual(code, 0)
                code, results = run_against_model("strict", profile=profile)
                self.assertEqual(set(results.values()), {"LIMITED"})
                self.assertEqual(code, parity.EXIT_BLOCKED)


class ComparisonTest(unittest.TestCase):
    def seen(self, status: int, size: int = 1024, *, curl_exit: int = 0, backend: int = 1) -> object:
        return parity.Observation((parity.Transfer(status, size, ""),), curl_exit, backend)

    def test_blocked_request_that_reaches_the_backend_fails(self) -> None:
        case = CASES["p1-deny"]
        self.assertEqual(parity.differences(case["expect"], case["request"], self.seen(403, backend=0)), [])
        self.assertTrue(parity.differences(case["expect"], case["request"], self.seen(403, backend=1)))

    def test_silently_shortened_response_is_no_strict_abort(self) -> None:
        case = CASES["p4-late-length"]
        expect = parity.expected_for(case, "strict")
        self.assertEqual(parity.differences(expect, case["request"], self.seen(200, 65536, curl_exit=18)), [])
        self.assertTrue(parity.differences(expect, case["request"], self.seen(200, 65536)))

    def test_late_match_may_still_get_the_status_of_the_rule(self) -> None:
        case = CASES["p4-late-length"]
        seen = self.seen(403, 0)
        self.assertEqual(parity.differences(parity.expected_for(case, "strict"), case["request"], seen), [])
        self.assertTrue(parity.differences(parity.expected_for(case, "safe"), case["request"], seen))

    def test_hanging_client_is_reported_as_a_failure(self) -> None:
        expired = parity.subprocess.TimeoutExpired("curl", 30)
        backend = mock.Mock(hits=mock.Mock(return_value=0))
        with mock.patch.object(parity.subprocess, "run", side_effect=expired):
            seen = parity.observe(backend, "h1", "http://127.0.0.1", {}, Path("."), None)
        case = CASES["p4-late-length"]
        self.assertTrue(parity.differences(parity.expected_for(case, "strict"), case["request"], seen))

    def test_one_failed_parallel_request_fails_the_case(self) -> None:
        case = CASES["parallel-120"]
        ok = parity.Transfer(200, 1024, "")
        refused = parity.Transfer(503, 1024, "")
        self.assertEqual(parity.differences(case["expect"], case["request"], parity.Observation((ok,) * 120, 0, 120)), [])
        self.assertTrue(
            parity.differences(case["expect"], case["request"], parity.Observation((ok,) * 119 + (refused,), 0, 119))
        )


class EventLogTest(unittest.TestCase):
    def test_only_an_entry_with_the_rule_id_counts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            log = parity.EventLog(path)
            log.WAIT_SECONDS = 0.0
            self.assertTrue(log.missing(1100301, 0))
            path.write_text('{"rule_id":"1100001"}\nnot json 1100301\n', encoding="utf-8")
            self.assertTrue(log.missing(1100301, 0))
            with path.open("a", encoding="utf-8") as stream:
                stream.write('{"rule_id":"1100301","phase":"response_body"}\n')
            self.assertEqual(log.missing(1100301, 0), [])
            self.assertTrue(log.missing(1100301, 1))

    def test_unreadable_log_blocks_the_check_instead_of_counting_as_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = parity.EventLog(Path(directory))
            with self.assertRaises(parity.ParityError):
                log.matches(1100301)

    def test_missing_entry_fails_only_the_phase_4_cases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = parity.EventLog(Path(directory) / "events.jsonl")
            log.WAIT_SECONDS = 0.0

            def observer(request: dict) -> object:
                return next(
                    parity.Observation((parity.Transfer(case["expect"]["status"], 0, ""),), 0, case["expect"]["backend"])
                    for case in CONTRACT["cases"]
                    if case["request"] is request
                )

            selected = {"p1-deny", "p4-deny-small-length"}
            results = parity.run_cases(CONTRACT, "nginx", "safe", observer, selected, log)
        self.assertEqual({item["case"]: item["result"] for item in results}, {"p1-deny": "PASS", "p4-deny-small-length": "FAIL"})


class ContractTest(unittest.TestCase):
    def test_case_ids_are_unique_and_limitations_name_existing_cases(self) -> None:
        self.assertEqual(len(CASES), len(CONTRACT["cases"]))
        for profile in CONTRACT["profiles"].values():
            self.assertLessEqual(set(profile.get("limited", {}).get("cases", {})), set(CASES))
            self.assertLessEqual(set(profile.get("limited", {}).get("modes", {})), set(CONTRACT["modes"]))

    def test_every_rule_of_the_contract_exists_in_the_baseline_rules(self) -> None:
        rules = (ROOT / "tests/rules/no-crs-baseline.conf").read_text(encoding="utf-8")
        for case in CONTRACT["cases"]:
            if "rule_id" in case:
                self.assertIn(f"id:{case['rule_id']},", rules)
        self.assertIn(parity.REQUEST_MARKER.decode(), rules)
        self.assertIn(parity.RESPONSE_MARKER.decode(), rules)

    def test_unknown_contract_version_is_rejected(self) -> None:
        contract = copy.deepcopy(CONTRACT) | {"schema_version": 2}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contract.json"
            path.write_text(json.dumps(contract), encoding="utf-8")
            with self.assertRaises(parity.ParityError):
                parity.load_contract(path)


class CommandLineTest(unittest.TestCase):
    ARGUMENTS = ("--mode", "safe", "--backend-port", "1")

    def test_only_loopback_hosts_are_accepted(self) -> None:
        for url in ("http://192.0.2.1", "http://example.test", "ftp://127.0.0.1", "http://user@127.0.0.1"):
            with self.subTest(url=url), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parity.main(["--profile", "nginx", "--url", url, *self.ARGUMENTS])

    def test_http3_is_blocked_for_a_host_without_http3(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            code = parity.main(
                ["--profile", "apache", "--protocol", "h3", "--url", "https://127.0.0.1", *self.ARGUMENTS]
            )
        self.assertEqual(code, parity.EXIT_BLOCKED)


if __name__ == "__main__":
    unittest.main()
