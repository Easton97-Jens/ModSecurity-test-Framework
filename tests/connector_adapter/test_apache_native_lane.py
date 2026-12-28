"""Host-family binding and literal-path checks for the Apache native lane."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock
from connector_native_tests import apache_native as native
from connector_native_tests.native_common import _validate_events
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import test_nginx_native_lane as nginx_tests


class ApacheNativeGuardTests(unittest.TestCase):
    def test_supported_mpm_controls_accept_only_syntax_without_claiming_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / "sdk"
            (prefix / "modules").mkdir(parents=True)
            (prefix / "bin").mkdir()
            for name in ("modules/mod_mpm_worker.so", "modules/mod_mpm_event.so", "bin/httpd"):
                (prefix / name).write_bytes(b"unit metadata fixture, never executed")
                (prefix / name).chmod(0o600)
            lane = object.__new__(native.Lane)
            lane.args = SimpleNamespace(apache_prefix=prefix)
            lane.directory, lane.mpm = root, "event"
            lane.receipt, lane.inputs = {"artifacts": {}}, {}
            calls = []
            def observed_stage(name, command, timeout=60):
                calls.append((name, command))
                (root / (name + ".stderr")).write_text("Syntax OK\n")
                return 0
            config = "LoadModule mpm_event_module /sdk/mod_mpm_event.so\n" + native.mpm_configuration("event")
            with mock.patch.object(lane, "stage", side_effect=observed_stage):
                lane.mpm_controls(config)
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(command[-1] == "-t" for _, command in calls))
            self.assertEqual(lane.receipt.get("configuration_rejections", []), [])
            accepted = lane.receipt["configuration_acceptances"]
            self.assertEqual([row["mpm"] for row in accepted], ["worker", "event"])
            self.assertTrue(all(row["evidence_kind"] == "configuration_syntax" and
                                row["runtime_status"] == "NOT_RUN" for row in accepted))

    def test_actual_http_reader_retains_client_origin_without_a_correlation_header(self):
        with nginx_tests.response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello") as port:
            response = native._request(port, "/original")
        self.assertEqual(response["request"]["method"], "GET")
        self.assertEqual(response["request"]["path"], "/original")
        self.assertGreater(response["request"]["client_port"], 0)
        self.assertEqual(response["body"], b"hello")

    def test_access_observation_joins_original_client_native_id_and_real_owner_thread(self):
        groups = {"httpd-123-1": [{"method": "GET", "uri": "/allow"}, {"event": "transaction_cleanup"}]}
        workers = [{"pid": 123, "thread_ids": [123, 124, 125]}]
        checks = [{"name": "allow", "observed": {"status": 200, "body_length": 5,
                   "request": {"client_port": 45001, "method": "GET", "path": "/allow"}}}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requests.log"
            row = "123\t124\t125\thttpd-123-1\t45001\tGET\t/allow\t200\t5\n"
            path.write_text(row)
            path.chmod(0o600)
            result = native.validate_access(path, groups, workers, checks, "worker")
            self.assertEqual(result["executing_worker_threads"], [{"pid": 123, "tid": 124}])
            self.assertEqual(result["native_owners"], [{"pid": 123, "tid": 125}])
            self.assertEqual(checks[0]["transaction_id"], "httpd-123-1")
            for bad in (row.replace("124", "999"), row.replace("125", "124"),
                        row.replace("45001", "45002"), row.replace("\t200\t", "\t403\t"),
                        row.replace("\t5\n", "\t6\n"), row + row):
                with self.subTest(row=json.dumps(bad)):
                    path.write_text(bad)
                    with self.assertRaises(native.NativeLaneError):
                        native.validate_access(path, groups, workers, copy.deepcopy(checks), "worker")

    def test_selected_mpm_keeps_two_processes_and_distinct_thread_capacity(self):
        for mpm in ("prefork", "worker", "event"):
            with self.subTest(mpm=mpm):
                args = native.argument_parser().parse_args([
                    "--apache-prefix", "/external/apache", "--worker-parent", "/external/workers",
                    "--mpm", mpm])
                self.assertEqual(args.mpm, mpm)
                self.assertEqual(native.profile(mpm), f"apache-rust-native-{mpm}-h1")
                configuration = native.mpm_configuration(mpm)
                self.assertIn("ServerLimit 2\n", configuration)
                self.assertIn("StartServers 2\n", configuration)
                self.assertIn("MaxRequestWorkers 2\n" if mpm == "prefork" else
                              "ThreadsPerChild 2\nMaxRequestWorkers 4\n", configuration)

    def test_negative_variant_renders_its_target_from_every_selected_mpm(self):
        for selected in ("prefork", "worker", "event"):
            for target in ("worker", "event"):
                with self.subTest(selected=selected, target=target):
                    config = f"LoadModule mpm_{selected}_module /sdk/mod_mpm_{selected}.so\n"
                    config += native.mpm_configuration(selected) + "modsecurity on\n"
                    changed = native.mpm_variant(config, selected, target)
                    self.assertIn(f"LoadModule mpm_{target}_module /sdk/mod_mpm_{target}.so\n", changed)
                    self.assertIn(native.mpm_configuration(target), changed)
                    self.assertEqual(changed.count("modsecurity on\n"), 1)

    def test_literal_paths_accept_spaces_but_reject_config_syntax(self):
        self.assertEqual(native.quote(Path("/external/Apache SDK")), '\"/external/Apache SDK\"')
        for path in ("relative", "/external/$value", "/external/quote\"", "/external/line\nnext", "/external/semicolon;", "/external/{block}", "/external/back\\slash"):
            with self.subTest(path=path):
                with self.assertRaises(native.NativeLaneError):
                    native.quote(Path(path))

    def test_apache_events_require_apache_identity_and_its_observed_worker(self):
        rows = copy.deepcopy(nginx_tests.NativeNginxEventTests.rows())
        previous = 0
        for row in rows:
            row.update(connector="apache", integration_mode="native-httpd-module", transaction_id="httpd-123-1", previous_event_hash=previous)
            row["event_hash"] = event_integrity_hash(row, previous)
            previous = row["event_hash"]
        arguments = dict(connector="apache", integration_mode="native-httpd-module", id_prefix="httpd")
        groups = _validate_events(rows, "native-fixture", {123}, **arguments)
        self.assertEqual(set(groups), {"httpd-123-1"})
        for workers, options in (({456}, arguments), ({123}, {})):
            with self.subTest(workers=workers, options=options):
                with self.assertRaises(native.NativeLaneError):
                    _validate_events(rows, "native-fixture", workers, **options)


if __name__ == "__main__":
    unittest.main()
