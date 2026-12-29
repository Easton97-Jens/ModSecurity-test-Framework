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


    def run_worker_failure(self, action):
        from contextlib import redirect_stdout
        import io

        with tempfile.TemporaryDirectory() as directory:
            lane = SimpleNamespace(directory=Path(directory),
                receipt={"status": "NOT_RUN", "checks": [], "cleanup": {}},
                cleanup_calls=0)
            def execute():
                action()
                return 0
            def cleanup():
                lane.cleanup_calls += 1
                lane.receipt["cleanup"]["complete"] = True
            lane.execute, lane.cleanup = execute, cleanup
            lane.verify_final = mock.Mock(side_effect=AssertionError("failed lane must not finalize"))
            with redirect_stdout(io.StringIO()):
                code = native.run_lane(SimpleNamespace(), lane_factory=lambda _args: lane)
            raw = (lane.directory / "summary.json").read_text()
            summary = json.loads(raw)
            self.assertEqual(code, 1)
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["reason"], "NativeLaneError")
            self.assertEqual(summary["exit_code"], 1)
            self.assertEqual(summary["cleanup"], {"complete": True})
            self.assertEqual(lane.cleanup_calls, 1)
            lane.verify_final.assert_not_called()
            return summary, raw

    def test_runner_retains_real_base_group_guard_code_without_inventing_snapshot(self):
        from connector_native_tests import native_common

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            children = root / "123/task/123/children"
            children.parent.mkdir(parents=True)
            children.write_text("201\n")
            status = root / "201/status"
            status.parent.mkdir(parents=True)
            status.write_text("Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\n")
            def proc_path(name):
                self.assertTrue(str(name).startswith("/proc/"))
                return root / str(name).removeprefix("/proc/")
            with mock.patch.object(native_common, "Path", side_effect=proc_path), \
                    mock.patch.object(native_common.os, "getpgid", return_value=999) as pgid:
                summary, _ = self.run_worker_failure(lambda: native.observe_workers(123))
            pgid.assert_called_once_with(201)
            self.assertIn("worker_observation_failure", summary)
            failure = summary["worker_observation_failure"]
            self.assertEqual(failure["code"], "worker_process_group_mismatch")
            self.assertEqual(failure["master_pid"], 123)
            self.assertFalse(failure["snapshot_available"])
            self.assertNotIn("workers", failure)
            self.assertNotIn("observed_pgid", failure)

    def test_runner_retains_actual_thread_credential_observation_before_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tid, uid in ((201, 65534), (202, 1234)):
                status = root / f"201/task/{tid}/status"
                status.parent.mkdir(parents=True)
                status.write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t65534\t65534\t65534\t65534\n")
            def proc_path(name):
                self.assertTrue(str(name).startswith("/proc/"))
                return root / str(name).removeprefix("/proc/")
            workers = [{"pid": 201, "Uid": [65534] * 4, "Gid": [65534] * 4}]
            with mock.patch.object(native, "_workers", return_value=workers), \
                    mock.patch.object(native, "Path", side_effect=proc_path):
                summary, _ = self.run_worker_failure(lambda: native.observe_workers(123))
            self.assertIn("worker_observation_failure", summary)
            failure = summary["worker_observation_failure"]
            self.assertEqual(failure["code"], "worker_thread_credentials_mismatch")
            self.assertEqual(failure["worker_count"], 1)
            self.assertEqual(failure["workers"][0]["Uid"], [65534] * 4)
            self.assertEqual(failure["failed_thread"], {
                "worker_pid": 201, "tid": 202, "Uid": [1234] * 4, "Gid": [65534] * 4})

    def test_runner_distinguishes_exact_worker_count_rejection(self):
        workers = [{"pid": 201, "Uid": [65534] * 4, "Gid": [65534] * 4,
                    "thread_ids": [201, 202]}]
        with mock.patch.object(native, "observe_workers", return_value=workers) as observed:
            summary, _ = self.run_worker_failure(lambda: native.verified_workers(123, 65534, 65534))
        observed.assert_called_once_with(123)
        failure = summary["worker_observation_failure"]
        self.assertEqual(failure["code"], "worker_process_count_mismatch")
        self.assertEqual(failure["worker_count"], 1)
        self.assertEqual(failure["workers"][0]["thread_ids"], [201, 202])

    def test_runner_distinguishes_process_uid_and_gid_rejection(self):
        for field in ("Uid", "Gid"):
            workers = [{"pid": 201, "Uid": [65534] * 4, "Gid": [65534] * 4},
                       {"pid": 301, "Uid": [65534] * 4, "Gid": [65534] * 4}]
            workers[1][field] = [1234] * 4
            with self.subTest(field=field), mock.patch.object(native, "observe_workers", return_value=workers):
                summary, _ = self.run_worker_failure(lambda: native.verified_workers(123, 65534, 65534))
            failure = summary["worker_observation_failure"]
            self.assertEqual(failure["code"], "worker_process_credentials_mismatch")
            self.assertEqual(failure["worker_count"], 2)
            self.assertEqual(failure["workers"][1][field], [1234] * 4)

    def test_failure_numeric_projection_is_bounded_and_excludes_arbitrary_fields(self):
        marker = "synthetic-arbitrary-marker-must-not-be-exported"
        workers = [{"pid": i, "Uid": [65534, marker, 65534, 65534],
                    "Gid": [65534] * 8, "thread_ids": list(range(100)),
                    "unrelated": marker} for i in range(201, 221)]
        with mock.patch.object(native, "observe_workers", return_value=workers):
            summary, raw = self.run_worker_failure(lambda: native.verified_workers(123, 65534, 65534))
        failure = summary["worker_observation_failure"]
        self.assertEqual(failure["code"], "worker_process_count_mismatch")
        self.assertEqual(failure["worker_count"], 20)
        self.assertEqual(len(failure["workers"]), 8)
        self.assertEqual(len(failure["workers"][0]["thread_ids"]), 64)
        self.assertEqual(failure["workers"][0]["Gid"], [65534] * 4)
        self.assertNotIn(marker, raw)
        self.assertNotIn("unrelated", raw)

    def test_unknown_freeform_native_error_is_not_exported_as_diagnostic_detail(self):
        marker = "synthetic-freeform-error-must-not-be-exported"
        def failed():
            raise native.NativeLaneError(marker)
        summary, raw = self.run_worker_failure(failed)
        self.assertNotIn(marker, raw)
        self.assertNotIn("worker_observation_failure", summary)

    def run_reload_failure(self, observed, *, ticks):
        from contextlib import redirect_stdout
        import io

        with tempfile.TemporaryDirectory() as directory:
            lane = object.__new__(native.Lane)
            lane.directory = Path(directory)
            lane.receipt = {"status": "NOT_RUN", "checks": [], "cleanup": {}}
            initial = [{"pid": pid, "Uid": [65534] * 4, "Gid": [65534] * 4}
                       for pid in (201, 301)]
            lane.prepare_runtime = mock.Mock(return_value=(8123, {}, initial,
                SimpleNamespace(pw_uid=65534), SimpleNamespace(gr_gid=65534)))
            lane.process = SimpleNamespace(pid=123)
            lane.check = mock.Mock()
            def cleanup():
                lane.receipt["cleanup"]["complete"] = True
            lane.cleanup = mock.Mock(side_effect=cleanup)
            lane.verify_final = mock.Mock(side_effect=AssertionError("failed lane must not finalize"))
            (lane.directory / "httpd-errors.log").write_text(
                "Rust Apache .htaccess policies are unsupported\n")
            with redirect_stdout(io.StringIO()), \
                    mock.patch.object(native, "_request", return_value={}), \
                    mock.patch.object(native.http.client, "HTTPConnection"), \
                    mock.patch.object(native.os, "kill") as kill, \
                    mock.patch.object(native, "observe_workers", return_value=observed) as sample, \
                    mock.patch.object(native.time, "monotonic", side_effect=ticks) as clock, \
                    mock.patch.object(native.time, "sleep") as sleep:
                code = native.run_lane(SimpleNamespace(), lane_factory=lambda _args: lane)
            raw = (lane.directory / "summary.json").read_text()
            summary = json.loads(raw)
            self.assertEqual(code, 1)
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["reason"], "NativeLaneError")
            self.assertEqual(summary["exit_code"], 1)
            self.assertEqual(summary["cleanup"], {"complete": True})
            lane.cleanup.assert_called_once_with()
            lane.verify_final.assert_not_called()
            lane.prepare_runtime.assert_called_once_with()
            self.assertEqual(lane.check.call_count, 44)
            self.assertEqual(lane.check.call_args_list[-1].args[0], "parallel-allow-11")
            kill.assert_called_once_with(123, native.signal.SIGUSR1)
            sample.assert_called_once_with(123)
            self.assertEqual(clock.call_count, len(ticks))
            sleep.assert_not_called()
            return summary, raw

    def test_runner_retains_actual_reload_drain_guard_and_original_previous_pids(self):
        observed = [{"pid": 201, "Uid": [65534] * 4, "Gid": [65534] * 4,
                     "thread_ids": [201, 202]}]
        summary, _ = self.run_reload_failure(observed, ticks=[0.0, 0.0, 9.0])
        self.assertIn("worker_observation_failure", summary)
        failure = summary["worker_observation_failure"]
        self.assertEqual(failure["code"], "worker_reload_drain_timeout")
        self.assertEqual(failure["master_pid"], 123)
        self.assertEqual(failure["previous_worker_pids"], [201, 301])
        self.assertEqual(failure["worker_count"], 1)
        self.assertEqual(failure["workers"][0]["pid"], 201)
        self.assertEqual(failure["workers"][0]["thread_ids"], [201, 202])

    def test_runner_retains_actual_reload_credential_guard_and_original_observation(self):
        marker = "synthetic-reload-observation-must-not-be-exported"
        observed = [{"pid": 401, "Uid": [0] * 4, "Gid": [0] * 4,
                     "thread_ids": [401, 402], "unrelated": marker},
                    {"pid": 501, "Uid": [65534] * 4, "Gid": [65534] * 4,
                     "thread_ids": [501, 502]}]
        summary, raw = self.run_reload_failure(observed, ticks=[0.0, 0.0])
        self.assertIn("worker_observation_failure", summary)
        failure = summary["worker_observation_failure"]
        self.assertEqual(failure["code"], "worker_reload_credentials_mismatch")
        self.assertEqual(failure["previous_worker_pids"], [201, 301])
        self.assertEqual(failure["worker_count"], 2)
        self.assertEqual(failure["workers"][0]["Uid"], [0] * 4)
        self.assertEqual(failure["workers"][0]["Gid"], [0] * 4)
        self.assertNotIn(marker, raw)
        self.assertNotIn("unrelated", raw)

    def test_threaded_spare_capacity_requires_the_two_verified_idle_workers(self):
        for mpm in ("worker", "event"):
            with self.subTest(mpm=mpm):
                pairs = [line.split() for line in native.mpm_configuration(mpm).splitlines()]
                self.assertTrue(all(len(pair) == 2 and pair[1].isdigit() for pair in pairs))
                names = [pair[0] for pair in pairs]
                self.assertEqual(len(names), len(set(names)))
                limits = {name: int(value) for name, value in pairs}
                required_workers = 2
                per_child = limits["ThreadsPerChild"]
                minimum = limits["MinSpareThreads"]
                maximum = limits["MaxSpareThreads"]
                self.assertGreater(per_child, 0)
                self.assertEqual(limits["StartServers"], required_workers)
                self.assertEqual(limits["ServerLimit"], required_workers)
                self.assertEqual(limits["MaxRequestWorkers"] % per_child, 0)
                self.assertEqual(limits["MaxRequestWorkers"] // per_child, required_workers)
                self.assertEqual(limits["MaxConnectionsPerChild"], 0)
                # The retained reload failure observed one correctly credentialed worker.
                observed_workers, historical_minimum = 1, 2
                observed_idle_threads = observed_workers * per_child
                self.assertGreaterEqual(observed_idle_threads, historical_minimum)
                self.assertEqual((minimum + per_child - 1) // per_child, required_workers)
                self.assertLess(observed_idle_threads, minimum)
                self.assertGreaterEqual(required_workers * per_child, minimum)
                self.assertLessEqual(required_workers * per_child, maximum)
                self.assertGreaterEqual(maximum, minimum + per_child)



if __name__ == "__main__":
    unittest.main()
