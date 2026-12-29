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



class EmptyP4PrecommitTests(unittest.TestCase):
    def execute_fixture(self, enabled):
        if not hasattr(self, "fixture_keepalive"):
            self.fixture_keepalive = mock.Mock()
        with tempfile.TemporaryDirectory() as directory:
            lane = object.__new__(native.Lane)
            lane.directory = Path(directory)
            lane.empty_p4_precommit = enabled
            lane.receipt = {"checks": [], "artifacts": {}, "loaded_artifacts": []}
            lane.process = SimpleNamespace(pid=123)
            lane.check = mock.Mock()
            workers = [{"pid": pid, "Uid": [65534] * 4, "Gid": [65534] * 4}
                       for pid in (201, 301)]
            replacement = [dict(worker, pid=worker["pid"] + 200) for worker in workers]
            lane.prepare_runtime = mock.Mock(return_value=(8123, {}, workers,
                SimpleNamespace(pw_uid=65534), SimpleNamespace(gr_gid=65534)))
            (lane.directory / "httpd-errors.log").write_text(
                "Rust Apache .htaccess policies are unsupported\n")
            with mock.patch.object(native, "_request", return_value={}) as request, \
                    mock.patch.object(native.http.client, "HTTPConnection", return_value=self.fixture_keepalive), \
                    mock.patch.object(native.os, "kill"), \
                    mock.patch.object(native, "observe_workers", return_value=replacement), \
                    mock.patch.object(native, "_loaded_artifacts", return_value=[]):
                self.assertEqual(lane.execute(), 0)
            return lane.check.call_args_list, request.call_args_list

    def test_selected_execute_adds_one_head_denial_and_preserves_every_standard_check(self):
        standard, standard_requests = self.execute_fixture(False)
        selected, requests = self.execute_fixture(True)
        self.assertEqual(len(standard), 47)
        self.assertEqual(len(selected), 48)
        extra = [call for call in selected if call.args[0] == "p4-empty-precommit"]
        self.assertEqual(len(extra), 1)
        self.assertEqual(extra[0].kwargs, {"status": 403, "body": b""})
        self.assertEqual([call for call in selected if call not in extra], standard)
        empty = mock.call(8123, "/p4-empty", method="HEAD")
        self.assertEqual(requests.count(empty), 1)
        self.assertEqual([call for call in requests if call != empty], standard_requests)

    def test_selected_materialization_keeps_original_rules_and_adds_only_empty_fixture(self):
        for enabled in (False, True):
            with self.subTest(selected=enabled), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                lane = object.__new__(native.Lane)
                lane.empty_p4_precommit = enabled
                docroot = root / "www"
                docroot.mkdir()
                lane.populate_document_root(docroot)
                rules = root / "rules.conf"
                lane.write_primary_rules(rules, state=root,
                    worker=SimpleNamespace(pw_uid=65534), group=SimpleNamespace(gr_gid=65534))
                if enabled:
                    empty = docroot / "p4-empty"
                    self.assertTrue(empty.is_file(), "selected empty P4 response was not materialized")
                    self.assertEqual(empty.read_bytes(), b"")
                    self.assertEqual(empty.stat().st_mode & 0o777, 0o444)
                    text = rules.read_text()
                    self.assertTrue(text.startswith(native.RULES))
                    self.assertEqual(text[len(native.RULES):],
                        'SecRule REQUEST_URI "@streq /p4-empty" "id:992006,phase:4,deny,status:403"\n')
                else:
                    self.assertEqual(list(docroot.iterdir()), [])
                    self.assertEqual(rules.read_text(), native.RULES)

    def test_public_native_flag_is_explicit_and_does_not_enter_the_catalogue_parser(self):
        arguments = ["--apache-prefix", "/external/apache", "--worker-parent", "/external/workers"]
        with mock.patch.object(native, "run_lane", return_value=0) as run:
            self.assertEqual(native.main(arguments + ["--empty-p4-precommit"]), 0)
            self.assertTrue(run.call_args.args[0].empty_p4_precommit)
        defaults = native.argument_parser().parse_args(arguments)
        self.assertFalse(getattr(defaults, "empty_p4_precommit", False))
        from contextlib import redirect_stderr
        import io
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            native.argument_parser().parse_args(arguments + ["--empty-p4-precommit"])

    def event_fixture(self, directory, *, enabled=True, mutations=None, extra_transaction=False):
        """Use complete Common records and the real finalizer/access join, never a host."""
        root = Path(directory)
        lane = object.__new__(native.Lane)
        lane.directory, lane.mpm, lane.empty_p4_precommit = root, "prefork", enabled
        worker = {"pid": 123, "thread_ids": [123, 124], "Uid": [65534] * 4, "Gid": [65534] * 4}
        lane.receipt = {"workers": [worker], "reload_workers": [], "checks": []}
        lane.inputs = {}
        lane.verify_runtime_artifacts = mock.Mock()
        template = nginx_tests.NativeNginxEventTests.rows()[0]
        parts, access = {"events.jsonl": [], "scoped-events.jsonl": []}, []
        count = 0

        def append_case(rule, number, *, record_client=True):
            nonlocal count
            count += 1
            empty = rule == "992006"
            scoped = rule in {"992101", "992102", "992103", "992201"}
            path = "/p4-empty" if empty else f"{'/scoped' if scoped else ''}/unit-{rule}-{number}"
            method, identity = ("HEAD" if empty else "GET"), f"httpd-123-{count}"
            p4 = rule in {"992004", "992103", "992006"}
            phase = "response_body" if p4 else "response_headers" if rule == "992003" else \
                "request_body" if rule in {"992002", "992102"} else "request_headers"
            size = 0 if empty else 18 if rule == "992103" else 13
            status = 307 if rule == "992005" else 406 if rule in {"992101", "992102", "992103"} else \
                409 if rule == "992201" else 403
            decision = copy.deepcopy(template)
            decision.update(connector="apache", integration_mode="native-httpd-module",
                run_id=root.name, transaction_id=identity, event="engine_decision", phase=phase,
                method=method, uri=path, rule_id=rule, action="redirect" if rule == "992005" else "deny",
                requested_action="redirect" if rule == "992005" else "deny", actual_action="none",
                http_status=status, body_bytes_seen=size if p4 else 0,
                body_bytes_inspected=size if p4 else 0, eos_seen=True,
                headers_sent=not empty, body_started=not empty, response_committed=not empty,
                original_http_status=200, visible_http_status=0, connection_aborted=False)
            events = [decision]
            if p4:
                action = copy.deepcopy(decision)
                safe = rule == "992004" and number < 3
                action.update(event="phase4_intervention",
                    actual_action="deny" if empty else "log_only" if safe else "abort_connection",
                    visible_http_status=403 if empty else 200 if safe else 0,
                    transport_result="http_status" if empty else "log_only" if safe else "connection_aborted",
                    connection_aborted=not (empty or safe))
                events.append(action)
            cleanup = copy.deepcopy(decision)
            cleanup.update(event="transaction_cleanup", phase="logging", status="ok",
                cleanup_reason="normal", action="none", requested_action="none")
            events.append(cleanup)
            if empty and mutations:
                for event in events:
                    event.update(mutations.get(event["event"], {}))
            for sequence, event in enumerate(events, 1):
                event["sequence"] = sequence
            parts["scoped-events.jsonl" if scoped else "events.jsonl"].extend(events)
            if record_client:
                client_status = 200 if p4 and not empty else status
                length = 0 if empty or not p4 else size
                port = 45000 + count
                name = "p4-empty-precommit" if empty else f"unit-{count}"
                lane.receipt["checks"].append({"name": name, "observed": {
                    "status": client_status, "body_length": length, "truncated": p4 and not empty,
                    "request": {"client_port": port, "method": method, "path": path}}})
                access.append(f"123\t123\t124\t{identity}\t{port}\t{method}\t{path}\t{client_status}\t{length}\n")

        for rule, repetitions in {"992001": 3, "992002": 2, "992003": 1, "992004": 5,
                "992005": 1, "992101": 5, "992102": 1, "992103": 1, "992201": 1}.items():
            for number in range(repetitions):
                append_case(rule, number)
        if enabled:
            append_case("992006", 0)
        if extra_transaction:
            append_case("992006", 1, record_client=False)
        for number in range(3):
            path, port = f"/disabled-{number}", 46000 + number
            lane.receipt["checks"].append({"name": f"disabled-{number}", "observed": {
                "status": 200, "body_length": 0,
                "request": {"client_port": port, "method": "GET", "path": path}}})
            access.append(f"123\t-\t-\t-\t{port}\tGET\t{path}\t200\t0\n")
        for name, rows in parts.items():
            previous = 0
            for row in rows:
                row["previous_event_hash"] = previous
                row["event_hash"] = event_integrity_hash(row, previous)
                previous = row["event_hash"]
            _validate_events(rows, root.name, {123}, connector="apache",
                integration_mode="native-httpd-module", id_prefix="httpd")
            (root / name).write_text("".join(json.dumps(row) + "\n" for row in rows))
            (root / name).chmod(0o600)
        (root / "requests.log").write_text("".join(access))
        (root / "requests.log").chmod(0o600)
        return lane

    def test_finalizer_accepts_real_zero_byte_precommit_contract_and_preserves_default(self):
        for enabled in (False, True):
            with self.subTest(selected=enabled), tempfile.TemporaryDirectory() as directory:
                lane = self.event_fixture(directory, enabled=enabled)
                lane.verify_final()
                self.assertEqual(lane.receipt["status"], "PASS")
                if enabled:
                    proof = lane.receipt["empty_p4_precommit"]
                    self.assertEqual(proof["transaction_id"], "httpd-123-21")
                    self.assertEqual(proof["rule_id"], "992006")
                    self.assertEqual(proof["phase"], "response_body")
                    self.assertIs(proof["headers_sent"], False)
                else:
                    self.assertNotIn("empty_p4_precommit", lane.receipt)

    def test_finalizer_rejects_rehashed_committed_nonempty_or_wrong_phase_decisions(self):
        variants = [{"body_bytes_seen": 1}, {"body_bytes_inspected": 1}, {"eos_seen": False},
            {"headers_sent": True}, {"body_started": True}, {"response_committed": True},
            {"phase": "response_headers"}, {"requested_action": "rate_limit"}, {"http_status": 429}]
        for change in variants:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                lane = self.event_fixture(directory, mutations={"engine_decision": change})
                with self.assertRaises(native.NativeLaneError):
                    lane.verify_final()

    def test_finalizer_rejects_rehashed_aborted_or_unconfirmed_handled_action(self):
        for change in ({"actual_action": "abort_connection"}, {"visible_http_status": 200},
                {"transport_result": "connection_aborted"}, {"connection_aborted": True},
                {"headers_sent": True}, {"body_bytes_seen": 1}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                lane = self.event_fixture(directory, mutations={"phase4_intervention": change})
                with self.assertRaises(native.NativeLaneError):
                    lane.verify_final()

    def test_finalizer_preserves_extra_transaction_and_exact_client_access_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            lane = self.event_fixture(directory, extra_transaction=True)
            with self.assertRaises(native.NativeLaneError):
                lane.verify_final()
        with tempfile.TemporaryDirectory() as directory:
            lane = self.event_fixture(directory)
            path = lane.directory / "requests.log"
            raw = path.read_text()
            self.assertIn("\tHEAD\t/p4-empty\t403\t0\n", raw)
            path.write_text(raw.replace("\tHEAD\t/p4-empty\t403\t0\n",
                "\tHEAD\t/p4-empty\t403\t24\n"))
            with self.assertRaisesRegex(native.NativeLaneError, "host status/bytes differ"):
                lane.verify_final()


if __name__ == "__main__":
    unittest.main()
