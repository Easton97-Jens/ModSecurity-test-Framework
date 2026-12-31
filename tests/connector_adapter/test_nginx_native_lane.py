'''Guards and actual HTTP reader behavior of the on-demand native NGINX lane.'''
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import socket
import copy
import json
import tempfile
import threading
import unittest

from connector_native_tests import nginx_native as native


@contextmanager
def response_fixture(response: bytes):
    errors = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)

    def serve():
        try:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(2)
                request = bytearray()
                while not request.endswith(b"\r\n\r\n"):
                    chunk = connection.recv(1024)
                    if not chunk or len(request) + len(chunk) > 16384:
                        raise ValueError("fixture request incomplete or too large")
                    request.extend(chunk)
                connection.sendall(response)
        except (OSError, ValueError) as error:
            errors.append(error)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()
        thread.join(timeout=3)
        if thread.is_alive():
            raise AssertionError("fixture server survived cleanup")
        if errors:
            raise AssertionError("fixture server failed") from errors[0]


class NativeNginxReaderTests(unittest.TestCase):
    def test_bounded_read_detects_short_content_length_without_incomplete_read_exception(self):
        with response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n") as port:
            result = native._request(port)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["body"], b"")
        self.assertTrue(result["truncated"])

    def test_complete_response_and_head_have_distinct_body_expectations(self):
        with response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello") as port:
            result = native._request(port)
        self.assertEqual(result["body"], b"hello")
        self.assertFalse(result["truncated"])
        with response_fixture(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n") as port:
            result = native._request(port, method="HEAD")
        self.assertEqual(result["body"], b"")
        self.assertFalse(result["truncated"])

    def test_nginx_paths_are_literal_and_absolute(self):
        self.assertEqual(native._quote(Path("/external/native path")), '"/external/native path"')
        for path in ("relative", "/external/$variable", "/external/quote\"", "/external/line\nnext",
                     "/external/semicolon;", "/external/{block}", "/external/back\\slash"):
            with self.subTest(path=path):
                with self.assertRaises(native.NativeLaneError):
                    native._quote(Path(path))

    def test_artifact_identity_rejects_symlinks_and_writable_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact = root / "module.so"
            artifact.write_bytes(b"fixture")
            artifact.chmod(0o600)
            observed = native._artifact(artifact)
            self.assertEqual(len(observed["sha256"]), 64)
            link = root / "link.so"
            link.symlink_to(artifact)
            with self.assertRaises(native.NativeLaneError):
                native._artifact(link)
            artifact.chmod(0o666)
            with self.assertRaises(native.NativeLaneError):
                native._artifact(artifact)


class NativeNginxEventTests(unittest.TestCase):
    @staticmethod
    def rows(pid=123):
        # The public Common fixture supplies the complete event schema. The
        # scenarios below exercise provenance/lifecycle validation, rather than
        # introducing another independent hash implementation.
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        fixture = Path(__file__).resolve().parents[2] / "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        start = json.loads(fixture.read_text())["common"][0]
        start.update(connector="nginx", integration_mode="native-nginx-http-module",
                     run_id="native-fixture", transaction_id=f"ngx-{pid}-1",
                     phase="request_headers", previous_event_hash=0, sequence=1)
        start["event_hash"] = event_integrity_hash(start, 0)
        cleanup = copy.deepcopy(start)
        cleanup.update(event="transaction_cleanup", phase="logging", status="ok",
                       cleanup_reason="normal", action="none", requested_action="none",
                       sequence=2, previous_event_hash=start["event_hash"])
        cleanup["event_hash"] = event_integrity_hash(cleanup, start["event_hash"])
        return [start, cleanup]

    def test_interleaved_worker_chains_preserve_separate_transaction_sequences(self):
        first, second = self.rows(), self.rows(456)
        groups = native._validate_events(
            [first[0], second[0], first[1], second[1]], "native-fixture", {123, 456})
        self.assertEqual(set(groups), {"ngx-123-1", "ngx-456-1"})

    def test_trusted_run_and_actual_worker_provenance_are_required(self):
        for run, workers in (("different-run", {123}), ("native-fixture", {456})):
            with self.subTest(run=run, workers=workers):
                with self.assertRaises(native.NativeLaneError):
                    native._validate_events(self.rows(), run, workers)

    def test_payload_mutation_and_missing_chain_predecessor_fail(self):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        rows = self.rows()
        rows[0]["http_status"] = 451
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows, "native-fixture", {123})
        rows = self.rows()
        rows[0]["previous_event_hash"] = 81
        rows[0]["event_hash"] = event_integrity_hash(rows[0], 81)
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows, "native-fixture", {123})

    def test_missing_and_duplicate_cleanup_fail(self):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        rows = self.rows()
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows[:1], "native-fixture", {123})
        duplicate = copy.deepcopy(rows[-1])
        duplicate.update(sequence=3, previous_event_hash=rows[-1]["event_hash"])
        duplicate["event_hash"] = event_integrity_hash(duplicate, duplicate["previous_event_hash"])
        with self.assertRaises(native.NativeLaneError):
            native._validate_events([*rows, duplicate], "native-fixture", {123})

    def test_sequence_gap_fails_even_with_a_valid_record_hash(self):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        rows = self.rows()
        rows[-1]["sequence"] = 3
        rows[-1]["event_hash"] = event_integrity_hash(rows[-1], rows[-1]["previous_event_hash"])
        with self.assertRaises(native.NativeLaneError):
            native._validate_events(rows, "native-fixture", {123})


class BufferedH3AllowTests(unittest.TestCase):
    def fixture(self):
        import hashlib
        from connector_native_tests import nginx_h3 as h3
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        root = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, root)
        rows = []
        previous = 0
        for index, phase in enumerate(("request_headers", "request_body", "response_headers", "response_body", "logging"), 1):
            row = copy.deepcopy(NativeNginxEventTests.rows()[0])
            row.update(uri="/buffered-allow", event="phase_complete" if index < 5 else "transaction_cleanup", phase=phase,
                       status="ok", cleanup_reason="normal", action="none", requested_action="none", rule_id="",
                       sequence=index, previous_event_hash=previous, eos_seen=True, body_bytes_seen=len(h3.BODY),
                       body_bytes_inspected=len(h3.BODY), headers_sent=False, body_started=False, response_committed=False)
            previous = row["event_hash"] = event_integrity_hash(row, previous)
            rows.append(row)
        observed = [dict(name="buffered-allow", path="/buffered-allow", status=200, native=True, stream_id=0,
                         wire="initial", body_bytes=len(h3.BODY), body_sha256=hashlib.sha256(h3.BODY).hexdigest())]
        access = [dict(request_uri="/buffered-allow", status=200, pid=123, protocol="HTTP/3.0", http3="h3", alpn="h3", connection=70, requests=1)]
        return h3, root, rows, observed, access

    def verify(self, fixture):
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        h3, root, rows, observed, access = fixture
        previous = 0
        for index, row in enumerate(rows, 1):
            row.update(sequence=index, previous_event_hash=previous)
            previous = row["event_hash"] = event_integrity_hash(row, previous)
        for name, data in (("events.jsonl", rows), ("access.jsonl", access)):
            p = root / name
            p.write_text("".join(json.dumps(x) + "\n" for x in data))
            p.chmod(0o600)
        return h3.verify_host_and_native(root, observed, {123}, "native-fixture")

    def test_complete_buffered_allow_native_owner_is_accepted(self):
        self.assertEqual(self.verify(self.fixture())["transactions"], 1)

    def test_p4_eos_and_uncommitted_state_are_required(self):
        for key, wrong in (("eos_seen", False), ("body_bytes_seen", 1), ("body_bytes_inspected", 1), ("headers_sent", True), ("body_started", True), ("response_committed", True)):
            with self.subTest(key=key):
                fixture = self.fixture()
                fixture[2][3][key] = wrong
                with self.assertRaises(native.NativeLaneError):
                    self.verify(fixture)

    def test_client_bytes_must_match_exactly_once(self):
        for key, wrong in (("body_bytes", 36), ("body_sha256", "0" * 64)):
            with self.subTest(key=key):
                fixture = self.fixture()
                fixture[3][0][key] = wrong
                with self.assertRaises(native.NativeLaneError):
                    self.verify(fixture)

    def test_rendered_config_owns_only_one_buffered_location(self):
        import ast
        from connector_native_tests import nginx_h3 as h3
        tree = ast.parse(Path(h3.__file__).read_text())
        expression = next(n.args[1] for n in ast.walk(tree) if isinstance(n, ast.Call)
                          and isinstance(n.func, ast.Attribute) and n.func.attr == "_private_file"
                          and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id == "config")
        root = Path("/private/fixture")
        context = dict(module=root / "module.so", rules=root / "rules.conf", state=root / "state", spool=root / "state/spool",
                       docroot=root / "www", certificate=root / "tls.crt", quote=h3.nginx_native._quote,
                       self=__import__("types").SimpleNamespace(directory=root, port=9443, key=root / "tls.key"))
        text = eval(compile(ast.Expression(expression), "<actual-config>", "eval"), context)
        self.assertEqual(text.count("modsecurity_response_body_mode buffered;"), 1)
        self.assertIn("location = /buffered-allow", text)
        self.assertIn("modsecurity_response_capture_limit 65536;", text)
        self.assertIn('modsecurity_response_spool_dir "/private/fixture/state/spool";', text)
        self.assertIn("location = /strict { modsecurity_phase4_mode strict; }", text)


class H3ProjectionPreparationTests(unittest.TestCase):
    def test_real_h3_projection_is_worker_readable_under_restrictive_umask(self):
        import os
        from types import SimpleNamespace
        from unittest import mock
        from connector_native_tests import nginx_h3 as h3

        class PreflightBoundary(Exception):
            pass

        for mask in (0o077, 0o022):
            with self.subTest(umask=oct(mask)), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                runtime, workers = root / "runtime", root / "workers"
                runtime.mkdir(mode=0o700)
                workers.mkdir(mode=0o700)
                lock = root / "client.lock"
                lock.write_text("fixture-package==1.0\n")
                lane = object.__new__(h3.Lane)
                lane.directory, lane.lock, lane.helper = runtime, lock, root / "unexecuted-client.py"
                lane.args = SimpleNamespace(nginx_version="1.31.11", rust_version="1.100.1",
                                            client_python=root / "unexecuted-python", worker_parent=workers)
                lane.inputs, lane.receipt = {}, {"artifacts": {
                    "nginx": {"path": str(root / "unexecuted-nginx")},
                    "module": {"path": str(root / "unloaded-module")}}}
                stages = []

                def stage(name, command, timeout=60):
                    stages.append(name)
                    if name == "preflight":
                        raise PreflightBoundary()
                    if name == "fixture-tls":
                        (runtime / "tls.key").write_bytes(b"not a private key; test-only placeholder")
                        (runtime / "tls.crt").write_bytes(b"not a certificate; test-only placeholder")
                        return
                    outputs = {"host-version": "nginx/1.31.11 --with-http_v3_module\n",
                               "module-producer": "rustc version 1.100.1 (synthetic metadata)\n",
                               "client-identity": json.dumps({"packages": {"fixture-package": "1.0"}})}
                    if name not in outputs:
                        raise AssertionError("host execution reached beyond preflight boundary")
                    h3.native_common._private_file(runtime / (name + ".stdout"), outputs[name])
                    h3.native_common._private_file(runtime / (name + ".stderr"), "")

                lane.stage = stage
                reservation = mock.MagicMock()
                reservation.__enter__.return_value = reservation
                reservation.getsockname.return_value = ("127.0.0.1", 54321)
                # Model only privileged ownership syscalls; filesystem modes stay real.
                ownership = {}
                actual_stat = Path.stat

                def record_ownership(path, uid, gid):
                    ownership[Path(path)] = (uid, gid)

                def stat_with_requested_owner(path, *args, **kwargs):
                    details = actual_stat(path, *args, **kwargs)
                    if path in ownership:
                        fields = list(details)
                        fields[4:6] = ownership[path]
                        return os.stat_result(fields)
                    return details

                previous = os.umask(mask)
                try:
                    with mock.patch.object(h3.os, "chown", side_effect=record_ownership) as chown, \
                            mock.patch.object(Path, "stat", stat_with_requested_owner):
                        with mock.patch.object(h3.socket, "socket", return_value=reservation), \
                                mock.patch.object(h3.subprocess, "Popen") as host:
                            with self.assertRaises(PreflightBoundary):
                                lane.execute()
                            host.assert_not_called()
                        self.assertEqual(os.umask(mask), mask)
                        docroot, state = lane.worker_root / "www", lane.worker_root / "state"
                        self.assertEqual(docroot.stat().st_mode & 0o777, 0o755)
                        self.assertEqual(lane.worker_root.stat().st_mode & 0o777, 0o755)
                        for name in ("allow", "buffered-allow"):
                            self.assertEqual((docroot / name).read_bytes(), h3.BODY)
                            self.assertEqual((docroot / name).stat().st_mode & 0o777, 0o444)
                        for path in (state, state / "spool"):
                            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                            self.assertEqual((path.stat().st_uid, path.stat().st_gid), (65534, 65534))
                        for name in ("nginx.conf", "rules.conf", "access.jsonl", "tls.key", "tls.crt"):
                            self.assertEqual((runtime / name).stat().st_mode & 0o777, 0o600)
                        self.assertEqual(stages, ["host-version", "module-producer", "client-identity",
                                                  "fixture-tls", "preflight"])
                        self.assertEqual(chown.call_args_list, [mock.call(state, 65534, 65534),
                                                               mock.call(state / "spool", 65534, 65534)])
                finally:
                    os.umask(previous)


if __name__ == "__main__":
    unittest.main()
