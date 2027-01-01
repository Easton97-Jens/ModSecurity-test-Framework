"""Admission, physical stream evidence and cleanup guards for native NGINX H2."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from connector_native_tests import nginx_h2 as native
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import test_nginx_native_lane as native_guards
from tests.runners.native_h2_probe import request_headers


def private(path, value):
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.context = SimpleNamespace(profile=native.PROFILE, connector=self.root / 'parent',
                                       tests=self.root / 'framework')
        artifacts = {}
        for name in ('nginx', 'module', 'libmodsecurity'):
            path = self.root / (name + '.elf')
            path.write_bytes(b'\x7fELFbounded-artifact-fixture')
            path.chmod(0o600)
            artifacts[name] = native.native_common._artifact(path)
        self.receipt = {'status': 'PASS', 'exit_code': 0, 'artifacts': artifacts,
                        'source_binding': {'connector_rust_source_sha256': 'c' * 64}, 'runtime_inputs': {}}
        self.original = self.root / 'original.json'
        original_digest = private(self.original, self.receipt)
        self.proof = {'status': 'PASS_BOUNDED_CURRENT_NGINX_NATIVE_MATRIX',
                      'source_binding': self.receipt['source_binding'],
                      'matrix': [{'version': '1.31.11', 'compiler': '1.100.1',
                                  'receipt': str(self.original), 'receipt_sha256': original_digest,
                                  'module': artifacts['module']}]}
        self.review = self.root / 'review.json'
        self.args = SimpleNamespace(native_review=self.review, native_review_sha256=private(self.review, self.proof),
                                    nginx_version='1.31.11', rust_version='1.100.1', worker_parent=self.root)
        self.source = patch.object(native.rust_invoke, '_rust_sources', return_value='c' * 64)
        self.source.start()
        self.addCleanup(self.source.stop)

    def select(self):
        return native.select_artifacts(self.args, self.context)

    def rebind(self):
        self.args.native_review_sha256 = private(self.review, self.proof)

    def test_exact_review_selects_one_immutable_artifact_tuple(self):
        result = self.select()
        self.assertEqual(result['artifacts'], self.receipt['artifacts'])
        self.assertEqual(result['row']['compiler'], '1.100.1')

    def test_profile_and_explicit_on_demand_admission(self):
        with patch.dict(os.environ, {'ON_DEMAND_TESTS': '0'}):
            with self.assertRaises(native.NativeLaneError):
                native.validate_args(self.args)
        self.context.profile = 'nginx-rust-native'
        with self.assertRaises(native.NativeLaneError):
            self.select()

    def test_malformed_review_refuses_before_lane_allocation(self):
        for value in ([], {'status': self.proof['status']}, {**self.proof, 'matrix': None}):
            with self.subTest(value=value):
                self.args.native_review_sha256 = private(self.review, value)
                with patch.dict(os.environ, {'ON_DEMAND_TESTS': '1'}), \
                     patch.object(native.ConnectorContext, 'from_environment', return_value=self.context), \
                     patch.object(native.native_common.tempfile, 'mkdtemp') as allocate:
                    with self.assertRaises(native.NativeLaneError):
                        native.Lane(self.args)
                    allocate.assert_not_called()

    def test_review_digest_permissions_and_aliases_are_enforced(self):
        self.review.write_text(self.review.read_text() + ' ')
        with self.assertRaises(native.NativeLaneError):
            self.select()
        self.rebind()
        self.review.chmod(0o644)
        with self.assertRaises(native.NativeLaneError):
            self.select()
        self.review.chmod(0o600)
        link = self.root / 'link.json'
        link.symlink_to(self.review)
        self.args.native_review = link
        with self.assertRaises(native.NativeLaneError):
            self.select()

    def test_wrong_source_and_ambiguous_matrix_cannot_select(self):
        with patch.object(native.rust_invoke, '_rust_sources', return_value='d' * 64):
            with self.assertRaises(native.NativeLaneError):
                self.select()
        self.proof['matrix'] *= 2
        self.rebind()
        with self.assertRaises(native.NativeLaneError):
            self.select()

    def test_original_failure_and_post_review_artifact_swap_refuse(self):
        self.receipt['status'] = 'FAIL'
        self.proof['matrix'][0]['receipt_sha256'] = private(self.original, self.receipt)
        self.rebind()
        with self.assertRaises(native.NativeLaneError):
            self.select()
        self.receipt['status'] = 'PASS'
        self.proof['matrix'][0]['receipt_sha256'] = private(self.original, self.receipt)
        self.rebind()
        Path(self.receipt['artifacts']['module']['path']).write_bytes(b'\x7fELFreplaced')
        with self.assertRaises(native.NativeLaneError):
            self.select()


class WireEvidenceTests(unittest.TestCase):
    def setUp(self):
        reset = {'type': 3, 'flags': 0, 'stream_id': 1, 'reset_code': 2, 'monotonic_ns': 20, 'size': 4}
        end = {'type': 0, 'flags': 1, 'stream_id': 3, 'monotonic_ns': 40, 'size': len(native.BODY)}
        self.cases = [{'stream': 1, 'name': 'strict', 'path': '/strict', 'method': 'GET', 'status': 200,
                       'reset': True, 'native': True, 'body': native.P4_BODY},
                      {'stream': 3, 'name': 'follow-up', 'path': '/allow', 'method': 'GET', 'status': 200,
                       'reset': False, 'native': True, 'body': native.BODY}]
        self.wire = {'alpn': 'h2', 'tls_verified': True, 'tls_version': 'TLSv1.3', 'frames': [reset, end],
                     'status': {'1': 200, '3': 200}, 'terminal': {'1': reset, '3': end},
                     'body_bytes': {'3': len(native.BODY)},
                     'body_sha256': {'3': hashlib.sha256(native.BODY).hexdigest()},
                     'requests': [{'stream_id': 1, 'path': '/strict', 'transaction_id': 'strict',
                                   'method': 'GET', 'monotonic_ns': 10},
                                  {'stream_id': 3, 'path': '/allow', 'transaction_id': 'follow-up',
                                   'method': 'GET', 'monotonic_ns': 30}]}

    def test_original_reset_followup_and_body_hash_pass(self):
        observed = native.verify_wire(self.wire, self.cases)
        self.assertEqual(observed[0]['terminal']['reset_code'], 2)
        self.assertEqual(observed[1]['body_bytes'], len(native.BODY))

    def test_tls_and_alpn_cannot_be_substituted(self):
        for key, value in (('alpn', 'http/1.1'), ('tls_verified', False), ('tls_version', 'TLSv1.2')):
            with self.subTest(key=key):
                changed = {**self.wire, key: value}
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(changed, self.cases)

    def test_reset_cannot_be_normal_end_stream_or_complete_body(self):
        for mutate in ('end', 'complete'):
            with self.subTest(mutate=mutate):
                wire = copy.deepcopy(self.wire)
                if mutate == 'end':
                    wire['terminal']['1'].update(type=0, flags=1)
                else:
                    wire['body_bytes']['1'] = len(native.P4_BODY)
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, self.cases)

    def test_missing_original_frame_and_goaway_fail(self):
        for mutate in ('remove', 'goaway'):
            with self.subTest(mutate=mutate):
                wire = copy.deepcopy(self.wire)
                if mutate == 'remove':
                    wire['frames'].pop(0)
                else:
                    wire['frames'].append({'type': 7})
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, self.cases)

    def test_followup_must_be_sent_after_original_reset(self):
        self.wire['requests'][1]['monotonic_ns'] = 19
        with self.assertRaises(native.NativeLaneError):
            native.verify_wire(self.wire, self.cases)

    def test_status_and_exact_body_hash_are_independent_requirements(self):
        for section, key, value in (('status', '3', 403), ('body_sha256', '3', '0' * 64)):
            with self.subTest(section=section):
                wire = copy.deepcopy(self.wire)
                wire[section][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, self.cases)


class HostEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.rows = native_guards.NativeNginxEventTests.rows()
        previous = 0
        for row in self.rows:
            row['uri'] = '/allow?native_h2=fixture'
            row['previous_event_hash'] = previous
            previous = row['event_hash'] = event_integrity_hash(row, previous)
        self.observed = [{'name': 'fixture', 'path': '/allow?native_h2=fixture',
                          'status': 200, 'native': True, 'wire': 'initial-wire'}]
        self.access = [{'request_uri': self.observed[0]['path'], 'status': 200, 'pid': 123,
                        'protocol': 'HTTP/2.0', 'alpn': 'h2', 'connection': 7}]

    def verify(self):
        for name, rows in (('events.jsonl', self.rows), ('access.jsonl', self.access)):
            path = self.directory / name
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            path.chmod(0o600)
        return native.verify_host_and_native(self.directory, self.observed, {123, 456}, 'native-fixture')

    def test_native_identity_and_trusted_host_uri_associate(self):
        proof = self.verify()
        self.assertEqual(proof['transactions'], 1)
        self.assertEqual(self.observed[0]['native_transaction_id'], 'ngx-123-1')
        self.assertEqual(proof['separate_native_transport_event'], 'not_promoted_from_client_frames')

    def test_host_worker_and_protocol_must_match_native_wire(self):
        for key, value in (('pid', 456), ('protocol', 'HTTP/1.1'), ('alpn', 'http/1.1'), ('status', 501)):
            with self.subTest(key=key):
                original = self.access[0][key]
                self.access[0][key] = value
                with self.assertRaises(native.NativeLaneError):
                    self.verify()
                self.access[0][key] = original

    def test_duplicate_access_or_native_transaction_for_disabled_path_fail(self):
        self.access *= 2
        with self.assertRaises(native.NativeLaneError):
            self.verify()
        self.access = self.access[:1]
        self.observed[0]['native'] = False
        with self.assertRaises(native.NativeLaneError):
            self.verify()

    def test_followup_on_another_connection_cannot_prove_stream_isolation(self):
        self.observed.append({'name': 'disabled', 'path': '/disabled', 'status': 200,
                              'native': False, 'wire': 'initial-wire'})
        self.access.append({**self.access[0], 'request_uri': '/disabled', 'connection': 8})
        with self.assertRaises(native.NativeLaneError):
            self.verify()

    def test_redacted_query_cannot_be_promoted_to_a_unique_native_join(self):
        previous = 0
        for row in self.rows:
            row['uri'] = '/allow?<redacted>'
            row['previous_event_hash'] = previous
            previous = row['event_hash'] = event_integrity_hash(row, previous)
        with self.assertRaises(native.NativeLaneError):
            self.verify()


class ClientAndCleanupTests(unittest.TestCase):
    def test_default_request_encoding_remains_unchanged(self):
        expected = (b'\x00\x07:method\x04POST\x00\x07:scheme\x05https'
                    b'\x00\x0a:authority\x0b127.0.0.1:9\x00\x05:path\x01/'
                    b'\x00\x0fx-acceptance-id\x02id\x00\x0econtent-length\x011'
                    b'\x00\x0ccontent-type\x0atext/plain')
        # Literal HPACK remains the independent non-Huffman request encoding.
        self.assertEqual(request_headers(9, '/', 'id', 'POST', b'x', False), expected)

    def test_head_and_urlencoded_content_type_are_explicit_and_controls_refuse(self):
        self.assertIn(b'HEAD', request_headers(9, '/', 'id', 'HEAD', b'', False))
        self.assertIn(b'application/x-www-form-urlencoded', request_headers(
            9, '/', 'id', 'POST', b'x=y', False, content_type='application/x-www-form-urlencoded'))
        with self.assertRaises(ValueError):
            request_headers(9, '/', 'id', 'POST', b'x', False, content_type='text/plain\r\nInjected: yes')

    def test_wire_close_error_still_stops_real_process_group_and_removes_key(self):
        class BrokenWire:
            def close(self):
                raise OSError('fixture wire receipt failure')

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lane = native.Lane.__new__(native.Lane)
            lane.connections = [BrokenWire()]
            lane.receipt = {'cleanup': {}}
            lane.worker_root = root / 'workers'
            lane.worker_root.mkdir()
            lane.key = root / 'tls.key'
            lane.key.write_bytes(b'test-only-key-placeholder')
            lane.process = subprocess.Popen([sys.executable, '-c',
                'import signal; signal.signal(signal.SIGQUIT, lambda *_: exit(0)); print("ready", flush=True); signal.pause()'],
                stdout=subprocess.PIPE, start_new_session=True)
            try:
                self.assertEqual(lane.process.stdout.readline(), b'ready\n')
                with self.assertRaises(native.NativeLaneError):
                    lane.cleanup()
                self.assertEqual(lane.process.returncode, 0)
                self.assertFalse(lane.key.exists())
                self.assertFalse(lane.worker_root.exists())
                self.assertTrue(lane.receipt['cleanup']['process_group_gone'])
                self.assertEqual(lane.receipt['cleanup']['wire_cleanup_errors'], ['OSError'])
            finally:
                if lane.process.poll() is None:
                    native.native_common.active._terminate_process_group(lane.process)
                lane.process.stdout.close()


class BuildReviewAdmissionTests(unittest.TestCase):
    def fixture(self, root, version="1.100.1"):
        from tests.connector_adapter.test_nginx_catalog_lane import BuildFixture
        fixture = BuildFixture(root)
        fixture.context.profile = native.PROFILE
        fixture.context.connector = root / "caller-source"
        fixture.context.tests = Path(native.__file__).resolve().parent.parent
        fixture.args.native_review = None
        fixture.args.native_review_sha256 = None
        fixture.args.original_build_receipt = fixture.receipt
        fixture.args.worker_parent = root
        if version != fixture.args.rust_version:
            fixture.args.rust_version = version
            fixture.document["rust_version"] = fixture.original["rust_version"] = version
            for name in ("compiler", "producer"):
                step = next(row for row in fixture.original["steps"] if row["name"] == name)
                path = Path(step["stdout"]["path"])
                text = path.read_text().replace("1.100.1", version)
                fixture.write(path, text.encode())
                step["stdout"] = fixture.record(path)
                fixture.document["build_logs"]["stdout:" + name] = step["stdout"]["sha256"]
                field = "actual_compiler" if name == "compiler" else "actual_elf_producer"
                fixture.document[field] = text
        self.save_original(fixture)
        return fixture

    @staticmethod
    def save_original(fixture):
        fixture.write(fixture.receipt, json.dumps(fixture.original).encode())
        fixture.document["root_review"]["build_receipt_sha256"] = fixture.record(fixture.receipt)["sha256"]
        fixture.save()

    def select(self, fixture):
        with patch.object(native.rust_invoke, "_rust_sources", return_value=fixture.fingerprint):
            try:
                return native.select_artifacts(fixture.args, fixture.context)
            except (native.NativeLaneError, AttributeError, TypeError) as error:
                self.fail("explicit H2 build-review mode refused its complete producer fixture: " + str(error))

    def test_build_review_preserves_both_compilers_and_separate_current_h2_caller(self):
        for version in ("1.100.1", "1.90.0"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as work:
                fixture = self.fixture(Path(work), version)
                selected = self.select(fixture)
                self.assertEqual(selected["artifacts"], fixture.document["artifacts"])
                proof = selected["provenance"]
                self.assertEqual(proof["source_profile"], "nginx-rust-native-h3")
                self.assertEqual(proof["status"], "PASS_NGINX_H3_BUILD_REVIEW")
                self.assertEqual(proof["source_binding"]["framework_source_sha256"], "d" * 64)
                self.assertFalse(proof["h2_host_qualification_from_build_review"])
                self.assertFalse(proof["rebuild_performed"])
                self.assertIn(fixture.review, selected["inputs"])
                self.assertIn(fixture.receipt, selected["inputs"])
                current = dict(connector_rust_source_sha256=fixture.fingerprint, framework_source_sha256="e" * 64)
                def capture(lane, args, **kwargs):
                    lane.binding, lane.inputs = dict(current), {}
                    lane.receipt = {"source_binding": dict(current)}
                with patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}), \
                        patch.object(native.ConnectorContext, "from_environment", return_value=fixture.context), \
                        patch.object(native.native_common.active, "validate_output_root"), \
                        patch.object(native.NativeLane, "__init__", capture), \
                        patch.object(native.rust_invoke, "_rust_sources", return_value=fixture.fingerprint), \
                        patch.object(native.subprocess, "Popen") as host:
                    lane = native.Lane(fixture.args)
                    self.assertEqual(lane.receipt["source_binding"], current)
                    self.assertEqual(lane.receipt["build_provenance"], proof)
                    self.assertEqual(lane.inputs, selected["inputs"])
                    current["connector_rust_source_sha256"] = "f" * 64
                    with self.assertRaisesRegex(native.NativeLaneError, "source"):
                        native.Lane(fixture.args)
                    host.assert_not_called()

    def test_build_review_drift_refuses_before_lane_allocation(self):
        variants = ("source", "module", "abi", "compiler", "receipt", "fresh_record", "fresh_message", "loader")
        for variant in variants:
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as work:
                fixture = self.fixture(Path(work))
                self.select(fixture)
                if variant == "source":
                    fixture.document["connector_rust_source_sha256"] = "f" * 64
                elif variant == "module":
                    fixture.document["artifacts"]["module"]["sha256"] = "f" * 64
                elif variant == "abi":
                    fixture.document["runtime_inputs"].pop(str(fixture.build / "ngx_auto_config.h"))
                elif variant == "compiler":
                    fixture.document["compiler_sha256"] = "f" * 64
                elif variant == "receipt":
                    fixture.write(fixture.receipt, fixture.receipt.read_bytes() + b" ")
                elif variant == "fresh_record":
                    fixture.original["actual_cargo_productions"][0]["fresh"] = True
                    self.save_original(fixture)
                else:
                    name = "cargo" if variant == "fresh_message" else "loader"
                    step = next(row for row in fixture.original["steps"] if row["name"] == name)
                    path = Path(step["stdout"]["path"])
                    if variant == "fresh_message":
                        message = json.loads(path.read_text())
                        message["fresh"] = True
                        raw = json.dumps(message).encode()
                    else:
                        raw = ("libmodsecurity.so.3 => " + fixture.document["artifacts"]["nginx"]["path"] + " (unit)\n").encode()
                    fixture.write(path, raw)
                    step["stdout"] = fixture.record(path)
                    fixture.document["build_logs"]["stdout:" + name] = step["stdout"]["sha256"]
                    self.save_original(fixture)
                fixture.save()
                with patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}), \
                        patch.object(native.ConnectorContext, "from_environment", return_value=fixture.context), \
                        patch.object(native.rust_invoke, "_rust_sources", return_value=fixture.fingerprint), \
                        patch.object(native.native_common.tempfile, "mkdtemp") as allocate, \
                        patch.object(native.subprocess, "Popen") as host:
                    with self.assertRaises(native.NativeLaneError):
                        native.Lane(fixture.args)
                    allocate.assert_not_called()
                    host.assert_not_called()

    def test_review_modes_are_exclusive_and_legacy_parser_is_preserved(self):
        with tempfile.TemporaryDirectory() as work:
            fixture = self.fixture(Path(work))
            common = ["--nginx-version", "1.31.11", "--rust-version", "1.100.1", "--worker-parent", work]
            build = ["--build-review", str(fixture.review), "--build-review-sha256", fixture.args.build_review_sha256,
                     "--original-build-receipt", str(fixture.receipt)]
            parser = native.argument_parser()
            try:
                parsed = parser.parse_args(build + common)
            except SystemExit as error:
                self.fail("explicit build-review parser refused the new mode: " + str(error))
            with patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}):
                native.validate_args(parsed)
                legacy = parser.parse_args(["--native-review", str(fixture.review), "--native-review-sha256", "a" * 64] + common)
                native.validate_args(legacy)
                self.assertIsNone(legacy.build_review)
                for invalid in (dict(vars(parsed), native_review_sha256="a" * 64),
                                dict(vars(legacy), build_review_sha256="a" * 64),
                                dict(vars(legacy), original_build_receipt=fixture.receipt)):
                    with self.assertRaises(native.NativeLaneError):
                        native.validate_args(SimpleNamespace(**invalid))
            with patch("sys.stderr"):
                for argv in (common, build + ["--native-review", str(fixture.review)] + common):
                    with self.assertRaises(SystemExit):
                        parser.parse_args(argv)


    def test_real_h2_projection_is_worker_readable_under_restrictive_umask(self):
        class PreflightBoundary(Exception):
            pass

        for mask in (0o077, 0o022):
            with self.subTest(umask=oct(mask)), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                runtime, workers = root / "runtime", root / "workers"
                runtime.mkdir(mode=0o700)
                workers.mkdir(mode=0o700)
                lane = object.__new__(native.Lane)
                lane.directory = runtime
                lane.args = SimpleNamespace(nginx_version="1.31.11", rust_version="1.100.1",
                                            worker_parent=workers)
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
                    outputs = {"host-version": "nginx/1.31.11\n",
                               "module-producer": "rustc version 1.100.1 (synthetic metadata)\n"}
                    if name not in outputs:
                        raise AssertionError("host execution reached beyond preflight boundary")
                    native.native_common._private_file(runtime / (name + ".stdout"), outputs[name])
                    native.native_common._private_file(runtime / (name + ".stderr"), "")

                lane.stage = stage
                reservation = __import__("unittest.mock").mock.MagicMock()
                reservation.__enter__.return_value = reservation
                reservation.getsockname.return_value = ("127.0.0.1", 54321)
                previous = os.umask(mask)
                try:
                    with patch.object(native.socket, "socket", return_value=reservation), \
                            patch.object(native.os, "chown") as ownership, \
                            patch.object(native.subprocess, "Popen") as host:
                        with self.assertRaises(PreflightBoundary):
                            lane.execute()
                        host.assert_not_called()
                    self.assertEqual(os.umask(mask), mask)
                    docroot, state = lane.worker_root / "www", lane.worker_root / "state"
                    self.assertEqual(docroot.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(lane.worker_root.stat().st_mode & 0o777, 0o755)
                    self.assertEqual((docroot / "allow").read_bytes(), native.BODY)
                    self.assertEqual((docroot / "allow").stat().st_mode & 0o777, 0o444)
                    self.assertEqual(state.stat().st_mode & 0o777, 0o700)
                    ownership.assert_called_once_with(state, 65534, 65534)
                    self.assertEqual((state.stat().st_uid, state.stat().st_gid), (os.geteuid(), os.getegid()))
                    for name in ("nginx.conf", "rules.conf", "tls.key", "tls.crt"):
                        self.assertEqual((runtime / name).stat().st_mode & 0o777, 0o600)
                    self.assertEqual(stages, ["host-version", "module-producer", "fixture-tls", "preflight"])
                finally:
                    os.umask(previous)


    def test_standalone_temp_uses_separate_caller_and_retains_external_guard(self):
        from tests.connector_adapter import test_nginx_catalog_lane as catalogue
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary).resolve()
            checkout = work / "Framework" / "Framework"
            checkout.mkdir(parents=True)
            payload = work / "_temp" / "build-fixture"
            with patch.object(catalogue, "FRAMEWORK", checkout):
                fixture = self.fixture(payload)
            self.assertTrue(payload.is_relative_to(work))
            selected = self.select(fixture)
            self.assertEqual(fixture.context.tests, Path(native.__file__).resolve().parent.parent)
            self.assertEqual(selected["artifacts"], fixture.document["artifacts"])
            self.assertEqual(fixture.context.connector, payload / "caller-source")
            fixture.context.connector = work
            with patch.object(native.rust_invoke, "_rust_sources", return_value=fixture.fingerprint):
                with self.assertRaisesRegex(native.NativeLaneError, "physical and external"):
                    native.select_artifacts(fixture.args, fixture.context)


if __name__ == '__main__':
    unittest.main()
