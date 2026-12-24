"""Admission, physical stream evidence and cleanup guards for native NGINX H2."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import signal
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


if __name__ == '__main__':
    unittest.main()
