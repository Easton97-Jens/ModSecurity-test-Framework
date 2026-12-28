"""Functional H3 stream/UDP/native joins for the explicit optional client lane."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from connector_native_tests import nginx_h3 as native
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import test_nginx_native_lane as native_guards


def fixture_wire():
    reset = {'kind': 'StreamReset', 'stream_id': 0, 'error_code': 0x102, 'monotonic_ns': 20}
    end = {'kind': 'DataReceived', 'stream_id': 4, 'stream_ended': True, 'monotonic_ns': 40}
    return {'schema_version': 1, 'transport': 'quic_udp', 'alpn': 'h3',
            'tls_verified': True, 'tls_version': 'TLSv1.3', 'tls_cipher_suite': 0x1301,
            'handshakes': 1, 'connection_alias': 'initial-wire',
            'udp_socket': {'family': 2, 'type': 2, 'protocol': 17,
                           'local_port': 12345, 'peer_port': 9443, 'datagrams_received': 3},
            'events': [reset, end], 'terminal': {'0': reset, '4': end},
            'requests': [{'stream_id': 0, 'path': '/strict', 'transaction_id': 'strict',
                          'method': 'GET', 'monotonic_ns': 10, 'connection_alias': 'initial-wire'},
                         {'stream_id': 4, 'path': '/follow-up', 'transaction_id': 'follow-up',
                          'method': 'GET', 'monotonic_ns': 30, 'connection_alias': 'initial-wire'}],
            'status': {'0': 200, '4': 200}, 'body_bytes': {'0': 0, '4': len(native.BODY)},
            'body_sha256': {'0': hashlib.sha256(b'').hexdigest(),
                            '4': hashlib.sha256(native.BODY).hexdigest()},
            'cleanup': {'connection_closed': True, 'udp_transport_closed': True,
                        'pending_requests': 0}}


def fixture_cases():
    return [{'stream': 0, 'name': 'strict', 'path': '/strict', 'method': 'GET',
             'status': 200, 'body': native.P4_BODY, 'reset': True, 'native': True},
            {'stream': 4, 'name': 'follow-up', 'path': '/follow-up', 'method': 'GET',
             'status': 200, 'body': native.BODY, 'reset': False, 'native': True}]


class WireTests(unittest.TestCase):
    def test_real_h3_reset_and_followup_schema_accepts_zero_and_four(self):
        result = native.verify_wire(fixture_wire(), fixture_cases())
        self.assertEqual(result[0]['terminal']['error_code'], 0x102)
        self.assertEqual(result[1]['stream_id'], 4)

    def test_tls13_cipher_certificate_and_alpn_are_required(self):
        for key, value in [('alpn', 'h2'), ('tls_verified', False),
                           ('tls_version', 'TLSv1.2'), ('tls_cipher_suite', 0xC02F),
                           ('handshakes', 2)]:
            with self.subTest(key=key):
                wire = {**fixture_wire(), key: value}
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_tcp_or_unobserved_udp_cannot_prove_quic(self):
        for key, value in [('type', 1), ('protocol', 6), ('datagrams_received', 0)]:
            with self.subTest(key=key):
                wire = fixture_wire()
                wire['udp_socket'][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_strict_requires_original_h3_reset_not_fin_or_h2_code(self):
        for replacement in [{'kind': 'DataReceived', 'stream_ended': True},
                            {'error_code': 2}, {'error_code': 8}]:
            with self.subTest(replacement=replacement):
                wire = fixture_wire()
                wire['terminal']['0'].update(replacement)
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_reset_cannot_substitute_complete_body_or_missing_original_event(self):
        for mode in ('complete', 'missing'):
            with self.subTest(mode=mode):
                wire = fixture_wire()
                if mode == 'complete':
                    wire['body_bytes']['0'] = len(native.P4_BODY)
                else:
                    wire['events'].pop(0)
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_followup_requires_later_send_on_same_persistent_connection(self):
        for key, value in [('monotonic_ns', 19), ('connection_alias', 'replacement')]:
            with self.subTest(key=key):
                wire = fixture_wire()
                wire['requests'][1][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())

    def test_exact_status_body_digest_and_unforced_client_cleanup_are_required(self):
        for section, key, value in [('status', '4', 403),
                                    ('body_sha256', '4', '0' * 64),
                                    ('cleanup', 'udp_transport_closed', False),
                                    ('cleanup', 'pending_requests', 1)]:
            with self.subTest(section=section, key=key):
                wire = fixture_wire()
                wire[section][key] = value
                with self.assertRaises(native.NativeLaneError):
                    native.verify_wire(wire, fixture_cases())


class HostJoinTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.events = native_guards.NativeNginxEventTests.rows()
        previous = 0
        for row in self.events:
            row['uri'] = '/allow'
            row['previous_event_hash'] = previous
            previous = row['event_hash'] = event_integrity_hash(row, previous)
        self.observed = [{'name': 'allow', 'path': '/allow', 'status': 200, 'native': True,
                          'stream_id': 0, 'wire': 'one'},
                         {'name': 'disabled', 'path': '/disabled', 'status': 200, 'native': False,
                          'stream_id': 4, 'wire': 'one'}]
        self.access = [{'request_uri': '/allow', 'status': 200, 'pid': 123,
                        'protocol': 'HTTP/3.0', 'http3': 'h3', 'alpn': 'h3',
                        'connection': 70, 'requests': 1},
                       {'request_uri': '/disabled', 'status': 200, 'pid': 123,
                        'protocol': 'HTTP/3.0', 'http3': 'h3', 'alpn': 'h3',
                        'connection': 71, 'requests': 2}]

    def verify(self):
        for name, rows in [('events.jsonl', self.events), ('access.jsonl', self.access)]:
            path = self.directory / name
            path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            path.chmod(0o600)
        return native.verify_host_and_native(self.directory, self.observed, {123}, 'native-fixture')

    def test_distinct_h3_virtual_connections_join_original_stream_ordinals(self):
        result = self.verify()
        self.assertEqual(result['transactions'], 1)
        self.assertEqual(self.observed[0]['native_transaction_id'], 'ngx-123-1')
        self.assertEqual(self.observed[1]['host_connection'], 71)

    def test_wrong_stream_ordinal_worker_or_hq_fails(self):
        for key, value in [('requests', 3), ('pid', 456), ('http3', 'hq'), ('alpn', 'h2')]:
            with self.subTest(key=key):
                original = self.access[1][key]
                self.access[1][key] = value
                with self.assertRaises(native.NativeLaneError):
                    self.verify()
                self.access[1][key] = original

    def test_duplicate_path_or_false_disabled_native_owner_fails(self):
        self.access.append(copy.deepcopy(self.access[0]))
        with self.assertRaises(native.NativeLaneError):
            self.verify()
        self.access.pop()
        self.observed[0]['native'] = False
        with self.assertRaises(native.NativeLaneError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
