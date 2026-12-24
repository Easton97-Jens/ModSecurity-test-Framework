"""Guards for SDK-only evidence, locked sources and physical HTTP parsing."""
from __future__ import annotations

import copy
import http.client
import io
import json
import os
from pathlib import Path
import shutil
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import tomllib

from connector_native_tests import traefik_wasm as sdk

FRAMEWORK = Path(__file__).resolve().parents[2]
FIXTURE = FRAMEWORK / 'connector_native_tests/fixtures/traefik_wasm_api'


def lock_text(packages):
    out = ['version = 4']
    for package in packages:
        out.append('[[package]]')
        for key in ('name', 'version', 'source', 'checksum', 'dependencies'):
            if key in package:
                out.append(key + ' = ' + json.dumps(package[key]))
    return '\n'.join(out) + '\n'


class Guards(unittest.TestCase):
    def setUp(self):
        external = os.environ.get('RUNNER_TEMP') or os.environ.get('TMPDIR')
        if not external:
            raise RuntimeError('explicit Framework-owned external test storage required')
        self.temporary = tempfile.TemporaryDirectory(prefix='twguard-', dir=external)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.packages = tomllib.loads((FIXTURE / 'Cargo.lock').read_text())['package']
        self.parent = self.root / 'parent.lock'
        self.parent.write_text(lock_text([p for p in self.packages if 'source' in p and p['name'] != 'http-wasm-guest']))
        self.lock = self.root / 'fixture.lock'
        self.lock.write_text(lock_text(self.packages))

    def graph(self, packages):
        self.lock.write_text(lock_text(packages))
        return sdk.fixture_graph(self.lock, self.parent)

    def test_exact_registry_fixture_has_only_reviewed_sdk_delta(self):
        result = self.graph(self.packages)
        self.assertEqual(result['sdk']['checksum'], sdk.SDK_CHECKSUM)
        self.assertTrue(result['remaining_registry_packages_match_parent_lock'])

    def test_sdk_checksum_substitution_is_rejected(self):
        packages = copy.deepcopy(self.packages)
        next(p for p in packages if p['name'] == 'http-wasm-guest')['checksum'] = '0' * 64
        with self.assertRaisesRegex(sdk.NativeLaneError, 'checksum'):
            self.graph(packages)

    def test_non_sdk_registry_source_substitution_is_rejected(self):
        packages = copy.deepcopy(self.packages)
        next(p for p in packages if p['name'] == 'bytes')['source'] = 'git+https://example.invalid/replaced'
        with self.assertRaisesRegex(sdk.NativeLaneError, 'selected dependency'):
            self.graph(packages)

    def test_unrelated_dependency_upgrade_is_rejected(self):
        packages = copy.deepcopy(self.packages)
        next(p for p in packages if p['name'] == 'bytes')['version'] = '999.0.0'
        with self.assertRaisesRegex(sdk.NativeLaneError, 'selected dependency'):
            self.graph(packages)

    def test_added_path_dependency_is_rejected(self):
        packages = self.packages + [{'name': 'unexpected-path', 'version': '1.0.0'}]
        with self.assertRaisesRegex(sdk.NativeLaneError, 'path dependency'):
            self.graph(packages)

    def test_missing_reviewed_sdk_is_rejected(self):
        with self.assertRaisesRegex(sdk.NativeLaneError, 'SDK missing'):
            self.graph([p for p in self.packages if p['name'] != 'http-wasm-guest'])

    def test_duplicate_lock_identity_is_rejected(self):
        with self.assertRaisesRegex(sdk.NativeLaneError, 'repeats'):
            self.graph(self.packages + [self.packages[0]])

    def test_fixture_records_all_owned_build_sources(self):
        self.assertEqual(set(sdk.fixture_sources(FIXTURE)), set(sdk.FIXTURE_FILES))

    def test_unreviewed_fixture_build_script_is_rejected(self):
        root = self.root / 'fixture'
        shutil.copytree(FIXTURE, root)
        (root / 'build.rs').write_text('fn main() {}')
        with self.assertRaisesRegex(sdk.NativeLaneError, 'unreviewed sources'):
            sdk.fixture_sources(root)

    def test_fixture_symlink_cannot_borrow_locked_source(self):
        root = self.root / 'fixture'
        shutil.copytree(FIXTURE, root)
        (root / 'Cargo.lock').unlink()
        (root / 'Cargo.lock').symlink_to(FIXTURE / 'Cargo.lock')
        with self.assertRaisesRegex(sdk.NativeLaneError, 'regular absolute'):
            sdk.fixture_sources(root)

    def test_private_socket_parent_rejects_symlink(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(sdk.NativeLaneError, 'physical path'):
            sdk.private_parent(str(alias))

    def test_private_socket_parent_rejects_public_ancestor(self):
        parent = self.root / 'public'
        parent.mkdir()
        parent.chmod(0o777)
        child = parent / 'private'
        child.mkdir(mode=0o700)
        with self.assertRaisesRegex(sdk.NativeLaneError, 'another UID'):
            sdk.private_parent(str(child))

    def test_private_socket_parent_requires_exact_private_mode(self):
        self.root.chmod(0o755)
        with self.assertRaisesRegex(sdk.NativeLaneError, '0700'):
            sdk.private_parent(str(self.root))

    def test_socket_cleanup_preserves_a_replaced_regular_entry(self):
        path = self.root / 's'
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            observed = path.lstat()
            identity = (observed.st_dev, observed.st_ino)
            path.unlink()
            path.write_bytes(b'replacement')
            with self.assertRaisesRegex(sdk.NativeLaneError, 'replaced'):
                sdk.remove_socket(path, identity)
            self.assertEqual(path.read_bytes(), b'replacement')

    def test_invalid_cli_digest_rejects_before_context_or_execution(self):
        with (patch.dict(os.environ, {'ON_DEMAND_TESTS': '1', 'RUSTUP_TOOLCHAIN': '1.90.0'}),
              patch.object(sdk, 'run_lane') as execute,
              patch.object(sdk.ConnectorContext, 'from_environment') as context,
              patch('sys.stderr', new_callable=io.StringIO), self.assertRaises(SystemExit) as caught):
            sdk.main(['--traefik-binary', '/unused', '--traefik-sha256', 'not-a-digest', '--traefik-version', '3.8.3'])
        self.assertEqual(caught.exception.code, 2)
        execute.assert_not_called()
        context.assert_not_called()

    def test_sdk_cli_requires_explicit_on_demand_selection(self):
        args = SimpleNamespace(traefik_sha256='a' * 64, traefik_version='3.8.3')
        with patch.dict(os.environ, {'ON_DEMAND_TESTS': '0', 'RUSTUP_TOOLCHAIN': '1.90.0'}):
            with self.assertRaisesRegex(sdk.NativeLaneError, 'ON_DEMAND_TESTS'):
                sdk.validate_selection(args)

    def test_existing_product_profile_cannot_promote_sdk_probe(self):
        args = SimpleNamespace(traefik_sha256='a' * 64, traefik_version='3.8.3')
        with (patch.dict(os.environ, {'ON_DEMAND_TESTS': '1', 'RUSTUP_TOOLCHAIN': '1.90.0'}),
              patch.object(sdk.ConnectorContext, 'from_environment', return_value=SimpleNamespace(profile='traefik-native-uds')),
              patch.object(sdk.tempfile, 'mkdtemp') as allocate,
              self.assertRaisesRegex(sdk.NativeLaneError, 'SDK API investigation')):
            sdk.Lane(args)
        allocate.assert_not_called()

    def test_sdk_receipt_cannot_claim_native_transactions(self):
        lane = object.__new__(sdk.Lane)
        lane.receipt = {'evidence_kind': 'sdk_host_api_investigation',
                        'native_engine_exercised': False, 'native_transactions': 1,
                        'native_events': 0, 'runtime_inputs': {}, 'cases': [{'status': 'PASS'}] * 4}
        with patch.object(lane, 'bindings'):
            with self.assertRaisesRegex(sdk.NativeLaneError, 'cannot promote Native'):
                lane.verify_final()

    def test_sdk_receipt_preserves_zero_native_scope(self):
        lane = object.__new__(sdk.Lane)
        lane.receipt = {'evidence_kind': 'sdk_host_api_investigation',
                        'native_engine_exercised': False, 'native_transactions': 0,
                        'native_events': 0, 'runtime_inputs': {}, 'cases': [{'status': 'PASS'}] * 4}
        with patch.object(lane, 'bindings'):
            lane.verify_final()

    def test_passing_observations_cannot_mask_forced_cleanup(self):
        case = {'status': 'OBSERVATIONS_PASS',
                'cleanup_host': {'exit_code': 0, 'forced': True, 'group_gone': True},
                'fixture_threads_gone': True, 'private_uds_projection_removed': True, 'errors': []}
        sdk.settle_case(case)
        self.assertEqual(case['status'], 'FAIL')

    def test_delayed_fixture_error_cannot_promote_a_pass(self):
        case = {'status': 'OBSERVATIONS_PASS',
                'cleanup_host': {'exit_code': 0, 'forced': False, 'group_gone': True},
                'fixture_threads_gone': True, 'private_uds_projection_removed': True,
                'errors': [{'component': 'origin', 'error': 'OSError'}]}
        sdk.settle_case(case)
        self.assertEqual(case['status'], 'FAIL')

    def test_normal_cleanup_completes_the_case(self):
        case = {'status': 'OBSERVATIONS_PASS',
                'cleanup_host': {'exit_code': 0, 'forced': False, 'group_gone': True},
                'fixture_threads_gone': True, 'private_uds_projection_removed': True, 'errors': []}
        sdk.settle_case(case)
        self.assertEqual(case['status'], 'PASS')

    def actual_parser(self, wire):
        left, right = socket.socketpair()
        left.settimeout(1)
        right.settimeout(1)
        errors = []

        def responder():
            try:
                with right, right.makefile('rb') as source:
                    total = 0
                    length = 0
                    while True:
                        line = source.readline(1025)
                        total += len(line)
                        if total > 8192 or not line:
                            raise ValueError('bounded request header missing')
                        if line.lower().startswith(b'content-length:'):
                            length = int(line.split(b':', 1)[1])
                        if line == b'\r\n':
                            break
                    source.read(length)
                    right.sendall(wire)
            except Exception as error:
                errors.append(type(error).__name__)

        thread = threading.Thread(target=responder)
        thread.start()
        connection = http.client.HTTPConnection('fixture.invalid', timeout=1)
        connection.sock = left
        state = {'origin_eos': threading.Event(), 'client_prefix': threading.Event()}
        state['origin_eos'].set()
        try:
            with patch.object(sdk.http.client, 'HTTPConnection', return_value=connection):
                return sdk.client(1, 'parser-control', state)
        finally:
            connection.close()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])

    def test_actual_http_parser_accepts_complete_content_length(self):
        payload = sdk.PREFIX + sdk.TAIL
        wire = b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(payload)).encode() + b'\r\nConnection: close\r\n\r\n' + payload
        self.assertTrue(self.actual_parser(wire)['framing_complete'])

    def test_actual_http_parser_accepts_complete_chunked_message(self):
        wire = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n'
        for chunk in (sdk.PREFIX, sdk.TAIL):
            wire += f'{len(chunk):x}\r\n'.encode() + chunk + b'\r\n'
        wire += b'0\r\n\r\n'
        self.assertTrue(self.actual_parser(wire)['framing_complete'])

    def test_actual_http_parser_rejects_declared_body_truncation(self):
        payload = sdk.PREFIX + sdk.TAIL
        wire = b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(payload) + 1).encode() + b'\r\nConnection: close\r\n\r\n' + payload
        self.assertFalse(self.actual_parser(wire)['framing_complete'])


if os.environ.get('ON_DEMAND_TESTS') != '1':
    def load_tests(loader, tests, pattern):
        return unittest.TestSuite()


if __name__ == '__main__':
    unittest.main()
