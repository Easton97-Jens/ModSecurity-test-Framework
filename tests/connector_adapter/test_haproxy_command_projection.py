"""Real sealed HAProxy fixture staging must emit native commands and exact ledgers."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from connector_suite.adapters.haproxy.harness import i12_batch as batch
from connector_suite.adapters.haproxy.harness import i12_native_cases as cases
from connector_suite.adapters.haproxy.harness import i12_native_sequences as sequences
from modsecurity_connector_ci.runtime.lifecycle.i12.capture_sources import Registry
from modsecurity_test_framework.connector_context import connector_root


FRAMEWORK = Path(__file__).resolve().parents[2]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class HaproxyCommandProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix='haproxy-command-projection-', dir=os.environ['TMPDIR'])
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.capture = self.root / 'capture'
        self.capture.mkdir()
        registry = Registry(FRAMEWORK / 'connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12',
                            connector_root())
        for name, expected in cases.CAPTURE_HASHES.items():
            self.assertEqual(registry.manifest['profiles']['haproxy-direct']['capture_files']
                             ['fixtures/direct-v8/' + name]['sha256'], expected)
            data = registry.content(expected)
            self.assertEqual(sha(data), expected)
            (self.capture / name).write_bytes(data)

    def allow_case(self):
        return {**cases.cases()['response-single-chunk'],
                'original_id': sequences.PREFIX + 'allow',
                'original_requirement_binding': {'original_id': sequences.PREFIX + 'allow'}}

    def assert_native_python(self, path):
        tree = ast.parse(path.read_bytes(), filename=str(path))
        removed = [node for node in ast.walk(tree) if isinstance(node, ast.List)
                   and node.elts and isinstance(node.elts[0], ast.Constant)
                   and node.elts[0].value == 'rtk']
        self.assertEqual(removed, [], str(path))

    def assert_ledger(self, directory):
        ledger_path = directory.with_name(directory.name + '-ledger.json')
        ledger = json.loads(ledger_path.read_text())
        self.assertEqual(ledger['files'], {p.name: sha(p.read_bytes()) for p in directory.iterdir()})
        self.assertEqual(ledger['symlinks'], {})
        for path in directory.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(directory.stat().st_mode & 0o777, 0o555)

    def materialized_base(self):
        base = self.root / 'base'
        cases.materialize(self.capture, base, 'allow', self.allow_case())
        return base

    def plans(self):
        path = self.root / 'plans.json'
        path.write_text(json.dumps({'plans': [
            {'run_scoped_case_id': sequences.PREFIX + name} for name in sequences.CASE_NAMES]}))
        return path

    def raw_batch_case(self):
        (self.capture / 'case-contract.json').write_text(
            json.dumps({'original_id': sequences.PREFIX + 'allow'}))
        for path in self.capture.iterdir():
            path.chmod(0o444)
        return {'source': str(self.capture), 'route': 'native',
                'original_id': sequences.PREFIX + 'allow',
                'files': {p.name: sha(p.read_bytes()) for p in self.capture.iterdir()}}

    def test_native_materializer_records_authenticated_original_and_executed_hashes(self):
        base = self.materialized_base()
        self.assert_native_python(base / 'launch.py')
        self.assert_ledger(base)
        contract = json.loads((base / 'case-contract.json').read_text())
        self.assertEqual(contract['capture_input_hashes'], cases.CAPTURE_HASHES)
        self.assertIsNone(contract['full_lifecycle_pass'])
        for name, proof in contract['direct_command_projection']['files'].items():
            self.assertEqual(proof['authenticated_original_sha256'], cases.CAPTURE_HASHES[name])
            self.assertEqual(proof['projection_input_sha256'], proof['original_sha256'])
            self.assertEqual(proof['derived_sha256'], sha((base / name).read_bytes()))
        self.assertEqual(sha((self.capture / 'launch.py').read_bytes()), cases.CAPTURE_HASHES['launch.py'])

    def test_native_materializer_rejects_changed_original_before_output(self):
        (self.capture / 'launch.py').write_bytes((self.capture / 'launch.py').read_bytes() + b'\n# changed\n')
        with self.assertRaisesRegex(ValueError, 'immutable capture hash differs'):
            cases.materialize(self.capture, self.root / 'rejected', 'allow', self.allow_case())
        self.assertFalse((self.root / 'rejected').exists())

    def test_sequence_materializer_projects_final_sources_and_preserves_base(self):
        base = self.materialized_base()
        before = {p.name: sha(p.read_bytes()) for p in base.iterdir()}
        output = self.root / 'sequences'; output.mkdir()
        records = sequences.prepare(base, self.plans(), output)
        self.assertEqual(len(records), 2)
        for record in records:
            directory = Path(record['fixture'])
            self.assert_native_python(directory / 'launch.py')
            self.assert_ledger(directory)
            contract = json.loads((directory / 'case-contract.json').read_text())
            proof = contract['direct_command_projection']['files']['launch.py']
            self.assertEqual(proof['authenticated_original_sha256'], before['launch.py'])
            self.assertEqual(proof['derived_sha256'], sha((directory / 'launch.py').read_bytes()))
            self.assertEqual(record['host_runs'], 0)
            standalone = subprocess.run([sys.executable, '-I', str(directory / 'client.py'), '--help'],
                env={'PATH': os.defpath}, capture_output=True, timeout=5)
            self.assertEqual(standalone.returncode, 0, standalone.stderr)
        self.assertEqual(before, {p.name: sha(p.read_bytes()) for p in base.iterdir()})

    def test_sequence_materializer_rejects_changed_sealed_base(self):
        base = self.materialized_base()
        (base / 'launch.py').chmod(0o600)
        (base / 'launch.py').write_bytes((base / 'launch.py').read_bytes() + b'\n# changed\n')
        output = self.root / 'sequences'; output.mkdir()
        with self.assertRaisesRegex(ValueError, 'sealed base capture differs'):
            sequences.prepare(base, self.plans(), output)
        self.assertEqual(list(output.iterdir()), [])

    def test_batch_materializer_projects_after_relocation_and_binds_final_bytes(self):
        case = self.raw_batch_case()
        output = self.root / 'batch'; output.mkdir()
        prepared = batch.prepare({'cases': [case]}, output)
        batch.seal(output, prepared['ledger_sha256'])
        queue = batch.load_queue(output / 'queue.json', prepared['queue_sha256'])
        entry = queue['cases'][0]
        target = output / 'c00'
        self.assert_native_python(target / 'launch.py')
        proof = entry['direct_command_projection']['files']['launch.py']
        self.assertEqual(proof['authenticated_original_sha256'], case['files']['launch.py'])
        self.assertEqual(proof['projection_input_sha256'], proof['original_sha256'])
        self.assertEqual(proof['derived_sha256'], sha((target / 'launch.py').read_bytes()))
        self.assertIn(b'/task/c00', (target / 'launch.py').read_bytes())
        self.assertEqual(entry['source_files'], case['files'])
        self.assertEqual(entry['fixture_files'], batch.inventory(target))
        self.assertIsNone(entry['full_lifecycle_pass'])

    def test_batch_materializer_refuses_forged_bound_hash_before_output(self):
        case = self.raw_batch_case()
        case['files']['launch.py'] = '0' * 64
        output = self.root / 'batch'; output.mkdir()
        with self.assertRaisesRegex(ValueError, 'source fixture inventory mismatch'):
            batch.prepare_member(case, output, 'c00')
        self.assertEqual(list(output.iterdir()), [])

    def test_batch_materializer_refuses_changed_bound_capture(self):
        case = self.raw_batch_case()
        (self.capture / 'launch.py').chmod(0o600)
        (self.capture / 'launch.py').write_bytes((self.capture / 'launch.py').read_bytes() + b'\n# changed\n')
        (self.capture / 'launch.py').chmod(0o444)
        output = self.root / 'batch'; output.mkdir()
        with self.assertRaisesRegex(ValueError, 'source fixture inventory mismatch'):
            batch.prepare_member(case, output, 'c00')
        self.assertEqual(list(output.iterdir()), [])


def load_tests(loader, standard_tests, pattern):
    return standard_tests if os.environ.get('ON_DEMAND_TESTS') == '1' else unittest.TestSuite()


if __name__ == '__main__':
    unittest.main()
