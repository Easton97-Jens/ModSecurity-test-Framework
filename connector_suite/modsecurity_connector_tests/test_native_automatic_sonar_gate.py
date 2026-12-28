"""Explicit specialist regressions for the public native automatic-analysis Gate."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import textwrap
import unittest

from modsecurity_connector_tests.test_ci_security_workflows import (
    NATIVE_CPP_SONAR_PROPERTIES, native_cpp_sonar_errors,
)

FIXTURE = Path(__file__).with_name('fixtures') / 'native_automatic_sonar_gate.yml'
REVISION = 'a' * 40
NODE_HARNESS = r'''
import { readFileSync } from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8'));
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const calls = [], logs = [];
let clock = 0, analysisCalls = 0, gateCalls = 0;
const fakeProcess = { env: { GITHUB_SHA: input.revision }, exitCode: 0 };
const fakeFetch = async (target, options) => {
  clock += input.requestTime || 1;
  const url = new URL(target);
  calls.push({ path: url.pathname, query: Object.fromEntries(url.searchParams), options });
  if (input.networkError) throw new TypeError('synthetic offline transport');
  const index = url.pathname.endsWith('/search') ? analysisCalls++ : gateCalls++;
  const sequence = url.pathname.endsWith('/search') ? input.analyses : input.gates;
  const chosen = sequence[Math.min(index, sequence.length - 1)];
  if (!chosen) throw new Error('unexpected API call');
  return { status: chosen.status, ok: chosen.status === 200,
    text: async () => typeof chosen.body === 'string' ? chosen.body : JSON.stringify(chosen.body) };
};
const fakeConsole = { log: value => logs.push(value), error: value => logs.push(value) };
await new AsyncFunction('fetch', 'process', 'console', 'Date', 'setTimeout', 'AbortSignal', input.code)(
  fakeFetch, fakeProcess, fakeConsole, { now: () => clock },
  (resolve, milliseconds) => { clock += milliseconds; resolve(); }, { timeout: value => ({ value }) });
console.log(JSON.stringify({ exitCode: fakeProcess.exitCode, calls, logs }));
'''


class NativeAutomaticSonarGateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = FIXTURE.read_text(encoding='utf-8')
        cls.code = textwrap.dedent(cls.workflow.split("node --input-type=module <<'JS'\n", 1)[1]
                                  .rsplit('\n          JS', 1)[0])
        cls.node = os.environ.get('NODE_TEST_EXECUTABLE') or shutil.which('node')
        if not cls.node:
            raise RuntimeError('Node is required for the selected Gate regressions')
        cls.properties = ''.join(f'{key}={value}\n' for key, value in NATIVE_CPP_SONAR_PROPERTIES.items())

    def test_closed_automatic_contract_is_accepted(self):
        self.assertEqual(native_cpp_sonar_errors(self.workflow, self.properties), [])

    def test_closed_automatic_contract_rejects_mutations(self):
        mutations = {
            'master': ("if: github.ref == 'refs/heads/master'", 'if: true'),
            'trigger': ('  workflow_dispatch:', '  pull_request:'),
            'write': ('contents: read', 'contents: write'),
            'persist': ('persist-credentials: false', 'persist-credentials: true'),
            'checkout': ('ref: ${{ github.sha }}', 'ref: master'),
            'head': ('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', 'true'),
            'revision': ('item.revision === revision', 'true'),
            'analysis-id': ('{ analysisId: analysis.key }', '{ projectKey: project }'),
            'gate': ("gate.status !== 'OK'", 'false'),
            'endpoint': ('https://sonarcloud.io', 'https://other.invalid'),
            'deadline': ('Date.now() + 600000', 'Date.now() + 1'),
            'token': ('permissions: {}', 'env:\n  SONAR_TOKEN: fake\npermissions: {}'),
        }
        for label, (old, new) in mutations.items():
            with self.subTest(case=label):
                self.assertIn(old, self.workflow)
                self.assertTrue(native_cpp_sonar_errors(self.workflow.replace(old, new, 1), self.properties))

    def test_gate_behavior(self):
        def response(body, status=200):
            return {'status': status, 'body': body}
        exact = {'key': 'exact-analysis', 'revision': REVISION}
        other = {'key': 'foreign-analysis', 'revision': 'b' * 40}
        ok = {'projectStatus': {'status': 'OK', 'conditions': [{'status': 'OK', 'metricKey': 'rating'}]}}
        cases = {
            'exact-green': ([response({'analyses': [other, exact]})], [response(ok)], 0, {}),
            'analysis-delayed': ([response({'analyses': [other]}), response({'analyses': [exact]})], [response(ok)], 0, {}),
            'foreign-only': ([response({'analyses': [other]})], [], 1, {}),
            'red-gate': ([response({'analyses': [exact]})], [response({'projectStatus': {'status': 'ERROR', 'conditions': [{'status': 'ERROR'}]}})], 1, {}),
            'red-condition': ([response({'analyses': [exact]})], [response({'projectStatus': {'status': 'OK', 'conditions': [{'status': 'ERROR'}]}})], 1, {}),
            'empty-gate': ([response({'analyses': [exact]})], [response({'projectStatus': {'status': 'OK', 'conditions': []}})], 1, {}),
            'gate-schema': ([response({'analyses': [exact]})], [response({})], 1, {}),
            'analysis-schema': ([response({})], [], 1, {}),
            'invalid-json': ([response('{invalid')], [], 1, {}),
            'forbidden': ([response({}, 403)], [], 1, {}),
            'transient-analysis': ([response({}, 503), response({'analyses': [exact]})], [response(ok)], 0, {}),
            'transient-gate': ([response({'analyses': [exact]})], [response({}, 429), response(ok)], 0, {}),
            'permanent-server-error': ([response({}, 503)], [], 1, {}),
            'network-timeout': ([], [], 1, {'networkError': True}),
            'late-analysis': ([response({'analyses': [exact]})], [response(ok)], 1, {'requestTime': 600001}),
            'invalid-revision': ([], [], 1, {'revision': 'master'}),
            'invalid-analysis-id': ([response({'analyses': [{'key': '../wrong', 'revision': REVISION}]})], [], 1, {}),
        }
        for label, (analyses, gates, expected, extra) in cases.items():
            with self.subTest(case=label):
                payload = dict(code=self.code, revision=REVISION, analyses=analyses, gates=gates)
                payload.update(extra)
                result = subprocess.run([self.node, '--input-type=module', '-e', NODE_HARNESS],
                                        input=json.dumps(payload), text=True, capture_output=True, timeout=15, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                observed = json.loads(result.stdout)
                self.assertEqual(observed['exitCode'], expected, label)
                for call in observed['calls']:
                    self.assertEqual(call['options']['redirect'], 'error')
                    self.assertNotIn('Authorization', call['options']['headers'])
                    if call['path'].endswith('/search'):
                        self.assertEqual(call['query'], {'project': 'Easton97-Jens_ModSecurity-native-c-cpp', 'branch': 'master', 'ps': '100'})
                    else:
                        self.assertEqual(call['query'], {'analysisId': 'exact-analysis'})


# Keep explicit specialist regressions outside automatic default discovery.
if os.environ.get('ON_DEMAND_TESTS') != '1':
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == '__main__':
    unittest.main()
