"""Exercise the exact-head action's clean-environment source-profile handoff."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml

from modsecurity_test_framework.connector_context import test_root
from modsecurity_connector_ci.lib.active_test_inventory import _read_inventory_authorized


class NginxSourceProfileHandoffTest(unittest.TestCase):
    def test_clean_runtime_handoff_preserves_profile_and_cli_argument(self):
        action = test_root() / '.github/actions/connector-ci/test-nginx-exact-head/nginx-exact-head/action.yml'
        steps = yaml.safe_load(action.read_text(encoding='utf-8'))['runs']['steps']
        runtime = next(step['run'] for step in steps
                       if step.get('name') == 'Run isolated modsecurity_use_error_log on/off cells')
        for selected in ('native-cpp', 'default', None):
            with self.subTest(profile=selected), tempfile.TemporaryDirectory(
                    prefix='nginx-profile-handoff-', dir=os.environ.get('TMP_ROOT')) as temporary:
                root = Path(temporary)
                frame = root / 'modules/ModSecurity-test-Framework'
                package = frame / 'connector_suite/modsecurity_test_framework'
                package.mkdir(parents=True)
                (package / '__init__.py').write_text('', encoding='utf-8')
                (package / 'connector.py').write_text(
                    "import json, os, sys\n"
                    "print(json.dumps({'profile': os.environ.get('CONNECTOR_TEST_SOURCE_PROFILE'), "
                    "'arguments': sys.argv[1:], 'output': os.environ.get('CONNECTOR_TEST_OUTPUT_ROOT'), "
                    "'tmp': os.environ.get('TMP_ROOT'), "
                    "'unrelated': 'UNRELATED_HANDOFF_VALUE' in os.environ}))\n",
                    encoding='utf-8')
                wrapper = frame / 'connector_suite/modsecurity_connector_ci/provisioning/cache/with-runtime-components.sh'
                wrapper.parent.mkdir(parents=True)
                wrapper.write_text('#!/bin/sh\nexec "$@"\n', encoding='utf-8')
                run_root = root / 'run'
                temporary_root = run_root / 'tmp'
                temporary_root.mkdir(parents=True, mode=0o700)
                native_fixture = root / 'native-fixture'
                native_fixture.mkdir(mode=0o700)
                environment = os.environ.copy()
                for name in set(re.findall(r'\$\{?([A-Z][A-Z_0-9]*)', runtime)):
                    environment[name] = 'synthetic-unused'
                environment.update(GITHUB_WORKSPACE=str(root), RUN_ROOT=str(run_root),
                                   TMP_ROOT=str(temporary_root), VERIFIED_RUN_ROOT=str(run_root),
                                   NATIVE_FIXTURE_ROOT=str(native_fixture),
                                   EXPECTED_PARENT_SHA='a' * 40,
                                   UNRELATED_HANDOFF_VALUE='synthetic-parent-value')
                if selected is None:
                    environment.pop('CONNECTOR_TEST_SOURCE_PROFILE', None)
                else:
                    environment['CONNECTOR_TEST_SOURCE_PROFILE'] = selected
                result = subprocess.run(['/bin/sh', '-eu', '-s'], input=runtime, text=True,
                                        capture_output=True, env=environment, timeout=20, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                observed = json.loads(result.stdout)
                expected = selected or 'default'
                self.assertEqual(observed['profile'], expected)
                arguments = observed['arguments']
                self.assertEqual(arguments.count('--source-profile'), 1)
                self.assertEqual(arguments[arguments.index('--source-profile') + 1], expected)
                self.assertEqual(arguments[arguments.index('--group') + 1], 'nginx-hosted')
                self.assertEqual(arguments[arguments.index('--connector-revision') + 1], 'a' * 40)
                self.assertEqual(arguments[arguments.index('--output-root') + 1], str(native_fixture))
                self.assertEqual(observed['output'], str(native_fixture))
                self.assertEqual(observed['tmp'], str(temporary_root))
                self.assertFalse(native_fixture.is_relative_to(run_root))
                inventory = native_fixture / 'reader-probe.json'
                inventory.write_bytes(b'{"probe":"private-inventory-readback"}\n')
                inventory.chmod(0o600)
                self.assertEqual(_read_inventory_authorized(
                    inventory, native_fixture, owners=frozenset({os.geteuid()})),
                    b'{"probe":"private-inventory-readback"}\n')
                self.assertFalse(observed['unrelated'])


if os.environ.get('ON_DEMAND_TESTS') != '1':
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == '__main__':
    unittest.main()
