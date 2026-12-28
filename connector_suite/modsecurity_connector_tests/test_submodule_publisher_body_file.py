"""Offline checks for the released native publisher body-file correction.

Only the selected checked-in shell is executed. GitHub observations and edit
results are synthetic; no credentials, network or real publication are used.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml

from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_connector_tests.test_ci_security_workflows import (
    SUBMODULE_PUBLISHER_NORMALIZED_SHA256,
    NATIVE_CPP_SUBMODULE_PUBLISHER_NORMALIZED_SHA256,
    NATIVE_CPP_SUBMODULE_PUBLISHER_BODY_FILE_NORMALIZED_SHA256,
    admitted_submodule_publisher_digests, job_blocks, normalize_locked_action_pins,
)
from modsecurity_test_framework.workflow_sources import read_connector_workflow

STUB = r'''#!/usr/bin/python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ['api']:
    query = args[args.index('--jq') + 1]
    values = {'.state': 'open', '.base.ref': 'master', '.head.ref': 'chore/update-submodules',
              '.head.sha': 'b' * 40, '.draft': 'true', '.title': 'chore: update submodules',
              '.user.login': 'example-updater[bot]', '.base.repo.full_name': 'example/native',
              '.head.repo.full_name': 'example/native', '.body // ""': os.environ['OLD_BODY']}
    values.update(json.loads(os.environ['OVERRIDES']))
    if 'auto_merge' in query:
        print('null')
    elif query in values:
        print(values[query])
    else:
        raise SystemExit('UNEXPECTED_SYNTHETIC_API_QUERY')
elif args[:2] == ['pr', 'edit']:
    filename = args[args.index('--body-file') + 1]
    try:
        body = Path(filename).read_text()
    except OSError as error:
        print('BODY_FILE_READ_FAILED ' + type(error).__name__, file=sys.stderr)
        raise SystemExit(2)
    Path(os.environ['EDIT_RECORD']).write_text(json.dumps({'file': filename, 'body': body}))
else:
    raise SystemExit('UNEXPECTED_SYNTHETIC_GH_COMMAND')
'''


def selected_shell(path):
    workflow = yaml.safe_load(path.read_text())
    steps = workflow['jobs']['create-submodule-update-pr']['steps']
    script = next(step['run'] for step in steps
                  if 'require_only_allowed_update_paths() {' in step.get('run', ''))
    functions = []
    for name in ('verify_open_pr_identity', 'verify_open_draft_pr'):
        found = re.search(r'(?ms)^' + name + r'\(\) \{\n.*?^\}', script)
        if not found:
            raise SystemExit('Canonical identity function missing')
        functions.append(found.group())
    start = re.search(r'(?m)^pr_body(?:_file)?="\$RUNNER_TEMP/submodule-update-pr-body.md"$', script)
    if not start:
        raise SystemExit('Canonical body-file construction missing')
    finish = script.index('\nEOF\n', start.start()) + len('\nEOF\n')
    branch = re.search(r'(?ms)^case "\$BRANCH_STATE" in\n  B\)\n(.*?)^    ;;\n', script[finish:])
    if not branch:
        raise SystemExit('Canonical existing-PR edit branch missing')
    return 'set -euo pipefail\numask 077\n' + '\n'.join(functions) + '\n' + script[start.start():finish] + branch[1]


def exercise(path, label, expected_success, temporary_root):
    shell = selected_shell(path)
    cases = [('short-body', {}, False), ('long-body', {}, True),
             ('foreign-head', {'.head.sha': 'd' * 40}, False),
             ('non-draft', {'.draft': 'false'}, False),
             ('foreign-repository', {'.head.repo.full_name': 'other/native'}, False),
             ('missing-marker', {'.body // ""': 'synthetic ordinary text'}, False)]
    results = []
    for name, overrides, long_body in cases:
        with tempfile.TemporaryDirectory(prefix='publisher-body-', dir=temporary_root) as directory:
            root = Path(directory)
            tools = root / 'bin'
            tools.mkdir()
            gh = tools / 'gh'
            gh.write_text(STUB)
            gh.chmod(0o700)
            marker = '<!-- connector-submodule-updater -->'
            old_body = marker + '\n\n' + ('synthetic old text ' * (30 if long_body else 1))
            record = root / 'edit.json'
            environment = dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin',
                               RUNNER_TEMP=str(root), PR_MARKER=marker, DEFAULT_BRANCH='master',
                               UPDATE_BRANCH='chore/update-submodules', PR_TITLE='chore: update submodules',
                               GITHUB_REPOSITORY='example/native', EXPECTED_PR_AUTHOR='example-updater[bot]',
                               OPEN_PR_NUMBER='7', NEW_COMMIT='b' * 40,
                               MASTER_OLD_SHA='a' * 40, CANDIDATE_SHA='c' * 40,
                               OLD_BODY=old_body, OVERRIDES=json.dumps(overrides), EDIT_RECORD=str(record))
            completed = subprocess.run(['/bin/bash', '-s'], input=shell, text=True, env=environment,
                                       capture_output=True, timeout=15, check=False)
            allowed = not overrides
            if expected_success and allowed:
                assert completed.returncode == 0, (label, name, completed.stderr)
                edited = json.loads(record.read_text())
                assert edited['file'] == str(root / 'submodule-update-pr-body.md')
                assert '- Proposed Framework gitlink: ' + 'c' * 40 in edited['body']
                assert old_body not in edited['body']
            else:
                assert completed.returncode != 0, (label, name)
                assert not record.exists(), (label, name, 'unexpected edit')
                if allowed:
                    assert 'BODY_FILE_READ_FAILED' in completed.stderr, completed.stderr
            results.append({'workflow': label, 'case': name, 'exit': completed.returncode,
                            'edit_recorded': record.exists(), 'expectation_met': True})
    return results



def reviewed_variants():
    source = read_connector_workflow(source_path(
        '.github/workflows/update-submodules.yml', root=connector_root()))
    replacements = (
        ('pr_body="$RUNNER_TEMP/submodule-update-pr-body.md"',
         'pr_body_file="$RUNNER_TEMP/submodule-update-pr-body.md"'),
        ('cat > "$pr_body" <<EOF', 'cat > "$pr_body_file" <<EOF'),
        ('--body-file "$pr_body"', '--body-file "$pr_body_file"'),
    )
    legacy = source
    for (old, new), expected in zip(replacements, (1, 1, 2), strict=True):
        if new in legacy:
            if legacy.count(new) != expected or old in legacy:
                raise AssertionError('Partial or unreviewed publisher body-file form')
            legacy = legacy.replace(new, old)
        elif legacy.count(old) != expected:
            raise AssertionError('Missing canonical publisher body-file form')
    fixed = legacy
    for old, new in replacements:
        fixed = fixed.replace(old, new)
    return legacy, fixed


class SubmodulePublisherBodyFileTest(unittest.TestCase):
    def test_existing_pr_edit_reads_generated_body_and_retains_identity_guards(self):
        legacy, fixed = reviewed_variants()
        with tempfile.TemporaryDirectory(prefix='publisher-handoff-', dir=os.environ.get('TMP_ROOT')) as raw:
            root = Path(raw)
            legacy_path, fixed_path = root / 'legacy.yml', root / 'fixed.yml'
            legacy_path.write_text(legacy, encoding='utf-8')
            fixed_path.write_text(fixed, encoding='utf-8')
            observations = exercise(legacy_path, 'legacy', False, root)
            observations += exercise(fixed_path, 'released-candidate', True, root)
            self.assertEqual(len(observations), 12)
            self.assertTrue(all(result['expectation_met'] for result in observations))

    def test_closed_publisher_contract_admits_both_reviewed_forms_only(self):
        legacy, fixed = reviewed_variants()
        allowed = admitted_submodule_publisher_digests()
        native = os.environ.get('CONNECTOR_TEST_SOURCE_PROFILE', 'default') == 'native-cpp'
        self.assertEqual(len(allowed), 2 if native else 1)

        def digest(workflow):
            publisher = job_blocks(workflow)['create-submodule-update-pr']
            return sha256(normalize_locked_action_pins(publisher).encode()).hexdigest()

        self.assertEqual(digest(legacy), NATIVE_CPP_SUBMODULE_PUBLISHER_NORMALIZED_SHA256
                         if native else SUBMODULE_PUBLISHER_NORMALIZED_SHA256)
        if native:
            self.assertEqual(digest(fixed), NATIVE_CPP_SUBMODULE_PUBLISHER_BODY_FILE_NORMALIZED_SHA256)
            self.assertIn(digest(fixed), allowed)
        else:
            self.assertNotIn(digest(fixed), allowed)
        self.assertIn(digest(legacy), allowed)
        publisher = job_blocks(fixed)['create-submodule-update-pr']
        for old, new in (
            ('--body-file "$pr_body_file"', '--body-file "$pr_body"'),
            ('$RUNNER_TEMP/submodule-update-pr-body.md', '$GITHUB_WORKSPACE/unreviewed.md'),
            ('verify_open_draft_pr "$OPEN_PR_NUMBER" "$NEW_COMMIT"', ':'),
            ('persist-credentials: false', 'persist-credentials: true'),
        ):
            with self.subTest(mutation=old):
                self.assertIn(old, publisher)
                mutated = fixed.replace(publisher, publisher.replace(old, new, 1), 1)
                self.assertNotIn(digest(mutated), allowed)


if os.environ.get('ON_DEMAND_TESTS') != '1':
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == '__main__':
    unittest.main()
