"""Physical source/admission guards; synthetic registration, no namespace launch."""
from __future__ import annotations

import copy
import ast
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from modsecurity_connector_ci.runtime.lifecycle.i12.envoy import host_scenarios, run_host


class DirectIsolationIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ['TMPDIR'])
        self.addCleanup(temporary.cleanup)
        self.run = Path(temporary.name)
        (self.run / 'isolation').mkdir(mode=0o700)
        self.registration = self.run / '.codex-storage-budget.json'
        self.registration.write_text(json.dumps({'status': 'registered', 'run_root': str(self.run)}))
        controller, admission, proof = host_scenarios.expected_direct_isolation(self.run)
        self.controller = self.run / 'isolation/private-runtime-v5.py'
        self.admission = self.run / 'isolation/candidate-admission-v5.py'
        self.controller.write_bytes(controller)
        self.admission.write_bytes(admission)
        self.controller.chmod(0o444)
        self.admission.chmod(0o444)
        controller_sha = hashlib.sha256(controller).hexdigest()
        admission_sha = hashlib.sha256(admission).hexdigest()
        self.matrix = {'controller_original_sha256': host_scenarios.OLD_CONTROLLER_SHA,
            'controller_sha256': controller_sha, 'admission_sha256': admission_sha,
            'isolation_projection': {**proof, 'controller_final_sha256': controller_sha,
                'admission_final_sha256': admission_sha, 'relocated_run_root': str(self.run)}}

    def test_exact_independently_derived_pair_is_accepted_without_launch(self):
        run_host.verify_direct_isolation(self.controller, self.matrix)
        self.assertNotIn(b'rtk', self.controller.read_bytes().lower())
        self.assertNotIn(b'rtk', self.admission.read_bytes().lower())

    def test_owned_run_path_with_apostrophe_remains_literal_path_data(self):
        run = self.run / "owner's run"
        controller, _admission, _proof = host_scenarios.expected_direct_isolation(run)
        tree = ast.parse(controller)
        assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == 'RUN'
                               for target in node.targets)]
        self.assertEqual(len(assignments), 1)
        self.assertEqual(ast.literal_eval(assignments[0].value.args[0]), str(run))

    def test_forged_controller_and_matching_matrix_hash_cannot_replace_trusted_source(self):
        self.controller.chmod(0o600)
        self.controller.write_bytes(b'raise SystemExit(0)\n')
        self.controller.chmod(0o444)
        forged = copy.deepcopy(self.matrix)
        forged['controller_sha256'] = hashlib.sha256(self.controller.read_bytes()).hexdigest()
        forged['isolation_projection']['controller_final_sha256'] = forged['controller_sha256']
        with self.assertRaisesRegex(ValueError, 'trusted derivation'):
            run_host.verify_direct_isolation(self.controller, forged)

    def test_forged_admission_and_matching_matrix_hash_cannot_replace_trusted_source(self):
        self.admission.chmod(0o600)
        self.admission.write_bytes(b'raise SystemExit(0)\n')
        self.admission.chmod(0o444)
        forged = copy.deepcopy(self.matrix)
        forged['admission_sha256'] = hashlib.sha256(self.admission.read_bytes()).hexdigest()
        forged['isolation_projection']['admission_final_sha256'] = forged['admission_sha256']
        with self.assertRaisesRegex(ValueError, 'trusted derivation'):
            run_host.verify_direct_isolation(self.controller, forged)

    def test_missing_or_changed_projection_claim_cannot_supply_authority(self):
        for field in ('format', 'controller_original_sha256', 'admission_original_sha256',
                      'controller_derived_sha256', 'controller_final_sha256', 'admission_final_sha256'):
            forged = copy.deepcopy(self.matrix)
            forged['isolation_projection'].pop(field)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'traceability'):
                run_host.verify_direct_isolation(self.controller, forged)

    def test_changed_registration_or_writable_source_is_rejected(self):
        self.registration.write_text(json.dumps({'status': 'registered', 'run_root': str(self.run / 'foreign')}))
        with self.assertRaisesRegex(ValueError, 'registration differs'):
            run_host.verify_direct_isolation(self.controller, self.matrix)
        self.registration.write_text(json.dumps({'status': 'registered', 'run_root': str(self.run)}))
        self.admission.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'owned and read-only'):
            run_host.verify_direct_isolation(self.controller, self.matrix)


if __name__ == '__main__':
    unittest.main()
