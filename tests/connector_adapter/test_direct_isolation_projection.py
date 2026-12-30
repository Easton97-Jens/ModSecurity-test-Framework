"""Direct execution preserves the authenticated isolation and admission checks."""
from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
OBJECTS = ROOT / 'connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/objects/text'
CONTROLLER_SHA = '76d5319b726a8fdba12b01ccc946aac80e8442f72ad4e262ff314f3f1db838b8'
ADMISSION_SHA = '99d9206e12afcc7bea684da1a6d6fc08a32be282984d81300476312c875f230f'
MODULE = 'modsecurity_test_framework.isolation_projection'


def archived_source(identity):
    paths = list(OBJECTS.glob(identity + '-*.lines.json'))
    if len(paths) != 1:
        raise AssertionError('expected one authenticated archived source')
    rows = json.loads(paths[0].read_text())
    if not isinstance(rows, list) or not all(isinstance(row, str) for row in rows):
        raise AssertionError('invalid inert source object')
    source = ''.join(rows).encode()
    if hashlib.sha256(source).hexdigest() != identity:
        raise AssertionError('archived source identity differs')
    return source


def function(source, name):
    tree = ast.parse(source)
    return next(node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == name)


class DirectIsolationProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_controller = archived_source(CONTROLLER_SHA)
        cls.original_admission = archived_source(ADMISSION_SHA)

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec(MODULE),
                             'authenticated direct isolation projection is not implemented')
        self.module = importlib.import_module(MODULE)

    def derive(self):
        return self.module.derive_isolation_sources(
            self.original_controller, self.original_admission)

    def test_derivation_is_deterministic_and_preserves_original_identities(self):
        controller, admission, receipt = self.derive()
        self.assertEqual((controller, admission, receipt), self.derive())
        self.assertEqual(CONTROLLER_SHA, receipt['controller_original_sha256'])
        self.assertEqual(ADMISSION_SHA, receipt['admission_original_sha256'])
        self.assertEqual(hashlib.sha256(controller).hexdigest(), receipt['controller_derived_sha256'])
        self.assertEqual(hashlib.sha256(admission).hexdigest(), receipt['admission_derived_sha256'])
        self.assertFalse(receipt['runtime_qualified'])
        self.assertEqual(self.original_controller, archived_source(CONTROLLER_SHA))
        self.assertEqual(self.original_admission, archived_source(ADMISSION_SHA))
        self.assertNotIn(b'rtk', controller.lower())
        self.assertNotIn(b'rtk', admission.lower())

    def test_unknown_or_modified_controller_or_admission_is_refused(self):
        for controller, admission in (
            (self.original_controller + b'\n', self.original_admission),
            (self.original_controller, self.original_admission + b'\n'),
            (b'', self.original_admission),
            (self.original_controller, b''),
            (self.original_controller.decode(), self.original_admission),
            (self.original_controller, self.original_admission.decode()),
            (b'x' * (2 * 1024 * 1024 + 1), self.original_admission),
        ):
            with self.subTest(types=(type(controller), type(admission))), self.assertRaises(ValueError):
                self.module.derive_isolation_sources(controller, admission)

    def test_input_admission_and_source_ownership_checks_are_byte_identical(self):
        controller, _admission, _receipt = self.derive()
        for name in ('digest', 'trusted', 'sealed', 'read_spec', 'namespace_processes',
                     'regular_bytes', 'matching_init'):
            with self.subTest(function=name):
                original = ast.get_source_segment(self.original_controller.decode(),
                                                  function(self.original_controller, name))
                derived = ast.get_source_segment(controller.decode(), function(controller, name))
                self.assertEqual(original, derived)

    def test_post_drop_admission_guards_are_byte_identical_before_final_exec(self):
        _controller, admission, _receipt = self.derive()
        original_prefix = self.original_admission.rsplit(b'os.execv(', 1)[0]
        derived_prefix = admission.rsplit(b'os.execv(', 1)[0]
        self.assertEqual(original_prefix, derived_prefix)

    def test_native_command_runner_preserves_literal_args_environment_and_failure(self):
        controller, _admission, _receipt = self.derive()
        node = function(controller, 'run')
        namespace = {'subprocess': subprocess, 'ROOT': Path(os.environ['TMPDIR'])}
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<direct-run>', 'exec'), namespace)
        code = ('import json,os,sys; print(json.dumps({"args":sys.argv[1:],'
                '"env":sorted(os.environ)})); sys.exit(int(sys.argv[1]))')
        result = namespace['run']([sys.executable, '-I', '-c', code, '0', 'literal $() ;'],
                                  text=True, capture_output=True)
        observed = json.loads(result.stdout)
        self.assertEqual(['0', 'literal $() ;'], observed['args'])
        self.assertEqual(['HOME', 'LC_CTYPE', 'PATH', 'XDG_DATA_HOME'], observed['env'])
        with self.assertRaises(subprocess.CalledProcessError) as failure:
            namespace['run']([sys.executable, '-I', '-c', 'raise SystemExit(7)'],
                             capture_output=True)
        self.assertEqual(7, failure.exception.returncode)

    def test_namespace_argv_preserves_every_original_isolation_flag(self):
        controller, _admission, _receipt = self.derive()
        def argv(source):
            owner = function(source, 'controller')
            return next(node.value for node in ast.walk(owner)
                        if isinstance(node, ast.Assign) and isinstance(node.value, ast.List)
                        and any(isinstance(target, ast.Name) and target.id == 'args'
                                for target in node.targets))
        original = argv(self.original_controller)
        expected = ast.List(elts=original.elts[2:], ctx=ast.Load())
        self.assertEqual(ast.dump(expected), ast.dump(argv(controller)))

    def test_capability_drop_and_final_bootstrap_exec_are_unchanged(self):
        controller, _admission, _receipt = self.derive()
        def drop_statements(source):
            owner = function(source, 'bootstrap')
            selected = []
            for node in owner.body:
                if isinstance(node, ast.If) and any(
                    isinstance(item, ast.Name) and item.id == 'identity'
                    for item in ast.walk(node)):
                    selected.append(node)
                elif isinstance(node, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id == 'args' for target in node.targets):
                    selected.append(node)
                elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and (
                    isinstance(node.value.func, ast.Attribute) and node.value.func.attr == 'execve'):
                    selected.append(node)
            return ast.dump(ast.Module(body=selected, type_ignores=[]))
        self.assertEqual(drop_statements(self.original_controller), drop_statements(controller))

    def test_admission_exec_preserves_exact_approved_candidate_argv(self):
        _controller, admission, _receipt = self.derive()
        last = ast.parse(admission).body[-1]
        approved = ['/usr/bin/python3', '-I', '/mnt/fixtures/probe.py', 'literal $() ;']
        process = mock.Mock()
        namespace = {'os': process, 'sys': SimpleNamespace(argv=['admission.py', '17', *approved])}
        exec(compile(ast.Module(body=[last], type_ignores=[]), '<admission-exec>', 'exec'), namespace)
        process.execv.assert_called_once_with(approved[0], approved)


if __name__ == '__main__':
    unittest.main()
