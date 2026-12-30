"""Direct native commands retain their exact identity and OS signal result."""
from __future__ import annotations

import importlib.util
import hashlib
import ast
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_connector_ci.lib.i12_process_observation import ProcessObservation


ROOT = Path(__file__).resolve().parents[2]
COMMAND_PATH = ROOT / "connector_suite/adapters/traefik/harness/i12_auth/acceptance_command.py"
SPEC = importlib.util.spec_from_file_location("direct_client_command", COMMAND_PATH)
COMMAND = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMMAND)


class DirectCommandExecutionTests(unittest.TestCase):
    @staticmethod
    def registry():
        from modsecurity_test_framework.connector_context import load_source
        directory = ROOT / 'connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12'
        central = load_source(directory / 'capture_sources.py')
        return central.Registry(directory, Path(os.environ['CONNECTOR_ROOT']))

    def test_exact_archived_compiler_wrappers_execute_native_compilers(self):
        from modsecurity_test_framework.command_projection import project_compiler_wrapper
        registry = self.registry()
        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as temporary:
            for name in ('cc-wrapper.sh', 'cxx-wrapper.sh'):
                entry = registry.manifest['profiles']['traefik-native']['capture_files']['drivers/' + name]
                original = registry.content(entry['sha256'])
                wrapper = Path(temporary) / name
                wrapper.write_bytes(original)
                wrapper.chmod(0o700)
                old = subprocess.run([str(wrapper), '--version'], env={'PATH': ''},
                                     capture_output=True, timeout=5)
                self.assertEqual(old.returncode, 127)
                derived, proof = project_compiler_wrapper(original, entry['sha256'])
                wrapper.write_bytes(derived)
                direct = subprocess.run([str(wrapper), '--version'], env={'PATH': ''},
                                        capture_output=True, timeout=5)
                self.assertEqual(direct.returncode, 0, direct.stderr)
                self.assertIn(b'Free Software Foundation', direct.stdout)
                self.assertEqual(proof['original_sha256'], entry['sha256'])
                self.assertEqual(proof['derived_sha256'], hashlib.sha256(wrapper.read_bytes()).hexdigest())
                with self.assertRaisesRegex(ValueError, 'original source hash'):
                    project_compiler_wrapper(original, '0' * 64)
            wrong = b'#!/bin/sh\nexec /bin/sh "$@"\n'
            with self.assertRaisesRegex(ValueError, 'unsupported compiler wrapper'):
                project_compiler_wrapper(wrong, hashlib.sha256(wrong).hexdigest())
            with self.assertRaisesRegex(ValueError, 'bounded bytes'):
                project_compiler_wrapper('text', '0' * 64)

    def test_historical_receipts_require_explicit_context_and_exact_old_prefix(self):
        from modsecurity_test_framework.command_projection import receipt_command_argv, native_argv_from_receipt
        old = {'argv': ['rtk', 'proxy', 'git', 'status']}
        self.assertEqual(receipt_command_argv({}, old, allow_legacy=True), ['git', 'status'])
        for check in (old, {'argv': ['rtk', 'bypass', 'git', 'status']}, {'argv': ['git', 'status']}):
            if check is not old:
                with self.assertRaisesRegex(ValueError, 'exact producer'):
                    receipt_command_argv({}, check, allow_legacy=True)
        with self.assertRaisesRegex(ValueError, 'removed proxy'):
            receipt_command_argv({}, old)
        with self.assertRaisesRegex(ValueError, 'removed proxy'):
            receipt_command_argv({'command_execution': 'direct'}, old, allow_legacy=True)
        self.assertEqual(receipt_command_argv({}, {'argv': ['git', 'status'], 'command_execution': 'direct'},
                                             allow_legacy=True), ['git', 'status'])
        for argv in ([], ['rtk'], ['rtk', 'other', 'git'], ['bad\x00'], None):
            with self.assertRaises(ValueError):
                native_argv_from_receipt(argv)
        with self.assertRaises(ValueError):
            native_argv_from_receipt(['git'], execution='unknown')

    def test_actual_stock_fixture_projection_relocation_and_native_identity(self):
        from modsecurity_connector_ci.runtime.lifecycle.i12.lighttpd import stock_qualification as stock
        registry = self.registry()
        # Select a real private external fixture root; keep its admission checks.
        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as temporary, \
                patch.object(stock, 'EXTERNAL', Path(temporary)):
            root = Path(temporary)
            old, fixtures = root / 'old', root / 'fixtures'
            old.mkdir(); fixtures.mkdir()
            for name in (stock.LAUNCHER_FILE, stock.CLIENT_FILE, stock.BACKEND_OBSERVER_FILE, stock.BACKEND_LAUNCHER_FILE):
                entry = registry.manifest['profiles']['lighttpd']['capture_files']['stock-empty-drivers/' + name]
                (old / name).write_bytes(registry.content(entry['sha256']))
            proof = stock.stage_original_stock_fixtures(old, fixtures)
            stock._prepare_launcher(fixtures, 'NEED-request-single-chunk',
                                    stock.fixture('NEED-request-single-chunk'), root / 'output')
            text = (fixtures / stock.LAUNCHER_FILE).read_text()
            tree = ast.parse(text)
            native_child = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'native_child')
            process = subprocess.Popen(['/bin/sleep', '30'])
            try:
                actors = {'fixture': {'process': process, 'argv': ['/bin/sleep', '30']}}
                namespace = {'actors': actors, 'Path': Path,
                             'sha': lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()}
                exec(compile(ast.Module(body=[native_child], type_ignores=[]), '<stock-native-identity>', 'exec'), namespace)
                pid, token = namespace['native_child']('fixture')
                self.assertEqual(pid, process.pid)
                self.assertTrue(token.isdecimal())
                actors['fixture']['argv'][0] = '/bin/false'
                with self.assertRaises(AssertionError):
                    namespace['native_child']('fixture')
            finally:
                process.kill(); process.wait(timeout=5)
            self.assertEqual(proof['files']['launch.py']['command_prefixes_removed'], 3)
            (old / stock.LAUNCHER_FILE).write_bytes(b'changed original')
            fresh = root / 'rejected'; fresh.mkdir()
            with self.assertRaisesRegex(ValueError, 'authenticated registry source'):
                stock.stage_original_stock_fixtures(old, fresh)
            self.assertEqual(list(fresh.iterdir()), [])

    def test_patched_host_identity_includes_exact_direct_launcher(self):
        from modsecurity_connector_ci.runtime.lifecycle.i12.lighttpd import patched_qualification as patched
        process = subprocess.Popen(['/bin/sleep', '30'])
        try:
            pid, token = patched.find_child(process.pid, '/bin/sleep')
            self.assertEqual(pid, process.pid)
            self.assertTrue(token)
            with self.assertRaisesRegex(RuntimeError, 'native child not found'):
                patched.find_child(process.pid, '/bin/false')
        finally:
            process.kill(); process.wait(timeout=5)

    def test_real_traefik_native_fixture_staging_binds_projected_drivers_and_compilers(self):
        from modsecurity_test_framework.connector_context import load_source
        owner = load_source(ROOT / 'connector_suite/adapters/traefik/harness/i12/native/prepare.py')
        registry = self.registry()
        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as temporary:
            fixtures = Path(temporary) / 'fixtures'
            proofs = owner.stage_fixtures(fixtures, registry.manifest['profiles']['traefik-native'], registry)
            self.assertEqual(proofs['driver.py']['command_prefixes_removed'], 2)
            for name in ('cc-wrapper.sh', 'cxx-wrapper.sh'):
                self.assertNotIn(b'rtk', (fixtures / name).read_bytes())
                self.assertEqual(proofs[name]['derived_sha256'], hashlib.sha256((fixtures / name).read_bytes()).hexdigest())
            ast.parse((fixtures / 'driver.py').read_text())

    def test_real_forwardauth_driver_projection_survives_exact_prepare_relocations(self):
        from modsecurity_test_framework.connector_context import load_source
        owner = load_source(ROOT / 'connector_suite/adapters/traefik/harness/i12_auth/prepare.py')
        registry = self.registry()
        profile = registry.manifest['profiles']['traefik-forwardauth']

        def source_stage(repository, output):
            source = output / 'source'
            for relative, entry in profile['capture_files'].items():
                path = source / '.i12-capture/traefik-forwardauth' / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(registry.content(entry['sha256']))
            (source / 'i12-source-application-receipt.json').write_text('{}')
            return source

        def fixture_stage(source, output, cases, repository):
            fixture = output / 'fixtures'; fixture.mkdir()
            return fixture, source / '.i12-capture/traefik-forwardauth/drivers'

        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as temporary, \
                patch.dict(os.environ, {'CODEX_TEMP_ROOT': temporary}), \
                patch.object(owner, 'stage_source', side_effect=source_stage), \
                patch.object(owner, 'stage_fixtures', side_effect=fixture_stage):
            output = Path(temporary) / 'derived'
            receipt = owner.prepare(Path(os.environ['CONNECTOR_ROOT']), output, cases=['allow', 'neighbor'])
            driver = (output / 'fixtures/driver.py').read_bytes()
            ast.parse(driver.decode())
            proof = __import__('json').loads((output / 'fixtures/direct-command-projection.json').read_text())
            self.assertEqual(proof['command_prefixes_removed'], 3)
            self.assertEqual(proof['command_slices_removed'], 1)
            self.assertEqual(proof['final_fixture_sha256'], hashlib.sha256(driver).hexdigest())
            self.assertFalse(receipt['runtime_qualified'])

    def test_real_envoy_fixture_staging_binds_direct_driver_and_compiler_copies(self):
        from modsecurity_connector_ci.runtime.lifecycle.i12.envoy import host_scenarios
        registry = self.registry()
        entries = registry.manifest['profiles']['envoy']['capture_files']

        def content(name):
            return registry.content(entries[name]['sha256']).decode()

        content.source_sha256 = {name: entry['sha256'] for name, entry in entries.items()}
        content.registry_adapter = None
        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as temporary:
            fixture = Path(temporary)
            host_scenarios.write_fixture_sources(fixture, content, 'ext-proc', {}, {})
            proof = __import__('json').loads((fixture / 'direct-command-projection.json').read_text())
            self.assertEqual(proof['files']['driver.py']['command_prefixes_removed'], 2)
            for name, row in proof['files'].items():
                self.assertEqual(row['prepared_fixture_sha256'], hashlib.sha256((fixture / name).read_bytes()).hexdigest())
            ast.parse((fixture / 'driver.py').read_text())

    def test_stock_signal_fixture_matches_the_native_os_wait_status(self):
        from modsecurity_connector_ci.runtime.lifecycle.i12.lighttpd import stock_qualification
        fixture = stock_qualification.fixture('NEED-client-exit-signal')
        waited = subprocess.run(['/bin/sh', '-c', 'kill -TERM $$'],
                                env={'PATH': '/usr/bin:/bin'}, check=False)
        self.assertEqual(waited.returncode, -signal.SIGTERM)
        self.assertEqual(fixture['expected_client_exit'], waited.returncode)

    def test_authenticated_driver_projection_records_original_and_derived_identity(self):
        from modsecurity_test_framework.command_projection import project_python_commands
        original = ("# geprüfte Kopie\ncommand = ['rtk', 'proxy', '/bin/sleep', '30']\n"
                    "actual = command[2:]\n").encode()
        digest = hashlib.sha256(original).hexdigest()
        projected, receipt = project_python_commands(original, digest)
        namespace = {}
        exec(compile(projected, '<derived-fixture>', 'exec'), namespace)
        self.assertEqual(namespace['actual'], ['/bin/sleep', '30'])
        self.assertEqual(namespace['command'], namespace['actual'])
        self.assertEqual(receipt['original_sha256'], digest)
        self.assertEqual(receipt['derived_sha256'], hashlib.sha256(projected).hexdigest())
        self.assertEqual(receipt['command_prefixes_removed'], 1)
        self.assertEqual(receipt['command_slices_removed'], 1)
        self.assertFalse(receipt['runtime_qualified'])

    def test_driver_projection_rejects_changed_original_and_unsupported_shell_command(self):
        from modsecurity_test_framework.command_projection import project_python_commands
        original = b"command = ['rtk', 'proxy', '/bin/true']\n"
        with self.assertRaisesRegex(ValueError, 'original source hash'):
            project_python_commands(original, '0' * 64)
        shell = b"subprocess.run('rtk proxy /bin/true', shell=True)\n"
        with self.assertRaisesRegex(ValueError, 'unsupported command'):
            project_python_commands(shell, hashlib.sha256(shell).hexdigest())

    def test_driver_projection_preserves_unrelated_argument_slicing(self):
        from modsecurity_test_framework.command_projection import project_python_commands
        original = (b"def wrapped():\n command = ['rtk', 'proxy', '/bin/true']\n return command[2:]\n"
                    b"def unrelated(command):\n return command[2:]\n")
        projected, _ = project_python_commands(original, hashlib.sha256(original).hexdigest())
        namespace = {}
        exec(compile(projected, '<derived-fixture>', 'exec'), namespace)
        self.assertEqual(namespace['wrapped'](), ['/bin/true'])
        self.assertEqual(namespace['unrelated'](['a', 'b', 'c']), ['c'])

    def test_driver_projection_refuses_unsupported_or_incomplete_list_and_tuple_commands(self):
        from modsecurity_test_framework.command_projection import project_python_commands
        for expression in ("['rtk']", "['rtk', 'proxy']", "['rtk', 'other', '/bin/true']",
                           "('rtk', 'bypass')", "('rtk', 'proxy', '/bin/true')",
                           "('/opt/tools/rtk', 'proxy', '/bin/true')"):
            source = ('subprocess.run(' + expression + ')\n').encode()
            with self.subTest(expression=expression), self.assertRaisesRegex(ValueError, 'unsupported command'):
                project_python_commands(source, hashlib.sha256(source).hexdigest())

    def test_driver_projection_rejects_command_reassignment(self):
        from modsecurity_test_framework.command_projection import project_python_commands
        source = (b"command=['rtk','proxy','/bin/true']\n"
                  b"command=['a','b','c']\nactual=command[2:]\n")
        with self.assertRaisesRegex(ValueError, 'ambiguous command binding'):
            project_python_commands(source, hashlib.sha256(source).hexdigest())

    def test_driver_projection_refuses_symbolic_removed_executable(self):
        from modsecurity_test_framework.command_projection import project_python_commands
        for expression in ("[RTK, 'proxy', '/bin/true']", "RTK"):
            source = ("RTK='/root/.local/bin/rtk'\nsubprocess.run(" + expression + ")\n").encode()
            with self.subTest(expression=expression), self.assertRaisesRegex(ValueError, 'unsupported command'):
                project_python_commands(source, hashlib.sha256(source).hexdigest())

    def test_driver_projection_preserves_native_source_and_refuses_unsupported_input(self):
        from modsecurity_test_framework.command_projection import project_python_commands, MAX_SOURCE_BYTES
        source = b"command = ['/bin/true']\n"
        projected, receipt = project_python_commands(source, hashlib.sha256(source).hexdigest())
        self.assertEqual(projected, source)
        self.assertEqual(receipt['command_prefixes_removed'], 0)
        for source in (b'\xff', b'def invalid(:\n'):
            with self.assertRaisesRegex(ValueError, 'valid UTF-8 Python'):
                project_python_commands(source, hashlib.sha256(source).hexdigest())
        for source in ('text', b' ' * (MAX_SOURCE_BYTES + 1)):
            with self.assertRaisesRegex(ValueError, 'bounded bytes'):
                project_python_commands(source, '0' * 64)
        source = b"command = ['rtk', 'proxy', '/bin/true']\nactual=command[1:]\n"
        with self.assertRaisesRegex(ValueError, 'unsupported command slicing'):
            project_python_commands(source, hashlib.sha256(source).hexdigest())

    def test_validated_client_argv_is_the_actual_executable_argv(self):
        root = Path("/task/cases/direct-client")
        argv = ["/usr/local/bin/python3", "-P", "/mnt/fixtures/acceptance_net.py", "client",
                "--spec", str(root / "case.json"), "--root", str(root), "--port", "12345"]
        with patch.object(Path, "resolve", lambda value, strict=False: value):
            self.assertEqual(COMMAND.validate_command(root, "client-target", argv, 120), argv)
            with self.assertRaises(ValueError):
                COMMAND.validate_command(root, "client-target", ["/bin/sh", *argv[1:]], 120)

    def test_real_child_is_observed_and_waited_directly_without_proxy_lookup(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as temporary:
            root = Path(temporary)
            (root / "runtime").mkdir(mode=0o700)
            owner = ProcessObservation.__new__(ProcessObservation)
            owner.TASK = root
            captured = {}
            owner._writer = lambda name, value: captured.setdefault(name, value)
            handles = []
            process = None
            with patch.dict(os.environ, {"I12_TEST_ROOT": str(root)}):
                try:
                    process = owner.start("direct-sleep", ["/bin/sleep", "30"],
                                          {"PATH": "/usr/bin:/bin"}, handles)
                    self.assertEqual(owner.actual_pid(process, "/bin/sleep"), process.pid)
                    self.assertEqual(captured["direct-sleep.launch.json"]["argv"],
                                     ["/bin/sleep", "30"])
                    process.send_signal(signal.SIGTERM)
                    self.assertEqual(process.wait(timeout=5), -signal.SIGTERM)
                finally:
                    if process is not None and process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
                    for handle in handles:
                        handle.close()


if __name__ == "__main__":
    unittest.main()
