"""Offline workflow-owned native SDK, source and compile evidence boundaries."""

from copy import deepcopy
from contextlib import chdir
import atexit
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


from tests.security_regression.test_native_analysis_workflow_inline import inline_module, CFAMILY_MARKERS, workflow

ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load("workflow_checker", "ci/checks/security/check-github-actions-workflows.py")
_INLINE_CONTEXT = inline_module(CFAMILY_MARKERS)
NATIVE, _RECORDER_PATH = _INLINE_CONTEXT.__enter__()
atexit.register(_INLINE_CONTEXT.__exit__, None, None, None)



def valid_document():
    return CHECKER.yaml.safe_load((ROOT / ".github/workflows/sonarqube.yml").read_text())






class NativeAnalysisBoundaryTests(unittest.TestCase):
    def test_native_build_sdk_layout_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            sdk = Path(temporary)
            (sdk / "headers/modsecurity").mkdir(parents=True)
            (sdk / "src/.libs").mkdir(parents=True)
            (sdk / "headers/modsecurity/modsecurity.h").touch()
            (sdk / "src/.libs/libmodsecurity.so").touch()
            self.assertEqual(NATIVE.sdk_layout(sdk), (sdk / "headers", sdk / "src/.libs"))

    def test_mixed_sdk_layout_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            sdk = Path(temporary)
            (sdk / "include/modsecurity").mkdir(parents=True)
            (sdk / "src/.libs").mkdir(parents=True)
            (sdk / "include/modsecurity/modsecurity.h").touch()
            (sdk / "src/.libs/libmodsecurity.so").touch()
            with self.assertRaisesRegex(ValueError, "SDK requires"):
                NATIVE.sdk_layout(sdk)

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            with self.assertRaisesRegex(ValueError, "exact commit"):
                NATIVE.product_identity(base, "master")
            with patch.object(NATIVE, "git", side_effect=[str(base), "b" * 40]):
                with self.assertRaisesRegex(ValueError, "explicit revision"):
                    NATIVE.product_identity(base, "a" * 40)
            with patch.object(NATIVE, "git", side_effect=[str(base), "a" * 40, " M common/source.c"]):
                with self.assertRaisesRegex(ValueError, "clean"):
                    NATIVE.product_identity(base, "a" * 40)
            nginx, product = base / "nginx", base / "product"
            build = nginx / "objs"
            build.mkdir(parents=True)
            product.mkdir()
            outside = base / "outside"
            outside.mkdir()
            for relative in ("src/core/ngx_config.h", "src/core/ngx_core.h", "src/http/ngx_http.h"):
                path = nginx / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("/* parser boundary control */\n")
            for name in ("ngx_auto_config.h", "ngx_auto_headers.h"):
                (build / name).write_text("/* configured header identity control */\n")
            (build / "Makefile").write_text("ALL_INCS = -I objs -I " + str(outside) + "\n")
            with self.assertRaisesRegex(ValueError, "escapes explicit"):
                NATIVE.nginx_includes(nginx, build, product)
            (build / "Makefile").write_text("ALL_INCS = -I objs -include /untrusted/header\n")
            with self.assertRaisesRegex(ValueError, "only include directories"):
                NATIVE.nginx_includes(nginx, build, product)
            (build / "Makefile").write_text("ALL_INCS = -I objs -I src/core -I src/http\n")
            directories, identities = NATIVE.nginx_includes(nginx, build, product)
            self.assertIn(build, directories)
            self.assertIn(str(build / "ngx_auto_config.h"), identities)
            (build / "ngx_auto_config.h").unlink()
            with self.assertRaises(FileNotFoundError):
                NATIVE.nginx_includes(nginx, build, product)

    def test_nginx_all_incs_accept_only_selected_sdk_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            nginx, product, sdk = (base / name for name in ("nginx", "product", "sdk"))
            build = nginx / "objs"
            build.mkdir(parents=True)
            product.mkdir()
            (sdk / "headers/modsecurity").mkdir(parents=True)
            (sdk / "headers/modsecurity/modsecurity.h").write_text("/* selected SDK */\n")
            (sdk / "src/.libs").mkdir(parents=True)
            (sdk / "src/.libs/libmodsecurity.so").write_text("SDK layout admission only")
            headers, library = NATIVE.sdk_layout(sdk)
            headers = NATIVE.admitted_directory(headers, "SDK include root")
            sibling = sdk / "headers-extra"
            sibling.mkdir()
            other = base / "other-sdk/headers"
            other.mkdir(parents=True)
            alias = base / "sdk-headers-link"
            alias.symlink_to(headers, target_is_directory=True)
            for relative in ("src/core/ngx_config.h", "src/core/ngx_core.h", "src/http/ngx_http.h"):
                path = nginx / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("/* parser boundary control */\n")
            for name in ("ngx_auto_config.h", "ngx_auto_headers.h"):
                (build / name).write_text("/* configured header identity control */\n")
            cases = (
                ("exact-sdk-headers", headers, headers, None),
                ("prefix-sibling", sibling, headers, "escapes explicit"),
                ("other-sdk-headers", other, headers, "escapes explicit"),
                ("sdk-root", sdk, headers, "escapes explicit"),
                ("library-directory", library, headers, "escapes explicit"),
                ("header-descendant", headers / "modsecurity", headers, "escapes explicit"),
                ("symlink-token", alias, headers, "symlinked component"),
                ("symlink-authority", headers, alias, "SDK include root has a symlinked component"),
            )
            for label, candidate, authority, error in cases:
                with self.subTest(case=label):
                    tokens = "-I objs -I " + str(candidate)
                    if label == "symlink-authority":
                        tokens = "-include /untrusted/header"
                    (build / "Makefile").write_text("ALL_INCS = " + tokens + "\n")
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            NATIVE.nginx_includes(nginx, build, product, authority)
                    else:
                        directories, identities = NATIVE.nginx_includes(nginx, build, product, authority)
                        self.assertEqual(directories, [build])
                        self.assertNotIn(headers, directories)
                        self.assertIn(str(build / "ngx_auto_config.h"), identities)

    def test_preseeded_sdk_directory_symlinks_preserve_external_sentinel(self):
        for nested in (False, True):
            with self.subTest(nested=nested), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                sdk = base / "sdk"
                (sdk / "include/modsecurity").mkdir(parents=True)
                (sdk / "lib").mkdir()
                (sdk / "include/modsecurity/modsecurity.h").touch()
                (sdk / "lib/libmodsecurity.so").touch()
                output = base / "output"
                output.mkdir()
                sentinel = base / "sentinel"
                sentinel.mkdir()
                if nested:
                    (output / "sdk").mkdir()
                    (output / "sdk/src").symlink_to(sentinel, target_is_directory=True)
                else:
                    (sentinel / "src").mkdir()
                    (output / "sdk").symlink_to(sentinel, target_is_directory=True)
                before = sorted(str(path.relative_to(sentinel)) for path in sentinel.rglob("*"))
                with patch.object(NATIVE.subprocess, "run", side_effect=AssertionError("must reject before compile")):
                    with self.assertRaisesRegex(ValueError, "symlinked SDK staging directory"):
                        NATIVE.prepare(ROOT, output, sdk, "gcc")
                self.assertEqual(sorted(str(path.relative_to(sentinel)) for path in sentinel.rglob("*")), before)

    def test_preseeded_output_symlink_preserves_external_sentinel(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            sdk = base / "sdk"
            (sdk / "include/modsecurity").mkdir(parents=True)
            (sdk / "lib").mkdir()
            (sdk / "include/modsecurity/modsecurity.h").touch()
            (sdk / "lib/libmodsecurity.so").touch()
            output = base / "output"
            output.mkdir()
            sentinel = base / "sentinel"
            sentinel.write_text("preserve")
            (output / "capture-compiler").symlink_to(sentinel)
            with self.assertRaisesRegex(ValueError, "symlinked analysis output file"):
                NATIVE.prepare(ROOT, output, sdk, "gcc")
            self.assertEqual(sentinel.read_text(), "preserve")

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            sentinel = base / "sentinel"
            sentinel.mkdir(mode=0o755)
            alias = base / "alias"
            alias.symlink_to(sentinel, target_is_directory=True)
            before = sentinel.stat().st_mode
            with self.assertRaisesRegex(ValueError, "symlinked analysis output"):
                NATIVE.prepare(ROOT, alias / "capture", base, "gcc")
            self.assertEqual(sentinel.stat().st_mode, before)
            self.assertFalse((sentinel / "capture").exists())
            child = sentinel / "private"
            child.mkdir(mode=0o700)
            recipes = __import__("runpy").run_path(str(ROOT / "ci/checks/analysis/native-cfamily-recipes.py"))
            with self.assertRaisesRegex(ValueError, "private fixture include"):
                recipes["materialize_host_includes"]("", alias / "private")
            with self.assertRaisesRegex(ValueError, "private lighttpd include"):
                recipes["write_lighttpd_includes"]({"native-lighttpd-definitions.inc": "control"}, alias / "private")
            self.assertEqual(list(child.iterdir()), [])

    def test_failed_real_compile_cannot_leave_success_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            fragment = Path(temporary) / "command.json"
            fragment.write_text("stale successful record")
            with patch.object(NATIVE.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["gcc"])):
                with self.assertRaises(subprocess.CalledProcessError):
                    NATIVE.record_compile(fragment, "/usr/bin/gcc", ["-c", "file.c"])
            self.assertFalse(fragment.exists())

    def test_successful_real_compile_preserves_exact_argv(self):
        arguments = ["-std=c99", "-Wall", "-Wextra", "-Werror", "-I/sdk/headers", "-c", "file.c", "-o", "file.o"]
        with tempfile.TemporaryDirectory() as temporary:
            fragment = Path(temporary) / "command.json"
            with patch.object(NATIVE.subprocess, "run") as compiler:
                NATIVE.record_compile(fragment, "/usr/bin/gcc", arguments)
            compiler.assert_called_once_with(["/usr/bin/gcc", *arguments], check=True)
            self.assertEqual(json.loads(fragment.read_text()), {
                "directory": str(Path.cwd()), "file": "file.c",
                "arguments": ["/usr/bin/gcc", *arguments]})

        # Real compiler evidence: every admitted source needs its own nonempty
        # object, exact source operand and successful command, with no duplicates.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source, obj, fragment = base / "unit.c", base / "unit.o", base / "command.json"
            source.write_text("int native_capture_control(void) { return 7; }\n")
            compiler_path = shutil.which("cc")
            self.assertIsNotNone(compiler_path)
            NATIVE.record_compile(fragment, compiler_path, ["-std=c17", "-Wall", "-Wextra", "-Werror", "-c", str(source), "-o", str(obj)])
            record = json.loads(fragment.read_text())
            NATIVE.validated_records(base, {source}, [record])
            self.assertGreater(obj.stat().st_size, 0)
            for records, message in (([record, record], "inventory"), ([], "inventory")):
                with self.assertRaisesRegex(ValueError, message):
                    NATIVE.validated_records(base, {source}, records)
            forged = deepcopy(record)
            forged["arguments"][forged["arguments"].index("-c") + 1] = str(base / "other.c")
            with self.assertRaisesRegex(ValueError, "source differs"):
                NATIVE.validated_records(base, {source}, [forged])
            obj.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "produce an object"):
                NATIVE.validated_records(base, {source}, [record])
            output = base / "output"
            output.mkdir()
            for name in (NATIVE.DATABASE_FILENAME, NATIVE.EVIDENCE_FILENAME):
                (output / name).write_text("stale successful capture")
            NATIVE.prepare_output_files(output)
            self.assertFalse((output / NATIVE.DATABASE_FILENAME).exists())
            self.assertFalse((output / NATIVE.EVIDENCE_FILENAME).exists())
            includes = [base / "sdk"]
            c = NATIVE.compile_arguments(source, obj, includes, includes[0])
            cpp = NATIVE.compile_arguments(source.with_suffix(".cpp"), obj, includes, includes[0])
            self.assertIn("-std=c17", c)
            self.assertIn("-std=c++17", cpp)
            for flags in (c, cpp):
                self.assertTrue({"-Wall", "-Wextra", "-Werror"}.issubset(flags))
                self.assertFalse(any(flag.startswith("-Wno-") for flag in flags))

    def test_native_inventory_matches_reviewed_recipes(self):
        recipes = __import__("runpy").run_path(str(ROOT / "ci/checks/analysis/native-cfamily-recipes.py"))
        self.assertEqual({ROOT / name for name in recipes["NATIVE_UNITS"]}, NATIVE.native_inventory(ROOT))
        self.assertEqual(len(recipes["NATIVE_UNITS"]), 81)
        self.assertIn("connector_suite/modsecurity_connector_tests/apache_phase4_config_probe.c", recipes["NATIVE_UNITS"])
        self.assertIn("connector_suite/adapters/traefik/harness/native_h2_observer.c", recipes["NATIVE_UNITS"])
        self.assertIn("tests/runners/protocol_acceptance_client.c", recipes["NATIVE_UNITS"])
        self.assertIn("connector_suite/adapters/apache/harness/apache_h2_observer.c", recipes["NATIVE_UNITS"])

    def test_parallel_runtime_probe_capture_selects_admitted_product_source(self):
        relative = "connector_suite/modsecurity_connector_tests/runtime_parallel_transactions_probe.c"
        self.assertIn(relative, __import__("runpy").run_path(
            str(ROOT / "ci/checks/analysis/native-cfamily-recipes.py"))["NATIVE_UNITS"])
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = ROOT / relative
            capture = SimpleNamespace(
                root=ROOT, suite=ROOT / "connector_suite", product=base / "selected product",
                projection=base / "projection",
                compiler="cc", cxx="c++", includes=[], headers=base / "sdk",
                environment={"LC_ALL": "C"}, initial={str(source): "source-digest"})

            def compiler_witness(command, **kwargs):
                fragment = Path(command[3])
                arguments = command[5:]
                Path(arguments[arguments.index("-o") + 1]).write_bytes(b"object witness")
                fragment.write_text(json.dumps({
                    "directory": str(ROOT), "file": str(source),
                    "arguments": [command[4], *arguments]}))

            with patch.object(NATIVE.subprocess, "run", side_effect=compiler_witness) as compiler:
                record, receipt = NATIVE.compile_unit(capture, base, source)
            compiler.assert_called_once()
            # The probe includes the whole runtime through the projected
            # unity header: main file and modules, in both source layouts.
            runtime = capture.projection / "msconnector_runtime_unity.h"
            self.assertIn(f'-DRUNTIME_SOURCE="{runtime}"', record["arguments"])
            self.assertEqual(record["arguments"].count("-c"), 1)
            self.assertEqual(record["arguments"][record["arguments"].index("-c") + 1], str(source))
            self.assertEqual(receipt["source"], relative)
            NATIVE.validated_records(ROOT, {source}, [record])

    def test_checkout_output_is_rejected_before_compile(self):
        with self.assertRaisesRegex(ValueError, "outside the checkout"):
            NATIVE.prepare(ROOT, ROOT / "analysis-output", ROOT, "clang")

        # Rejected overlap must not mkdir/chmod/unlink/stage inside any source,
        # nor in an ancestor that contains source. Files and permissions are real;
        # Git identity is mocked because these private admission controls are not
        # repositories and compilation must never be reached.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            roots = {name: base / name for name in ("framework", "product", "sdk", "nginx", "apache", "apr")}
            for directory in roots.values():
                directory.mkdir(mode=0o755)
                (directory / "sentinel").write_text("preserve source")
                (directory / NATIVE.DATABASE_FILENAME).write_text("preserve prior evidence")
            (roots["sdk"] / "include/modsecurity").mkdir(parents=True)
            (roots["sdk"] / "lib").mkdir()
            (roots["sdk"] / "include/modsecurity/modsecurity.h").write_text("/* SDK */\n")
            (roots["sdk"] / "lib/libmodsecurity.so").write_text("SDK layout admission only")
            (roots["apache"] / "httpd.h").write_text("/* Apache */\n")
            (roots["apr"] / "apr.h").write_text("/* APR */\n")
            kwargs = dict(connector_root=roots["product"], connector_revision="a" * 40,
                          apache_include=roots["apache"], apr_include=roots["apr"],
                          nginx_source=roots["nginx"], nginx_build=roots["nginx"])
            def snapshot():
                return {str(path.relative_to(base)): (path.stat().st_mode, path.read_bytes() if path.is_file() else None)
                        for path in base.rglob("*")}
            before = snapshot()
            for protected in roots.values():
                for output in (protected, protected / "new-output", base):
                    with self.subTest(protected=protected.name, output=str(output)):
                        with patch.object(NATIVE, "product_identity", return_value="a" * 40), patch.object(
                            NATIVE, "nginx_includes", return_value=([roots["nginx"]], {})
                        ), patch.object(NATIVE, "prepare_output_files") as mutate, patch.object(NATIVE, "stage_sdk") as stage:
                            with self.assertRaisesRegex(ValueError, "outside"):
                                NATIVE.prepare(roots["framework"], output, roots["sdk"], "cc", **kwargs)
                            mutate.assert_not_called()
                            stage.assert_not_called()
                        self.assertEqual(snapshot(), before)

    def test_absent_sdk_is_rejected_before_compile(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with self.assertRaisesRegex(ValueError, "SDK requires"):
                NATIVE.prepare(ROOT, output, output / "missing-sdk", "clang")


class ApprovedSdkPreparationTests(unittest.TestCase):
    def fixture(self, base):
        root, runner = base / "framework", base / "runner"
        runner.mkdir()
        (root / "tests").mkdir(parents=True)
        (root / "Makefile").touch()
        (root / "modsecurity_test_framework").mkdir()
        (root / "modsecurity_test_framework/__init__.py").touch()
        for relative in ("ci/lib/path-bootstrap.sh", "ci/lib/path.sh", "ci/lib/common.sh"):
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, destination)
        script = root / "workflow-sdk-fixture.sh"
        step = next(item for item in workflow()["jobs"]["sonarqube"]["steps"] if item.get("name") == "Build the canonical approved native SDK")
        script.write_text(step["run"])
        (root / "ci/checks/analysis").mkdir(parents=True, exist_ok=True)
        # Preserve real parent admission/creation functions. Replace only the
        # network provisioner and native build with bounded sequence witnesses.
        common = root / "ci/lib/common.sh"
        with common.open("a") as stream:
            stream.write('''\nci_provision_approved_modsecurity_v3_checkout() {
    if [ ! -d "${1%/*}" ]; then
        printf '%s\\n' 'missing source parent' >&2
        return 77
    fi
    : > "$VERIFIED_RUN_ROOT/provision-called"
}
''')
        builder = root / "ci/provisioning/build-v3-under-src.sh"
        builder.parent.mkdir(parents=True)
        builder.write_text('''#!/bin/sh
set -eu
test -f "$VERIFIED_RUN_ROOT/provision-called"
: > "$VERIFIED_RUN_ROOT/build-called"
''')
        return root, runner

    def run_helper(self, root, runner):
        return subprocess.run(
            ["bash", str(root / "workflow-sdk-fixture.sh")],
            env={"PATH": os.environ["PATH"], "RUNNER_TEMP": str(runner),
                 "TEST_ROOT": str(root), "FRAMEWORK_ROOT": str(root)},
            capture_output=True, text=True, check=False)

    def test_fresh_private_source_parent_precedes_provisioning(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, runner = self.fixture(Path(temporary))
            result = self.run_helper(root, runner)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            run = runner / "framework-sonar-sdk"
            self.assertTrue((run / "build-called").is_file())
            self.assertEqual(run.stat().st_mode & 0o777, 0o700)
            self.assertEqual((run / "src").stat().st_mode & 0o777, 0o700)

    def test_existing_sdk_run_root_is_rejected_before_provisioning(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, runner = self.fixture(Path(temporary))
            run = runner / "framework-sonar-sdk"
            (run / "src").mkdir(parents=True)
            result = self.run_helper(root, runner)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((run / "provision-called").exists())

    def test_symlinked_sdk_run_root_preserves_external_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root, runner = self.fixture(base)
            sentinel = base / "sentinel"
            (sentinel / "src").mkdir(parents=True)
            (runner / "framework-sonar-sdk").symlink_to(sentinel, target_is_directory=True)
            result = self.run_helper(root, runner)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((sentinel / "provision-called").exists())
            self.assertEqual(list(sentinel.iterdir()), [sentinel / "src"])


class ReviewedActionTokenBoundaryTests(unittest.TestCase):
    def test_reviewed_same_repository_scan_is_admitted_by_ordinary_boundary(self):
        self.assertTrue(CHECKER.reviewed_action_secret_jobs_allowed(valid_document()))

    def test_reviewed_action_rejects_unsigned_and_executable_input_overrides(self):
        original = valid_document()
        original["jobs"]["sonarqube"]["steps"][-1]["with"].pop("skip-signature-verification", None)
        original["jobs"]["sonarqube"]["steps"][-1]["with"]["skipSignatureVerification"] = "false"
        self.assertTrue(CHECKER.reviewed_action_secret_jobs_allowed(original))
        variants = (
            ("foreign-binaries", {"scannerBinariesUrl": "https://attacker.invalid/scanner"}),
            ("unsigned-scanner", {"skipSignatureVerification": "true"}),
            ("unknown-executable-input", {"unreviewedExecutable": "https://attacker.invalid/run"}),
            ("unsupported-signature-spelling", {"skip-signature-verification": "false"}),
            ("unused-project-base-override", {"projectBaseDir": "./unreviewed"}),
        )
        for label, inputs in variants:
            with self.subTest(case=label):
                document = deepcopy(original)
                document["jobs"]["sonarqube"]["steps"][-1]["with"].update(inputs)
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))
                self.assertTrue(CHECKER.validate_workflow_trust_boundary(
                    Path(".github/workflows/analysis.yml"), document, True))


    def test_reviewed_action_rejects_environment_execution_hooks(self):
        original = valid_document()
        for scope in ("workflow", "job", "step"):
            with self.subTest(scope=scope):
                document = deepcopy(original)
                job = document["jobs"]["sonarqube"]
                container = document if scope == "workflow" else job if scope == "job" else job["steps"][-1]
                container.setdefault("env", {})["NODE_OPTIONS"] = "--require ./unreviewed.cjs"
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))
                self.assertTrue(CHECKER.validate_workflow_trust_boundary(
                    Path(".github/workflows/analysis.yml"), document, True))


    def test_reviewed_action_rejects_inherited_alternative_endpoint(self):
        for scope in ("workflow", "job", "step"):
            with self.subTest(scope=scope):
                document = valid_document()
                job = document["jobs"]["sonarqube"]
                container = document if scope == "workflow" else job if scope == "job" else job["steps"][-1]
                container.setdefault("env", {})["SONARCLOUD_URL"] = "https://attacker.invalid"
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))


    def test_reviewed_action_rejects_quoted_or_escaped_host_overrides(self):
        original = valid_document()
        for extra in (
            " '-Dsonar.host.url=https://attacker.invalid'",
            ' "-Dsonar.host.url=https://attacker.invalid"',
            " \\-Dsonar.host.url=https://attacker.invalid",
            " -Dsonar.scanner.sonarcloudUrl=https://attacker.invalid",
            " -Dsonar.scanner.apiBaseUrl=https://attacker.invalid",
        ):
            with self.subTest(extra=extra):
                document = deepcopy(original)
                document["jobs"]["sonarqube"]["steps"][-1]["with"]["args"] += extra
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))
                self.assertTrue(CHECKER.validate_workflow_trust_boundary(
                    Path(".github/workflows/analysis.yml"), document, True))


    def test_real_parent_and_framework_workflows_keep_minimal_permissions_and_closed_guards(self):
        for path in (ROOT / ".github/workflows/sonarqube.yml", ROOT.parents[1] / ".github/workflows/sonarqube.yml"):
            with self.subTest(path=path), chdir(path.parents[2]):
                document, errors = CHECKER.load_workflow(path)
                self.assertEqual(errors, [])
                self.assertTrue(CHECKER.reviewed_action_secret_jobs_allowed(document))
                self.assertEqual(CHECKER.validate_permissions(path, document), [])

    def test_parent_closed_guard_rejects_bypasses_and_unjustified_write_permissions(self):
        path = ROOT.parents[1] / ".github/workflows/sonarqube.yml"
        with chdir(path.parents[2]):
            original, errors = CHECKER.load_workflow(path)
        self.assertEqual(errors, [])
        guard = original["jobs"]["analysis"]["if"]
        for mutation in (guard + " || true", "!(" + guard + ")", guard.replace("Easton97-Jens/ModSecurity-conector", "foreign/repository"), "true"):
            with self.subTest(guard=mutation):
                document = deepcopy(original)
                document["jobs"]["analysis"]["if"] = mutation
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))
        document = deepcopy(original)
        document["jobs"]["analysis"]["permissions"]["contents"] = "write"
        self.assertTrue(CHECKER.validate_permissions(path, document))


    def test_java_memory_limit_cannot_gain_execution_options(self):
        original = valid_document()
        original["jobs"]["sonarqube"]["steps"][-1]["env"]["SONAR_SCANNER_JAVA_OPTS"] = "-Xmx2g"
        self.assertTrue(CHECKER.reviewed_action_secret_jobs_allowed(original))
        for options in ("-javaagent:./unreviewed.jar", "-Xmx2g -javaagent:./unreviewed.jar", "-Xmx9g", "-Xmx2g -XX:OnOutOfMemoryError=./unreviewed"):
            with self.subTest(options=options):
                document = deepcopy(original)
                document["jobs"]["sonarqube"]["steps"][-1]["env"]["SONAR_SCANNER_JAVA_OPTS"] = options
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))
        for scope in ("workflow", "job"):
            with self.subTest(inherited_scope=scope):
                document = valid_document()
                container = document if scope == "workflow" else document["jobs"]["sonarqube"]
                container.setdefault("env", {})["SONAR_SCANNER_JAVA_OPTS"] = "-Xmx2g"
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))


    def test_fork_global_shell_foreign_action_and_host_mutations_are_rejected(self):
        original = valid_document()
        cases = []
        for guard in (None, "true", "github.event_name == 'pull_request'"):
            value = deepcopy(original)
            value["jobs"]["sonarqube"]["if"] = guard
            cases.append(("guard", value))
        value = deepcopy(original)
        value["env"] = {"TOKEN": "${{ secrets.SONAR_TOKEN }}"}
        cases.append(("workflow env", value))
        value = deepcopy(original)
        value["jobs"]["sonarqube"]["env"]["TOKEN"] = "${{ secrets.SONAR_TOKEN }}"
        cases.append(("job env", value))
        value = deepcopy(original)
        value["jobs"]["sonarqube"]["steps"].insert(0, {"run": "echo unsafe", "env": {"TOKEN": "${{ secrets.SONAR_TOKEN }}"}})
        cases.append(("shell env", value))
        for reference in ("other/scanner@" + "a" * 40, "SonarSource/sonarqube-scan-action@" + "a" * 40):
            value = deepcopy(original)
            value["jobs"]["sonarqube"]["steps"][-1]["uses"] = reference
            cases.append((reference, value))
        value = deepcopy(original)
        value["jobs"]["sonarqube"]["steps"][-1]["with"]["args"] = value["jobs"]["sonarqube"]["steps"][-1]["with"]["args"].replace("https://sonarcloud.io", "https://unreviewed.invalid")
        cases.append(("foreign host", value))
        for label, document in cases:
            with self.subTest(case=label):
                self.assertFalse(CHECKER.reviewed_action_secret_jobs_allowed(document))
                self.assertTrue(CHECKER.validate_workflow_trust_boundary(Path(".github/workflows/analysis.yml"), document, True))


class InterventionRustDispatchTests(unittest.TestCase):
    """Exercise only the shared original-Core shell block with inert tools."""

    METHODS = (
        "intervention::tests::framework_original_redirect_vectors", "intervention::tests::framework_original_status_vectors",
        "intervention::tests::framework_original_request_body_limit_vectors", "intervention::tests::framework_original_response_body_limit_vectors",
        "event::tests::framework_original_utf8_smoke_metadata_bound", "event_jsonl::tests::framework_original_transport_provenance_vectors",
        "event_jsonl::tests::framework_original_utf8_smoke_jsonl_vectors", "json_escape::tests::framework_original_utf8_smoke_escape_vectors",
    )
    FILTER = "framework_original_"
    STUB_BODY = r'''
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
kind = "cargo" if name == "cargo" else "cc" if name == "cc-stub" else "c-binary"
arguments = sys.argv[1:]
record = {
    "tool": kind,
    "arguments": arguments,
    "cwd": os.getcwd(),
    "environment": {key: os.environ.get(key) for key in (
        "CARGO_TARGET_DIR", "CARGO_HOME", "RUSTC", "TMPDIR", "TEST_ROOT",
        "CONNECTOR_ROOT", "CONNECTOR_REVISION", "FRAMEWORK_REVISION",
    )},
}
with open(os.environ["STUB_CALLS"], "a", encoding="utf-8") as output:
    output.write(json.dumps(record) + "\n")
if kind == "cc":
    target = Path(arguments[arguments.index("-o") + 1])
    target.write_bytes(Path(__file__).read_bytes())
    target.chmod(0o700)
    sys.exit(0)
if kind == "c-binary":
    sys.exit(0)
scenario = os.environ["STUB_SCENARIO"]
methods = sorted(json.loads(os.environ["STUB_METHODS"]))
print(json.dumps({"reason": "build-finished", "success": True}))
if "--list" in arguments:
    if scenario == "empty-selection":
        methods = []
    elif scenario == "missing-name":
        methods = methods[:-1]
    elif scenario == "additional-name":
        methods = [*methods, "intervention::tests::framework_original_unexpected"]
    for method in methods:
        print(method + ": test")
    print(f"{len(methods)} tests, 0 benchmarks")
    sys.exit(31 if scenario == "list-exit" else 0)
print(f"running {len(methods)} tests")
failed = ignored = 0
for index, method in enumerate(methods):
    if scenario == "missing-terminal" and index == 0:
        continue
    outcome = "ok"
    if scenario == "failed-case" and index == 0:
        outcome, failed = "FAILED", 1
    elif scenario == "ignored-case" and index == 0:
        outcome, ignored = "ignored", 1
    print(f"test {method} ... {outcome}")
    if scenario == "duplicate-terminal" and index == 0:
        print(f"test {method} ... {outcome}")
status = "FAILED" if failed else "ok"
print(f"test result: {status}. {len(methods) - failed - ignored} passed; {failed} failed; "
      f"{ignored} ignored; 0 measured; 561 filtered out; finished in 0.00s")
sys.exit(32 if scenario == "run-exit" else 0)
'''

    def run_dispatch(self, scenario="valid"):
        import sys
        source = (
            ROOT
            / "connector_suite/modsecurity_connector_ci/checks/common/check-common-helpers.sh"
        ).read_text(encoding="utf-8")
        start = '\n"$STARTER_BIN"\n'
        end = (
            '\n. "$TEST_ROOT/connector_suite/modsecurity_connector_ci/'
            'runtime/common/common-harness.sh"\n'
        )
        self.assertEqual(source.count(start), 1)
        self.assertEqual(source.count(end), 1)
        fragment = source.split(start, 1)[1].split(end, 1)[0]
        self.assertTrue(fragment.strip())
        temporary = tempfile.TemporaryDirectory(
            prefix="intervention-dispatch-", dir=os.environ["TMPDIR"]
        )
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        parent, ambient, binaries, build, cargo_home, temporary_root = (
            root / name
            for name in (
                "selected product", "ambient cwd", "stub tools", "build",
                "cargo-home", "runtime-tmp",
            )
        )
        for directory in (parent, ambient, binaries, build, cargo_home, temporary_root):
            directory.mkdir(mode=0o700)
        (parent / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["modsecurity-core"]\n', encoding="utf-8"
        )
        (parent / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
        target = build / "cargo-target"
        target.mkdir(mode=0o700)
        stub_source = f"#!{sys.executable} -I\n" + self.STUB_BODY
        for name in ("cargo", "cc-stub", "rustc-stub"):
            path = binaries / name
            path.write_text(stub_source, encoding="utf-8")
            path.chmod(0o700)
        calls_path = root / "calls.jsonl"
        environment = {
            "PATH": str(binaries) + os.pathsep + os.defpath,
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHON": sys.executable,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT) + os.pathsep + str(ROOT / "connector_suite"),
            "TEST_ROOT": str(ROOT),
            "CONNECTOR_ROOT": str(parent),
            "CONNECTOR_REVISION": "a" * 40,
            "FRAMEWORK_REVISION": "b" * 40,
            "REPO_ROOT": str(parent),
            "BUILD_ROOT": str(build),
            "OUT_DIR": str(build),
            "CC_BIN": str(binaries / "cc-stub"),
            "MSCONNECTOR_CFLAGS": "-std=c17 -Wall -Wextra -Werror",
            "INTERVENTION_NORMALIZATION_BIN": str(build / "intervention_normalization_test"),
            "CARGO": str(binaries / "cargo"),
            "RUSTC": str(binaries / "rustc-stub"),
            "CARGO_HOME": str(cargo_home),
            "CARGO_TARGET_DIR": str(target),
            "CARGO_NET_OFFLINE": "true",
            "CARGO_TERM_COLOR": "never",
            "TMPDIR": str(temporary_root),
            "STUB_CALLS": str(calls_path),
            "STUB_SCENARIO": scenario,
            "STUB_METHODS": json.dumps(self.METHODS),
        }
        completed = subprocess.run(
            ["/bin/sh", "-eu", "-c", fragment],
            cwd=ambient,
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        calls = (
            [json.loads(line) for line in calls_path.read_text(encoding="utf-8").splitlines()]
            if calls_path.exists() else []
        )
        self.dispatch_observations = {
            "scenario": scenario,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "calls": calls,
            "parent": str(parent),
            "build": str(build),
        }
        return completed, calls

    def assert_cargo_selection(self, calls, expected_stages):
        self.assertEqual(
            [call["tool"] for call in calls],
            ["cargo"] * expected_stages,
            self.dispatch_observations,
        )
        expected_manifest = str(Path(self.dispatch_observations["parent"]) / "Cargo.toml")
        for call in calls:
            arguments = call["arguments"]
            self.assertEqual(arguments[0], "test")
            for value in ("--offline", "--locked", "--lib", self.FILTER):
                self.assertIn(value, arguments)
            self.assertEqual(arguments[arguments.index("--manifest-path") + 1], expected_manifest)
            package_flag = "--package" if "--package" in arguments else "-p"
            self.assertEqual(arguments[arguments.index(package_flag) + 1], "modsecurity-core")
            environment = call["environment"]
            self.assertEqual(environment["TEST_ROOT"], str(ROOT))
            self.assertEqual(environment["CONNECTOR_ROOT"], self.dispatch_observations["parent"])
            self.assertEqual(environment["CONNECTOR_REVISION"], "a" * 40)
            self.assertEqual(environment["FRAMEWORK_REVISION"], "b" * 40)
            self.assertTrue(Path(environment["CARGO_TARGET_DIR"]).is_relative_to(
                self.dispatch_observations["build"]
            ))
            self.assertTrue(Path(environment["TMPDIR"]).is_absolute())
        self.assertIn("--list", calls[0]["arguments"])
        if expected_stages == 2:
            self.assertNotIn("--list", calls[1]["arguments"])

    def assert_rejected(self, scenario, expected_stages):
        completed, calls = self.run_dispatch(scenario)
        self.assertNotEqual(completed.returncode, 0, self.dispatch_observations)
        self.assert_cargo_selection(calls, expected_stages)

    def test_selects_and_runs_the_eight_original_core_tests(self):
        completed, calls = self.run_dispatch()
        self.assertEqual(completed.returncode, 0, self.dispatch_observations)
        self.assert_cargo_selection(calls, 2)

    def test_rejects_empty_selection(self):
        self.assert_rejected("empty-selection", 1)

    def test_rejects_missing_original_name(self):
        self.assert_rejected("missing-name", 1)

    def test_rejects_additional_selection(self):
        self.assert_rejected("additional-name", 1)

    def test_rejects_failed_original_case(self):
        self.assert_rejected("failed-case", 2)

    def test_rejects_ignored_original_case(self):
        self.assert_rejected("ignored-case", 2)

    def test_rejects_missing_original_terminal(self):
        self.assert_rejected("missing-terminal", 2)

    def test_rejects_duplicate_original_terminal(self):
        self.assert_rejected("duplicate-terminal", 2)

    def test_propagates_listing_or_execution_failure(self):
        for scenario, stages in (("list-exit", 1), ("run-exit", 2)):
            with self.subTest(scenario=scenario):
                self.assert_rejected(scenario, stages)


if __name__ == "__main__":
    unittest.main()
