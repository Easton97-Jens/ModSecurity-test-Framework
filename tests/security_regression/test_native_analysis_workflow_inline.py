"""Offline contracts for workflow-owned native analysis preparation.

Compiler and transport witnesses below test admission and evidence boundaries;
they do not establish native build, WAF runtime, or hosted analysis success.
"""

from contextlib import contextmanager
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/sonarqube.yml"
CFAMILY_MARKERS = ("FRAMEWORK_NATIVE_CAPTURE_PY_A", "FRAMEWORK_NATIVE_CAPTURE_PY_B")
NGINX_MARKERS = ("FRAMEWORK_NGINX_CONTEXT_PY",)
RETIRED = (
    ".github/actions/sonar-private/action.yml",
    ".github/actions/sonar-private/main.cjs",
    "modsecurity_test_framework/sonar_diagnostics_contract.py",
    "ci/checks/analysis/prepare-sonar-sdk.sh",
    "ci/checks/analysis/prepare-sonar-nginx.py",
    "ci/checks/analysis/prepare-sonar-cfamily.py",
    "connector_suite/modsecurity_connector_ci/sonar-coverage.ini",
    "connector_suite/modsecurity_connector_ci/checks/analysis/check-sonar-scope.py",
    "connector_suite/modsecurity_connector_ci/checks/analysis/run-sonar-coverage.py",
    "connector_suite/modsecurity_connector_ci/checks/analysis/prepare-sonar-native-ci.py",
    "connector_suite/modsecurity_connector_ci/checks/analysis/prepare-sonar-native-context.py",
    *(
        "connector_suite/modsecurity_connector_ci/checks/analysis/sonar-native-security/"
        + leaf
        for leaf in (
            "archive-capture.py",
            "build-target.py",
            "capture.py",
            "go-tool-capture.py",
            "go_provenance.py",
            "validate.py",
        )
    ),
    "tests/security_regression/sonar-private-diagnostics.test.cjs",
    "tests/security_regression/test_sonar_diagnostics_callers.py",
)


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def inline_source(markers):
    blocks = [step.get("run", "") for step in workflow()["jobs"]["sonarqube"]["steps"]]
    parts = []
    for marker in markers:
        opening = "<<'" + marker + "'\n"
        matches = [block.split(opening, 1)[1] for block in blocks if opening in block]
        if len(matches) != 1:
            raise AssertionError(f"expected exactly one workflow-owned {marker} block")
        body, separator, _ = matches[0].partition("\n" + marker + "\n")
        if not separator:
            raise AssertionError(f"unterminated workflow-owned {marker} block")
        parts.append(body + "\n")
    return "".join(parts)


@contextmanager
def inline_module(markers):
    source = inline_source(markers)
    with tempfile.TemporaryDirectory(prefix="native-workflow-test-") as temporary:
        path = Path(temporary) / "workflow_recorder.py"
        path.write_text(source, encoding="utf-8")
        path.chmod(0o700)
        spec = importlib.util.spec_from_file_location("workflow_recorder", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module, path


class NativeAnalysisWorkflowTests(unittest.TestCase):
    def scan(self):
        scans = [
            step
            for step in workflow()["jobs"]["sonarqube"]["steps"]
            if step.get("uses", "").startswith("SonarSource/sonarqube-scan-action@")
        ]
        self.assertEqual(len(scans), 1, "one pinned official scan action is required")
        return scans[0]

    def test_official_scan_is_current_and_signature_checked(self):
        scan = self.scan()
        self.assertEqual(
            scan["uses"],
            "SonarSource/sonarqube-scan-action@70bad232163b09d998ea0707ee80c0ec80798c16",
        )
        self.assertEqual(str(scan["with"]["scannerVersion"]), "8.5.0.16571")
        self.assertEqual(
            str(scan["with"]["skipSignatureVerification"]).lower(), "false"
        )
        self.assertNotIn("upstream-action", scan["with"])
        self.assertNotIn("owner-mode", scan["with"])

    def test_scan_has_fixed_framework_binding_and_actual_source_revision(self):
        arguments = self.scan()["with"]["args"]
        for required in (
            "-Dsonar.projectKey=Easton97-Jens_ModSecurity-test-Framework",
            "-Dsonar.organization=easton97-jens",
            "-Dsonar.host.url=https://sonarcloud.io",
            "-Dsonar.scm.revision=${{ github.event.pull_request.head.sha || github.sha }}",
            "-Dsonar.qualitygate.wait=true",
            "-Dsonar.qualitygate.timeout=600",
            "-Dsonar.cfamily.compile-commands=${{ runner.temp }}/framework-sonar-native/compile_commands.json",
        ):
            self.assertIn(required, arguments)

    def test_token_is_confined_to_scan_with_same_repository_pr_and_read_permissions(
        self,
    ):
        document = workflow()
        self.assertEqual(document["permissions"], {"contents": "read"})
        job = document["jobs"]["sonarqube"]
        self.assertEqual(
            job["if"],
            "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository",
        )
        scan = self.scan()
        self.assertEqual(scan["env"]["SONAR_TOKEN"], "${{ secrets.SONAR_TOKEN }}")
        self.assertNotIn("SONAR_TOKEN", json.dumps(job.get("env", {})))
        for step in job["steps"]:
            if step != scan:
                self.assertNotIn("SONAR_TOKEN", json.dumps(step))
        checkout = next(
            step
            for step in job["steps"]
            if step.get("uses", "").startswith("actions/checkout@")
        )
        self.assertFalse(checkout["with"]["persist-credentials"])
        self.assertEqual(checkout["with"]["fetch-depth"], 0)
        self.assertEqual(
            checkout["with"]["ref"],
            "${{ github.event.pull_request.head.sha || github.sha }}",
        )

    def test_language_scope_and_quality_gate_are_preserved(self):
        properties = dict(
            line.split("=", 1)
            for line in (ROOT / "sonar-project.properties").read_text().splitlines()
            if line and not line.startswith("#")
        )
        self.assertEqual(properties["sonar.sources"], ".")
        self.assertEqual(properties["sonar.tests"], ".")
        expected = {".git/**", "tools/MRTS/**", "reports/**"}
        self.assertEqual(set(properties["sonar.exclusions"].split(",")), expected)
        self.assertEqual(set(properties["sonar.test.exclusions"].split(",")), expected)
        self.assertEqual(properties["sonar.coverage.exclusions"], "**")
        self.assertEqual(properties["sonar.python.version"], "3.15")
        self.assertEqual(properties["sonar.qualitygate.wait"], "true")
        self.assertEqual(properties["sonar.qualitygate.timeout"], "600")

    def test_preparation_is_owned_by_workflow_and_bounded_per_step(self):
        self.assertIn("def record_compile(", inline_source(CFAMILY_MARKERS))
        self.assertIn("def verified_archive(", inline_source(NGINX_MARKERS))
        for step in workflow()["jobs"]["sonarqube"]["steps"]:
            if "run" in step:
                self.assertLessEqual(len(step["run"]), 20000, step["name"])
        for relative in RETIRED:
            with self.subTest(path=relative):
                self.assertFalse(
                    (ROOT / relative).exists(),
                    "standalone analysis integration was not retired",
                )

    def test_sdk_uses_fresh_private_parents_and_existing_approved_provisioner(self):
        steps = workflow()["jobs"]["sonarqube"]["steps"]
        scripts = [step.get("run", "") for step in steps]
        sdk = next(
            (
                script
                for script in scripts
                if "ci_provision_approved_modsecurity_v3_checkout" in script
            ),
            None,
        )
        self.assertIsNotNone(sdk, "approved SDK preparation must be inline")
        for directory in ("$VERIFIED_RUN_ROOT", "$SOURCE_ROOT"):
            self.assertIn(
                f'ci_modsecurity_v3_require_fresh_destination "{directory}"', sdk
            )
            self.assertIn(
                f'ci_modsecurity_v3_create_private_fresh_root "{directory}"', sdk
            )
            self.assertLess(
                sdk.index(f'ci_modsecurity_v3_create_private_fresh_root "{directory}"'),
                sdk.index(
                    'ci_provision_approved_modsecurity_v3_checkout "$MODSECURITY_V3_SOURCE_DIR"'
                ),
            )
        self.assertIn('sh "$CI_ROOT/provisioning/build-v3-under-src.sh"', sdk)


class NativeRecorderBoundaryTests(unittest.TestCase):
    def test_failed_compiler_cannot_publish_stale_or_new_success_evidence(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            fragment = path.parent / "record.json"
            fragment.write_text("stale successful evidence")
            failure = subprocess.CalledProcessError(1, ["cc", "-c", "fixture.c"])
            with patch.object(native.subprocess, "run", side_effect=failure):
                with self.assertRaises(subprocess.CalledProcessError):
                    native.record_compile(fragment, "cc", ["-c", "fixture.c"])
            self.assertFalse(fragment.exists())

    def test_successful_compiler_retains_exact_arguments(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            fragment = path.parent / "record.json"
            arguments = [
                "-std=c17",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                "fixture.c",
                "-o",
                "fixture.o",
            ]
            with patch.object(native.subprocess, "run") as compiler:
                native.record_compile(fragment, "/usr/bin/cc", arguments)
            compiler.assert_called_once_with(["/usr/bin/cc", *arguments], check=True)
            self.assertEqual(
                json.loads(fragment.read_text())["arguments"],
                ["/usr/bin/cc", *arguments],
            )

    def test_self_spawn_uses_generated_recorder_and_real_compile_only_arguments(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            source = path.parent / "fixture.c"
            source.write_text("/* invocation boundary fixture; never compiled */\n")
            capture = SimpleNamespace(
                root=path.parent,
                suite=path.parent / "connector_suite",
                product=path.parent / "product",
                projection=path.parent / "projection",
                compiler="cc",
                cxx="c++",
                includes=[],
                headers=path.parent / "sdk",
                environment={"LC_ALL": "C"},
                initial={str(source): "fixture-digest"},
            )

            def witness(command, **_kwargs):
                self.assertEqual(command[1:3], [str(path), "--record-compile"])
                fragment = Path(command[3])
                arguments = command[5:]
                Path(arguments[arguments.index("-o") + 1]).write_bytes(
                    b"not a compiled object; invocation witness"
                )
                fragment.write_text(
                    json.dumps(
                        {
                            "directory": str(path.parent),
                            "file": str(source),
                            "arguments": [command[4], *arguments],
                        }
                    )
                )

            with patch.object(
                native.subprocess, "run", side_effect=witness
            ) as compiler:
                record, _ = native.compile_unit(capture, path.parent, source)
            compiler.assert_called_once()
            self.assertEqual(record["arguments"].count("-c"), 1)
            self.assertIn("-Werror", record["arguments"])

    def test_mixed_sdk_and_symlinked_outputs_are_rejected(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            sdk = path.parent / "sdk"
            (sdk / "include/modsecurity").mkdir(parents=True)
            (sdk / "src/.libs").mkdir(parents=True)
            (sdk / "include/modsecurity/modsecurity.h").write_text("/* fixture */")
            (sdk / "src/.libs/libmodsecurity.so").write_text("layout witness only")
            with self.assertRaisesRegex(ValueError, "SDK requires"):
                native.sdk_layout(sdk)
            output = path.parent / "out"
            output.mkdir()
            target = path.parent / "target"
            target.write_text("preserve")
            (output / native.DATABASE_FILENAME).symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symlinked"):
                native.prepare_output_files(output)
            self.assertEqual(target.read_text(), "preserve")

    def test_output_overlap_cannot_mutate_checkout(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            with patch.object(native, "prepare_output_files") as mutate:
                with self.assertRaisesRegex(ValueError, "outside the checkout"):
                    native.prepare(
                        path.parent, path.parent / "out", path.parent / "sdk", "cc"
                    )
            mutate.assert_not_called()

    def test_source_snapshot_binds_workflow_instead_of_deleted_helper(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            root = path.parent / "framework"
            producer = root / ".github/workflows/sonarqube.yml"
            producer.parent.mkdir(parents=True)
            producer.write_text("reviewed workflow source\n")
            with patch.object(
                native, "git", return_value=".github/workflows/sonarqube.yml\0"
            ):
                snapshot = native.snapshot_tree(root)
            self.assertEqual(
                snapshot[str(producer)],
                hashlib.sha256(producer.read_bytes()).hexdigest(),
            )
            self.assertNotIn("prepare-sonar-cfamily.py", inline_source(CFAMILY_MARKERS))
            self.assertIn("FRAMEWORK_ROOT", inline_source(CFAMILY_MARKERS))

    def test_cli_rejects_mismatched_framework_identity_before_capture(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            selected = path.parent / "framework"
            other = path.parent / "other-framework"
            selected.mkdir()
            other.mkdir()
            arguments = [
                str(path),
                "--output",
                str(path.parent / "out"),
                "--sdk",
                str(path.parent / "sdk"),
                "--connector-root",
                str(path.parent / "product"),
                "--connector-revision",
                "a" * 40,
                "--apache-include",
                str(path.parent / "apache"),
                "--apr-include",
                str(path.parent / "apr"),
                "--nginx-source",
                str(path.parent / "nginx"),
                "--nginx-build",
                str(path.parent / "nginx/objs"),
            ]
            cases = (
                (str(other), "a" * 40, []),
                (str(selected), "master", []),
                (str(selected), "a" * 40, [str(selected), "b" * 40]),
            )
            for test_root, revision, git_values in cases:
                with self.subTest(test_root=test_root, revision=revision):
                    environment = {
                        "FRAMEWORK_ROOT": str(selected),
                        "TEST_ROOT": test_root,
                        "FRAMEWORK_REVISION": revision,
                    }
                    with (
                        patch.dict(native.os.environ, environment, clear=True),
                        patch.object(native.sys, "argv", arguments),
                        patch.object(native, "git", side_effect=git_values),
                        patch.object(native, "prepare") as prepare,
                    ):
                        with self.assertRaisesRegex(
                            ValueError, "explicit checkout and revision"
                        ):
                            native.main()
                        prepare.assert_not_called()
            self.assertFalse((path.parent / "out").exists())

    def test_generated_recorder_mutation_fails_before_success_publication(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            capture = SimpleNamespace(recorder_sha256=native.file_hash(path))
            path.write_text(path.read_text() + "\n# changed after input capture\n")
            with patch.object(native, "validated_records") as validate:
                with self.assertRaisesRegex(
                    ValueError, "recorder changed during compilation"
                ):
                    native.verify_capture(capture, [])
                validate.assert_not_called()

    def test_unselected_native_source_still_fails_closed_inventory(self):
        with inline_module(CFAMILY_MARKERS) as (native, path):
            capture = SimpleNamespace(root=path.parent)
            with (
                patch.object(
                    native.runpy,
                    "run_path",
                    return_value={"NATIVE_UNITS": ["reviewed.c"]},
                ),
                patch.object(
                    native,
                    "native_inventory",
                    return_value={
                        path.parent / "reviewed.c",
                        path.parent / "unreviewed.c",
                    },
                ),
            ):
                with self.assertRaisesRegex(ValueError, "closed reviewed recipes"):
                    native.snapshot_capture_inputs(capture)


class NativeArchiveBoundaryTests(unittest.TestCase):
    def test_archive_digest_failure_prevents_extraction(self):
        with inline_module(NGINX_MARKERS) as (native, path):
            cache, downloads = path.parent / "cache", path.parent / "downloads"
            cache.mkdir()
            downloads.mkdir()
            archive = cache / "nginx-fixture.tar.gz"
            archive.write_bytes(b"wrong archive digest")
            item = {
                "url": "https://example.invalid/nginx-fixture.tar.gz",
                "sha256": "0" * 64,
            }
            with patch.object(native, "download_archive") as network:
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    native.verified_archive(item, downloads, cache)
            network.assert_not_called()
            self.assertEqual(list(downloads.iterdir()), [])

    def test_archive_parent_traversal_is_rejected_before_extraction(self):
        with inline_module(NGINX_MARKERS) as (native, path):
            archive = path.parent / "archive.tar.gz"
            sources = path.parent / "sources"
            sources.mkdir()
            with tarfile.open(archive, "w:gz") as bundle:
                member = tarfile.TarInfo("nginx-1.0/../../escape")
                member.size = 3
                bundle.addfile(member, io.BytesIO(b"bad"))
            with self.assertRaisesRegex(ValueError, "top-level"):
                native.unpack(archive, sources, "nginx-1.0")
            self.assertEqual(list(sources.iterdir()), [])
            self.assertFalse((path.parent / "escape").exists())

    def test_private_context_cannot_hide_a_writable_ancestor(self):
        with inline_module(NGINX_MARKERS) as (native, path):
            unsafe = path.parent / "unsafe"
            private = unsafe / "private"
            private.mkdir(parents=True, mode=0o700)
            unsafe.chmod(0o777)
            output = private / "new-context"
            environment = {"TEST_ROOT": str(ROOT)}
            try:
                with (
                    patch.dict(native.os.environ, environment, clear=True),
                    patch.object(
                        native,
                        "connector_root",
                        return_value=ROOT.parent / "product-fixture",
                    ),
                ):
                    with self.assertRaisesRegex(
                        ValueError, "ancestor permits untrusted shared writes"
                    ):
                        native.fresh_root(str(output))
                self.assertFalse(output.exists())
                self.assertEqual(private.stat().st_mode & 0o777, 0o700)
            finally:
                unsafe.chmod(0o700)

    def test_generated_context_must_be_nonempty_and_regular(self):
        with inline_module(NGINX_MARKERS) as (native, path):
            empty = path.parent / "ngx_auto_config.h"
            empty.touch()
            with self.assertRaisesRegex(ValueError, "missing or invalid"):
                native.required_files([empty])
            real = path.parent / "real.h"
            real.write_text("/* configured fixture */")
            empty.unlink()
            empty.symlink_to(real)
            with self.assertRaisesRegex(ValueError, "missing or invalid"):
                native.required_files([empty])


if __name__ == "__main__":
    unittest.main()
