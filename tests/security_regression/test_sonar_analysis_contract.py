"""Offline Sonar credential-confinement and native-scope boundary tests."""

from copy import deepcopy
from contextlib import chdir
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


ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load("sonar_workflow_checker", "ci/checks/security/check-github-actions-workflows.py")
NATIVE = load("sonar_native", "ci/checks/analysis/prepare-sonar-cfamily.py")


def valid_document():
    return CHECKER.yaml.safe_load((ROOT / ".github/workflows/sonarqube.yml").read_text())


class SonarScopeTests(unittest.TestCase):
    def test_root_git_metadata_is_excluded_without_hiding_product_directories(self):
        properties = dict(
            line.split("=", 1)
            for line in (ROOT / "sonar-project.properties").read_text().splitlines()
            if line and not line.startswith("#")
        )
        self.assertEqual(properties["sonar.sources"], ".")
        self.assertEqual(properties["sonar.tests"], ".")
        self.assertEqual(properties["sonar.scm.exclusions.disabled"], "true")
        expected = {".git/**", "tools/MRTS/**", "reports/**"}
        self.assertEqual(set(properties["sonar.exclusions"].split(",")), expected)
        self.assertEqual(set(properties["sonar.test.exclusions"].split(",")), expected)


class SonarSecretBoundaryTests(unittest.TestCase):
    def test_full_checker_rejects_source_revision_bypasses(self):
        original = CHECKER.yaml.safe_load((ROOT / ".github/workflows/sonarqube.yml").read_text())
        class FixtureDumper(CHECKER.yaml.SafeDumper):
            pass

        def fixture_string(dumper, value):
            # Keep expression braces inside a block scalar, as the real
            # workflow does, so pin parsing reaches each trust-boundary control.
            style = ">" if value == original["concurrency"]["group"] else None
            return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)

        FixtureDumper.add_representer(str, fixture_string)
        mutations = []
        document = deepcopy(original)
        document["defaults"]["run"]["shell"] = "bash -c 'git checkout master; bash \"$1\"' -- {0}"
        mutations.append(("workflow shell replaces source", document))
        for variable in ("BASH_ENV", "PATH"):
            document = deepcopy(original)
            document["env"] = {variable: "/unreviewed/bootstrap"}
            mutations.append((f"workflow environment {variable}", document))
        document = deepcopy(original)
        checkout = deepcopy(document["jobs"]["sonarqube"]["steps"][0])
        checkout["with"]["ref"] = "master"
        document["jobs"]["sonarqube"]["steps"].insert(1, checkout)
        mutations.append(("second pinned checkout", document))
        document = deepcopy(original)
        document["jobs"]["sonarqube"]["steps"].insert(1, {"name": "Replace source", "run": "git checkout master"})
        mutations.append(("inserted source replacement", document))
        document = deepcopy(original)
        document["jobs"]["sonarqube"]["steps"][2]["run"] += "\ngit checkout master\n"
        mutations.append(("modified reviewed run body", document))
        document = deepcopy(original)
        document["jobs"]["sonarqube"]["steps"][5]["env"] = {"PATH": "/unreviewed/bin"}
        mutations.append(("extra compiler step environment", document))
        document = deepcopy(original)
        document["jobs"]["sonarqube"]["steps"][5]["run"] = document["jobs"]["sonarqube"]["steps"][5]["run"].replace("prepare-sonar-cfamily.py", "unreviewed-wrapper.py")
        mutations.append(("changed compiler wrapper", document))
        document = deepcopy(original)
        document["jobs"]["sonarqube"]["steps"][5]["run"] = document["jobs"]["sonarqube"]["steps"][5]["run"].replace("prepare-sonar-sdk.sh", "unreviewed-sdk.sh")
        mutations.append(("changed approved SDK producer", document))
        for name, document in mutations:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / ".github/workflows/sonarqube.yml"
                path.parent.mkdir(parents=True)
                serialized = CHECKER.yaml.dump(
                    document, Dumper=FixtureDumper, sort_keys=False)
                if name == "workflow shell replaces source":
                    serialized = "\n".join(
                        "    shell: |\n      " + document["defaults"]["run"]["shell"]
                        if line.startswith("    shell:") else line
                        for line in serialized.splitlines()) + "\n"
                path.write_text("\n".join(
                    line + " # v7.0.1" if "uses: actions/checkout@" in line else
                    line + " # v7.0.0" if "uses: actions/setup-python@" in line else
                    line + " # v8.3.0" if "uses: SonarSource/" in line else line
                    for line in serialized.splitlines()) + "\n")
                with chdir(temporary):
                    self.assertEqual(CHECKER.validate_pins(path), [])
                    self.assertTrue(CHECKER.validate_permissions(path, document))

    def test_full_checker_accepts_real_workflow(self):
        path = ROOT / ".github/workflows/sonarqube.yml"
        document = CHECKER.yaml.safe_load(path.read_text())
        self.assertEqual(CHECKER.validate_pins(path), [])
        self.assertEqual(CHECKER.validate_permissions(path, document), [])

    def test_native_package_bootstrap_rejects_unreviewed_apt_sources(self):
        original = valid_document()
        for name, before, after in (
            ("foreign archive", "https://archive.ubuntu.com/ubuntu", "https://mirror.invalid/ubuntu"),
            ("foreign security archive", "https://security.ubuntu.com/ubuntu", "https://mirror.invalid/security"),
            ("unreviewed suite", "Suites: resolute resolute-updates resolute-backports", "Suites: devel"),
            ("unreviewed security suite", "Suites: resolute-security", "Suites: noble-security"),
            ("foreign signing key", "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg", "Signed-By: /unreviewed/keyring.gpg"),
            ("unsigned source", "Types: deb", "Types: deb\nTrusted: yes"),
            ("unauthenticated install", "apt-get install", "apt-get --allow-unauthenticated install"),
            ("ignored index failure", "-o APT::Update::Error-Mode=any ", ""),
            ("wrong host release", 'test "$VERSION_ID" = 26.04', 'test "$VERSION_ID" = 24.04'),
            ("commented host check", 'test "$VERSION_CODENAME" = resolute', '# test "$VERSION_CODENAME" = resolute'),
            ("missing keyring check", "test -r /usr/share/keyrings/ubuntu-archive-keyring.gpg\n", ""),
            ("omitted native dependency", " liblmdb-dev", ""),
        ):
            with self.subTest(name=name):
                document = deepcopy(original)
                step = next(
                    step for step in document["jobs"]["sonarqube"]["steps"]
                    if step["name"] == "Install native analysis prerequisites"
                )
                changed = step["run"].replace(before, after, 1)
                self.assertNotEqual(changed, step["run"])
                step["run"] = changed
                self.assertFalse(CHECKER.sonar_pr_secret_allowed(Path(".github/workflows/sonarqube.yml"), document))
                self.assertTrue(CHECKER.validate_permissions(Path(".github/workflows/sonarqube.yml"), document))

    def test_canonical_action_update_requires_matching_source_and_lock(self):
        document = valid_document()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative in ("ci/lib/common.sh", "ci/tooling/security-tools.lock.yml", "ci/tools/sync-canonical-workflow-pins.py"):
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, destination)
            common = root / "ci/lib/common.sh"
            original = document["jobs"]["sonarqube"]["steps"][-1]["with"]["upstream-action"].split("@")[1]
            common.write_text(common.read_text().replace(original, "a" * 40))
            with patch.object(CHECKER, "__file__", str(root / "ci/checks/security/check-github-actions-workflows.py")):
                self.assertFalse(CHECKER.sonar_pr_secret_allowed(Path(".github/workflows/sonarqube.yml"), document))
                spec = importlib.util.spec_from_file_location("updated_canonical", root / "ci/tools/sync-canonical-workflow-pins.py")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                values = module.source_common(root)
                (root / "ci/tooling/security-tools.lock.yml").write_bytes(module.lock_values(root, values))
                document["jobs"]["sonarqube"]["steps"][-1]["with"]["upstream-action"] = "SonarSource/sonarqube-scan-action@" + "a" * 40
                self.assertTrue(CHECKER.sonar_pr_secret_allowed(Path(".github/workflows/sonarqube.yml"), document))

    def test_reviewed_same_repository_scanner_is_allowed(self):
        from modsecurity_test_framework.sonar_diagnostics_contract import scanner_step
        for wrapped in (False, True):
            document = valid_document()
            document["jobs"]["sonarqube"]["steps"][-1] = scanner_step("framework", wrapped=wrapped)
            self.assertEqual(CHECKER.validate_workflow_trust_boundary(
                Path(".github/workflows/sonarqube.yml"), document, True), [])
            if wrapped:
                for path in ("sonarqube.yml", "elsewhere/sonarqube.yml", ".github/other/sonarqube.yml"):
                    self.assertFalse(CHECKER.sonar_pr_secret_allowed(Path(path), document))

    def test_mutated_trust_boundaries_are_rejected(self):
        cases = []
        for guard in (None, "true", "github.event_name == 'pull_request'"):
            document = valid_document()
            document["jobs"]["sonarqube"]["if"] = guard
            cases.append((f"guard {guard}", document))
        for name, value in (("persist-credentials", True), ("submodules", True), ("ref", "master")):
            document = valid_document()
            document["jobs"]["sonarqube"]["steps"][0]["with"][name] = value
            cases.append((name, document))
        for location in ("env", "defaults", "timeout-minutes"):
            document = valid_document()
            document["jobs"]["sonarqube"][location] = "${{ secrets.SONAR_TOKEN }}"
            cases.append((location, document))
        for name, value in (("PYTHONPATH", "/unreviewed/imports"),
                            ("BASH_ENV", "/unreviewed/bootstrap")):
            document = valid_document()
            document["jobs"]["sonarqube"]["env"][name] = value
            cases.append((f"job environment {name}", document))
        document = valid_document()
        document["jobs"]["sonarqube"]["steps"][2]["run"] += "printenv\n"
        cases.append(("initialization body injection", document))
        document = valid_document()
        document["jobs"]["sonarqube"]["env"]["CONNECTOR_REVISION"] = "master"
        cases.append(("unpinned Product revision", document))
        for name, before, after in (
            ("foreign Product origin", "Easton97-Jens/ModSecurity-conector.git", "unreviewed/foreign.git"),
            ("Product checkout fallback", 'checkout --detach "$CONNECTOR_REVISION"', "checkout master"),
        ):
            document = valid_document()
            body = document["jobs"]["sonarqube"]["steps"][4]["run"]
            self.assertIn(before, body)
            document["jobs"]["sonarqube"]["steps"][4]["run"] = body.replace(before, after)
            cases.append((name, document))
        document = valid_document()
        document["jobs"]["sonarqube"]["steps"][5]["run"] = document["jobs"]["sonarqube"]["steps"][5]["run"].replace(
            '--connector-revision "$CONNECTOR_REVISION"', '--connector-revision master')
        cases.append(("compiler Product revision fallback", document))
        for section in ("on", "permissions"):
            document = valid_document()
            document[section] = ({"pull_request_target": None} if section == "on"
                                 else {"contents": "write"})
            cases.append((section, document))
        for name, value in (("uses", "SonarSource/sonarqube-scan-action@v8"),
                            ("run", "printenv"), ("if", "always()"),
                            ("name", "${{ secrets.SONAR_TOKEN }}")):
            document = valid_document()
            document["jobs"]["sonarqube"]["steps"][-1][name] = value
            cases.append((name, document))
        document = valid_document()
        document["jobs"]["sonarqube"]["steps"].insert(1, {
            "run": "printenv", "env": {"TOKEN": "${{ secrets.SONAR_TOKEN }}"}})
        cases.append(("token reuse", document))
        document = valid_document()
        document["jobs"]["sonarqube"]["steps"][-1]["with"]["args"] += " -Dsonar.exclusions=**"
        cases.append(("argument injection", document))
        document = valid_document()
        document["jobs"]["other"] = deepcopy(document["jobs"]["sonarqube"])
        cases.append(("other job", document))
        for name, document in cases:
            with self.subTest(name=name):
                self.assertTrue(CHECKER.validate_workflow_trust_boundary(
                    Path(".github/workflows/sonarqube.yml"), document, True))

    def test_exception_does_not_apply_to_other_workflows(self):
        self.assertTrue(CHECKER.validate_workflow_trust_boundary(
            Path("other.yml"), valid_document(), True))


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
            recipes = __import__("runpy").run_path(str(ROOT / "ci/checks/analysis/native-cfamily-recipes.py"))
            self.assertEqual({ROOT / name for name in recipes["NATIVE_UNITS"]}, NATIVE.native_inventory(ROOT))
            self.assertEqual(len(recipes["NATIVE_UNITS"]), 89)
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
        for relative in ("ci/checks/analysis/prepare-sonar-sdk.sh", "ci/lib/path-bootstrap.sh",
                         "ci/lib/path.sh", "ci/lib/common.sh"):
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, destination)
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
            ["sh", str(root / "ci/checks/analysis/prepare-sonar-sdk.sh")],
            env={"PATH": os.environ["PATH"], "RUNNER_TEMP": str(runner),
                 "TEST_ROOT": str(root)},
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


if __name__ == "__main__":
    unittest.main()
