"""Preserve connector integration authority without borrowing native pin policy."""

from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
PINS = runpy.run_path(str(ROOT / "ci/checks/security/connector_action_pins.py"))
CANONICAL = runpy.run_path(str(ROOT / "ci/tools/check-common-versions.py"))
SOURCE = ".github/workflows/connector-protected-nginx-exact-head.yml"
AMENDED = ".github/actions/connector-ci/test-connectors-with-crs-no-mrts/connector-mode/action.yml"
NO_CRS_AMENDED = (
    ".github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml"
)
MATRIX_AMENDED = (
    ".github/actions/connector-ci/quick-framework-check/quick-check/action.yml"
)
LIGHTTPD_NAMESPACE_AMENDED = (
    ".github/workflows/connector-trusted-lighttpd-namespace.yml"
)
AGGREGATE_AMENDED = (
    ".github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml"
)

RESOLVE_PROFILE_AMENDED = ".github/actions/connector-ci/reusable-five-connectors-profile/resolve-profile/action.yml"
CRS_AGGREGATE_AMENDED = ".github/actions/connector-ci/test-connectors-with-crs-no-mrts/aggregate-with-crs-no-mrts/action.yml"

HAPROXY_STRUCTURE_AMENDED = (
    ".github/actions/connector-ci/test-haproxy/haproxy-structure/action.yml"
)
LIGHTTPD_CONTRACT_AMENDED = (
    ".github/actions/connector-ci/test-lighttpd/lighttpd-contract/action.yml"
)


class ConnectorActionPinsTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        for relative in (PINS["LOCK"], *PINS["load_lock"](ROOT)["sources"]):
            if relative in PINS["REVIEWED_RETIRED_SOURCES"]:
                self.assertFalse((ROOT / relative).exists())
                continue
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / relative).read_bytes())
        return root

    def canonical_findings(self, root):
        return CANONICAL["active_consumer_pin_literals"](
            ROOT / "ci/lib/common.sh", root
        )

    def test_all_reviewed_sources_validate_without_connector_checkout(self):
        lock = PINS["load_lock"](ROOT)
        for relative in lock["sources"]:
            with self.subTest(source=relative):
                self.assertEqual(PINS["validate_source"](ROOT, relative), [])
        self.assertEqual(self.canonical_findings(ROOT), [])

    def test_renewed_bootstrap_source_contract_rejects_gate_and_order_tampering(self):
        root = self.fixture()
        lock = PINS["load_lock"](ROOT)
        reviewed = [
            relative
            for relative in lock["sources"]
            if relative.startswith(".github/actions/connector-ci/")
            and relative not in PINS["REVIEWED_RETIRED_SOURCES"]
            and "Verify Framework checkout before Python bootstrap"
            in (root / relative).read_text()
        ]
        self.assertEqual(len(reviewed), 16)
        for relative in reviewed:
            path = root / relative
            original = path.read_text()
            mutations = (
                ('test "$actual" = "$committed"', "true # skip checkout identity"),
                (
                    'test "$committed" = "$EXPECTED_FRAMEWORK_REVISION"',
                    "true # skip selected source identity",
                ),
                ("python-version-file: .python-version", "python-version: 3.15"),
            )
            for old, new in mutations:
                with self.subTest(source=relative, mutation=old):
                    self.assertIn(old, original)
                    path.write_text(original.replace(old, new, 1))
                    self.assertTrue(
                        any(
                            "reviewed migration contract" in error
                            for error in PINS["validate_source"](root, relative)
                        )
                    )
            path.write_text(original)

    def test_retired_sources_cannot_be_reintroduced_as_files_or_links(self):
        root = self.fixture()
        for relative in PINS["REVIEWED_RETIRED_SOURCES"]:
            self.assertTrue(PINS["validate_source"](root, relative, "proposed source"))
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            for linked in (False, True):
                with self.subTest(source=relative, linked=linked):
                    if linked:
                        path.symlink_to(root / SOURCE)
                    else:
                        path.write_text("retired executable source\n")
                    errors = PINS["validate_source"](root, relative)
                    self.assertTrue(any("reintroduced" in error for error in errors))
                    path.unlink()
            parent = path.parent
            real_parent = parent.with_name(parent.name + "-retired-fixture")
            parent.rename(real_parent)
            try:
                parent.symlink_to(real_parent, target_is_directory=True)
                errors = PINS["validate_source"](root, relative)
                self.assertTrue(any("symlink" in error for error in errors))
            finally:
                parent.unlink()
                real_parent.rename(parent)

    def test_wrong_action_sha_is_rejected(self):
        root = self.fixture()
        path = root / SOURCE
        original = path.read_text()
        path.write_text(
            original.replace(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "actions/checkout@" + "0" * 40,
                1,
            )
        )
        self.assertTrue(PINS["validate_source"](root, SOURCE))
        self.assertTrue(
            any(
                SOURCE in error and "reviewed migration contract" in error
                for error in self.canonical_findings(root)
            )
        )

    def test_coordinated_workflow_and_lock_rewrite_cannot_reauthorize_itself(self):
        root = self.fixture()
        path = root / SOURCE
        path.write_text(
            path.read_text().replace(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "actions/checkout@" + "0" * 40,
                1,
            )
        )
        lock_path = root / PINS["LOCK"]
        lock = json.loads(lock_path.read_text())
        lock["sources"][SOURCE] = hashlib.sha256(path.read_bytes()).hexdigest()
        lock["actions"]["actions/checkout"]["sha"] = "0" * 40
        lock_path.write_text(json.dumps(lock))
        self.assertTrue(
            any(
                "immutable migration snapshot" in error
                for error in PINS["validate_source"](root, SOURCE)
            )
        )
        self.assertTrue(
            any(
                "immutable migration snapshot" in error
                for error in self.canonical_findings(root)
            )
        )

    def test_protected_runner_and_permission_changes_are_rejected(self):
        root = self.fixture()
        path = root / SOURCE
        path.write_text(
            path.read_text().replace("protected-exact-head-nginx", "ubuntu-26.04")
        )
        self.assertTrue(PINS["validate_source"](root, SOURCE))
        self.assertTrue(
            any(
                SOURCE in error and "reviewed migration contract" in error
                for error in self.canonical_findings(root)
            )
        )

    def test_unknown_source_path_cannot_borrow_the_integration_authority(self):
        root = self.fixture()
        unknown = ".github/workflows/connector-unregistered.yml"
        (root / unknown).write_bytes((root / SOURCE).read_bytes())
        self.assertTrue(
            any(
                "closed integration registry" in error
                for error in PINS["validate_source"](root, unknown)
            )
        )
        self.assertTrue(
            any(
                unknown in error and "CI_ACTION_CHECKOUT_REPOSITORY" in error
                for error in self.canonical_findings(root)
            )
        )

    def test_current_amendments_retain_exact_immutable_migration_anchors(self):
        reviewed = {
            LIGHTTPD_NAMESPACE_AMENDED: (
                "e3ce730eac85162fcf68dfda70ecf6f84407cee5469dc72f332761c1df0b824f",
                "1da61526058b9e236f7f0c4b110888cfa397eef09c936ed6973caf01f1a490dc",
            ),
            MATRIX_AMENDED: (
                "8b3ffdefc58a7a729e1183e2ea8373ef8a837dd22e04cb267017db8db7675ecb",
                "7debcbce070b0ffa06a6708f5ad2268798b8cef88e814e2c433148b6e7bb8bb0",
            ),
            AMENDED: (
                "748352eec501d6c8220cb64b405ebbd5ba1e6e2aa10d265d59610894685372c3",
                "42059a37b06afa405d2ff5fc1331a50bb506bd07da92b10511935c0d30e77a2f",
            ),
            NO_CRS_AMENDED: (
                "8e3b30d2fadb3ff858dd2d75dc55f0af48109696f6786c2fbdbcf3e27812cd41",
                "f37ed00e70f05bec2fdda0fe34dca61a623aafd7db2e7268adf2e5cb6d0b887b",
            ),
            AGGREGATE_AMENDED: (
                "ee594515c0485bdfe396bc104434f6b843bc77791da07cf9a09556b079551c7d",
                "ef666c21eae5bfcc29ed0dcd744c4aa55560fef177affcd0d5bd0854d6c0a267",
            ),
            RESOLVE_PROFILE_AMENDED: (
                "9f5fb5ac38a7de64b967ffbef083bab9dc7556d12c0ffce5c3596ba7b15b7e75",
                "ac2453e53f85fd7c73d097626bb92af8e5be6c7157ef0cc123b6b483628a6ab5",
            ),
            CRS_AGGREGATE_AMENDED: (
                "00d7026f0d1d807f45883d3bfca1e7ab6afad7d4fa9971f4bcff7850e13e812b",
                "0a5246728a92e0d1277d45d9ce1222aff8d225d1c09f5f710be6e7ea1b3666d0",
            ),
            HAPROXY_STRUCTURE_AMENDED: (
                "f02d66fca9774d7e5f05f015b1d16234c564724fe78fe365786bfe62917dd660",
                "8db4e858603d26f0a0ef294e7369ca634dfcec78530030c5de6ea799f7d5caf1",
            ),
            LIGHTTPD_CONTRACT_AMENDED: (
                "8b7895c9b732826d8a3401b968960e2e07fb688d0258694dd1d657fc181e3048",
                "5235c2906c0d05eff4e67e85b5f1022b96b1ef12227eb6fc98176e824a7ab18c",
            ),
        }
        reviewed[
            ".github/actions/connector-ci/open-connectors-smoke/open-connectors-smoke/action.yml"
        ] = (
            "e9e165a97f5e19c3f538a3a35de6c51757b596f6a31280edb481aea4c2dcb91e",
            "a56c86280cc5d8c51864356028cb28d5a34e57a63f4ff7941b0c158cf40bfed7",
        )
        reviewed[
            ".github/actions/connector-ci/test-nginx-exact-head/nginx-exact-head/action.yml"
        ] = (
            "2fbf70e6497ca8d7b11ff322b8ccc8a17216db95b3d085d1b254e53c2a9dc0d5",
            "c13703fa02ee4f00d9f86df2d959a8c633e2f98240123cd386aefa18dc33111e",
        )
        amendments = PINS["REVIEWED_CURRENT_SOURCE_AMENDMENTS"]
        self.assertEqual(set(amendments), set(reviewed))
        lock = PINS["load_lock"](ROOT)
        self.assertEqual(len(lock["sources"]), 24)
        for relative, (baseline, current) in reviewed.items():
            with self.subTest(source=relative):
                self.assertEqual(lock["sources"][relative], baseline)
                self.assertEqual(amendments[relative]["baseline_sha256"], baseline)
                self.assertEqual(amendments[relative]["current_sha256"], current)
                self.assertEqual(PINS["validate_source"](ROOT, relative), [])

    def run_no_crs_build_step(self, connector):
        """Run the reviewed build step with a recording make stand-in."""
        source = (ROOT / NO_CRS_AMENDED).read_text()
        marker = "    - name: Build connector\n"
        self.assertEqual(source.count(marker), 1)
        step = source.split(marker, 1)[1].split("\n    - name:", 1)[0]
        self.assertIn("      shell: bash -e {0}\n", step)
        script = textwrap.dedent(step.split("      run: |\n", 1)[1])
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        tools = base / "bin"
        tools.mkdir()
        record = base / "make.env"
        fake_make = tools / "make"
        fake_make.write_text(
            "#!/bin/sh\n"
            "{ printf 'ARGS=%s\\n' \"$*\"; env | grep '^LIGHTTPD_' || :; }"
            ' > "$MAKE_RECORD"\n'
        )
        fake_make.chmod(0o700)
        environment = {
            "PATH": f"{tools}:/usr/bin:/bin",
            "HOME": str(base),
            "CONNECTOR": connector,
            "FRAMEWORK_ROOT": str(ROOT),
            "BUILD_ROOT": str(base / "build"),
            "VERIFIED_RUN_ROOT": str(base / "run"),
            "CONNECTOR_COMPONENT_CACHE": str(base / "cache"),
            "MAKE_RECORD": str(record),
        }
        subprocess.run(
            ["bash", "-e", "-c", script], cwd=base, env=environment, check=True
        )
        recorded = dict(
            line.split("=", 1)
            for line in record.read_text().splitlines()
            if "=" in line
        )
        return base, recorded

    def test_no_crs_build_step_exports_staged_lighttpd_paths(self):
        base, recorded = self.run_no_crs_build_step("lighttpd")
        self.assertEqual(recorded["ARGS"], "build-lighttpd")
        connector_build = f"{base}/build/lighttpd-connector"
        source_dir = recorded["LIGHTTPD_SOURCE_DIR"]
        self.assertTrue(source_dir.startswith(f"{connector_build}/src/lighttpd-"))
        self.assertTrue(
            recorded["LIGHTTPD_BUILD_ROOT"].startswith(
                f"{connector_build}/build/lighttpd-"
            )
        )
        self.assertEqual(recorded["LIGHTTPD_INCLUDE_DIR"], f"{source_dir}/src")
        self.assertEqual(recorded["LIGHTTPD_MODULE_DIR"], f"{connector_build}/modules")

    def test_no_crs_build_step_keeps_other_connectors_unchanged(self):
        for connector in ("apache", "nginx", "haproxy"):
            with self.subTest(connector=connector):
                _, recorded = self.run_no_crs_build_step(connector)
                self.assertEqual(recorded, {"ARGS": f"build-{connector}"})

    def test_current_source_rejects_removed_apache_diagnostics(self):
        root = self.fixture()
        path = root / AMENDED
        current = path.read_text()
        block = (
            "        path: |\n"
            "          ${{ env.VERIFIED_RUN_ROOT }}/failure-receipt.json\n"
            "          ${{ env.VERIFIED_RUN_ROOT }}/apache-build-failure\n"
        )
        self.assertEqual(current.count(block), 1)
        mutated = current.replace(
            block, "        path: ${{ env.VERIFIED_RUN_ROOT }}/failure-receipt.json\n"
        )
        path.write_text(mutated)
        self.assertTrue(
            any(
                "reviewed migration contract" in finding
                for finding in PINS["validate_source"](root, AMENDED)
            )
        )

    def test_amendment_cannot_broaden_paths_or_change_security_boundaries(self):
        root = self.fixture()
        path = root / AMENDED
        original = path.read_text()
        mutations = (
            (
                "${{ env.VERIFIED_RUN_ROOT }}/apache-build-failure",
                "${{ env.VERIFIED_RUN_ROOT }}",
            ),
            (
                "${{ env.VERIFIED_RUN_ROOT }}/apache-build-failure",
                "${{ env.VERIFIED_RUN_ROOT }}/apache-build-failure\n          /etc",
            ),
            ("steps.runtime.outcome != 'success'", "true"),
            (
                "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                "actions/upload-artifact@" + "0" * 40,
            ),
        )
        for before, after in mutations:
            with self.subTest(mutation=before):
                self.assertIn(before, original)
                path.write_text(original.replace(before, after, 1))
                self.assertTrue(PINS["validate_source"](root, AMENDED))
        path.write_text(original)
        self.assertEqual(PINS["validate_source"](root, AMENDED), [])

    def test_current_amendment_rejects_wrong_immutable_baseline_anchor(self):
        root = self.fixture()
        namespace = PINS["validate_source"].__globals__
        for relative in PINS["REVIEWED_CURRENT_SOURCE_AMENDMENTS"]:
            wrong = dict(
                PINS["REVIEWED_CURRENT_SOURCE_AMENDMENTS"][relative],
                baseline_sha256="0" * 64,
            )
            with (
                self.subTest(source=relative),
                patch.dict(
                    namespace["REVIEWED_CURRENT_SOURCE_AMENDMENTS"], {relative: wrong}
                ),
            ):
                self.assertTrue(
                    any(
                        "amendment baseline" in error
                        for error in PINS["validate_source"](root, relative)
                    )
                )
