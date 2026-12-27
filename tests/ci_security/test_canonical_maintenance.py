"""Focused no-network tests for the shared canonical maintenance resolver."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from copy import deepcopy
import importlib.util
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "canonical_maintenance_test_target", ROOT / "ci/tools/canonical_maintenance.py"
)
assert SPEC is not None
assert SPEC.loader is not None
MAINTENANCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MAINTENANCE)


def entries(values: dict[str, str]) -> dict[str, SimpleNamespace]:
    return {name: SimpleNamespace(resolved=value) for name, value in values.items()}


class FakeChecker:
    class UpstreamError(RuntimeError):
        pass

    class UpstreamBlocked(RuntimeError):
        pass

    class UpstreamUnknown(RuntimeError):
        pass

    def __init__(self, commits: dict[str, str]) -> None:
        self.commits = commits

    def resolve_github_peeled_commit(
        self, _client: object, _repository: str, tag: str
    ) -> str:
        return self.commits[tag]


class FakeListClient:
    def __init__(self, releases: list[dict[str, object]]) -> None:
        self.releases = releases

    def get_json_list(self, _url: str) -> list[dict[str, object]]:
        return self.releases


class FakePyPiClient:
    def __init__(self, payload: Mapping[str, object]) -> None:
        self.payload = dict(payload)

    def get_json(self, _url: str) -> dict[str, object]:
        return self.payload


class CanonicalMaintenanceTests(unittest.TestCase):
    def test_plan_markdown_includes_bounded_inert_failure_reasons(self) -> None:
        unsafe = "<script>bad</script>|`[link](url)\n::error::\x1b[31m" + "x" * 300
        cause = "ModuleNotFoundError: No module named 'modsecurity_test_framework'"
        with mock.patch.object(
            MAINTENANCE.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                [],
                1,
                stdout="generator started\n",
                stderr="Traceback (most recent call last):\n"
                + "frame details\n" * 30
                + cause
                + "\n\n",
            ),
        ):
            failure = MAINTENANCE.generated_view_status(ROOT)[-2]
        plan = {
            "maintenance_outcome": "fatal",
            "scope": {"mode": "all"},
            "component_results": [
                {
                    "scope": "runtime-source",
                    "component_name": "CRS",
                    "current": "4.0.0",
                    "latest_compatible": "",
                    "latest_upstream": "",
                    "status": "blocked",
                    "message": "upstream lookup failed",
                }
            ],
            "safe_updates": [],
            "manual_reviews": [],
            "generated_view_status": [
                failure,
                {
                    "name": "crs-contract-views",
                    "status": "blocked",
                    "message": unsafe,
                },
            ],
        }
        plan["plan_sha256"] = hashlib.sha256(
            MAINTENANCE._canonical_json(plan)
        ).hexdigest()
        rendered = MAINTENANCE.render_plan_markdown(plan)
        self.assertIn("upstream lookup failed", rendered)
        self.assertIn("ModuleNotFoundError: No module named", rendered)
        self.assertIn("modsecurity&#95;test&#95;framework", rendered)
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", rendered)
        self.assertIn("&#124;&#96;&#91;link&#93;", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("x" * 241, rendered)
        self.assertIn("- Outcome: `fatal`", rendered)
        self.assertEqual(MAINTENANCE.validate_plan_digest(plan), plan["plan_sha256"])

    def test_go_ftw_ignores_drafts_and_keeps_derived_aliases_out_of_updates(
        self,
    ) -> None:
        current_commit = "a" * 40
        patch_commit = "b" * 40
        major_commit = "c" * 40
        checker = FakeChecker(
            {"v2.2.0": current_commit, "v2.2.1": patch_commit, "v3.0.0": major_commit}
        )
        client = FakeListClient(
            [
                {"tag_name": "v2.2.1", "draft": False, "prerelease": False},
                {"tag_name": "v2.2.2", "draft": True, "prerelease": False},
                {"tag_name": "v2.3.0-rc.1", "draft": False, "prerelease": True},
                {"tag_name": "v3.0.0", "draft": False, "prerelease": False},
            ]
        )
        result, reviews = MAINTENANCE.resolve_git_release_component(
            checker,
            client,
            entries(
                {
                    "GO_FTW_SOURCE_URL": "https://github.com/coreruleset/go-ftw",
                    "GO_FTW_RELEASE_TAG": "v2.2.0",
                    "GO_FTW_GIT_REF": "v2.2.0",
                    "GO_FTW_PROMPT_EXPECTED_LATEST": "v2.2.0",
                    "GO_FTW_APPROVED_COMMIT": current_commit,
                }
            ),
            component_id="go-ftw",
            component_name="Go-FTW",
            source_variable="GO_FTW_SOURCE_URL",
            tag_variable="GO_FTW_RELEASE_TAG",
            ref_variable="GO_FTW_GIT_REF",
            commit_variable="GO_FTW_APPROVED_COMMIT",
            aliases=("GO_FTW_PROMPT_EXPECTED_LATEST",),
            automatic_policy="same_major",
        )
        self.assertEqual(result["status"], "outdated")
        self.assertEqual(
            result["updates"],
            [
                {"variable": "GO_FTW_RELEASE_TAG", "old": "v2.2.0", "new": "v2.2.1"},
                {
                    "variable": "GO_FTW_APPROVED_COMMIT",
                    "old": current_commit,
                    "new": patch_commit,
                },
            ],
        )
        self.assertEqual(
            reviews[0]["review_key"], "go-ftw:major_version_transition:3.0"
        )
        self.assertTrue(reviews[0]["automatic_update_also_available"])

    def test_albedo_zero_minor_transition_is_a_review_with_safe_patch(self) -> None:
        commits = {"v0.3.0": "a" * 40, "v0.3.1": "b" * 40, "v0.4.0": "c" * 40}
        result, reviews = MAINTENANCE.resolve_git_release_component(
            FakeChecker(commits),
            FakeListClient(
                [
                    {"tag_name": tag, "draft": False, "prerelease": False}
                    for tag in commits
                ]
            ),
            entries(
                {
                    "ALBEDO_SOURCE_URL": "https://github.com/coreruleset/albedo",
                    "ALBEDO_RELEASE_TAG": "v0.3.0",
                    "ALBEDO_GIT_REF": "v0.3.0",
                    "ALBEDO_PROMPT_EXPECTED_LATEST": "v0.3.0",
                    "ALBEDO_APPROVED_COMMIT": commits["v0.3.0"],
                }
            ),
            component_id="albedo",
            component_name="Albedo",
            source_variable="ALBEDO_SOURCE_URL",
            tag_variable="ALBEDO_RELEASE_TAG",
            ref_variable="ALBEDO_GIT_REF",
            commit_variable="ALBEDO_APPROVED_COMMIT",
            aliases=("ALBEDO_PROMPT_EXPECTED_LATEST",),
            automatic_policy="zero_same_minor",
        )
        self.assertEqual(result["updates"][0]["new"], "v0.3.1")
        self.assertEqual(reviews[0]["review_kind"], "minor_version_transition")
        self.assertEqual(reviews[0]["candidate_identity"]["tag"], "v0.4.0")

    def test_pyyaml_update_is_an_atomic_artifact_platform_digest_tuple(self) -> None:
        current_wheel = (
            "pyyaml-6.0.3-cp314-cp314-"
            "manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl"
        )
        candidate_wheel = current_wheel.replace("6.0.3", "6.0.4")
        payload: dict[str, object] = {
            "releases": {
                "6.0.3": [{"filename": current_wheel, "digests": {"sha256": "a" * 64}}],
                "6.0.4": [
                    {"filename": candidate_wheel, "digests": {"sha256": "b" * 64}}
                ],
            }
        }
        result, reviews = MAINTENANCE.resolve_pyyaml(
            entries(
                {
                    "CI_CANONICAL_PYTHON_VERSION": "3.14.6",
                    "CI_CANONICAL_PYYAML_VERSION": "6.0.3",
                    "CI_CANONICAL_PYYAML_ARTIFACT": current_wheel,
                    "CI_CANONICAL_PYYAML_PLATFORM": current_wheel.removesuffix(
                        ".whl"
                    ).rsplit("-", 1)[-1],
                    "CI_CANONICAL_PYYAML_SHA256": "a" * 64,
                }
            ),
            FakePyPiClient(payload),
        )
        self.assertEqual(result["status"], "outdated")
        self.assertEqual(
            {update["variable"] for update in result["updates"]},
            {
                "CI_CANONICAL_PYYAML_VERSION",
                "CI_CANONICAL_PYYAML_ARTIFACT",
                "CI_CANONICAL_PYYAML_PLATFORM",
                "CI_CANONICAL_PYYAML_SHA256",
            },
        )
        self.assertEqual(reviews, [])

    def test_node_uses_the_latest_stable_release_across_major_lines(self) -> None:
        result, reviews = MAINTENANCE.resolve_node(
            entries({"CI_CANONICAL_NODE_VERSION": "24.19.0"}),
            FakeListClient(
                [
                    {"version": "v24.20.0"},
                    {"version": "v25.0.0"},
                    {"version": "v26.0.0-rc.1"},
                    {"version": "not-a-release"},
                ]
            ),
        )

        self.assertEqual(result["status"], "outdated")
        self.assertEqual(result["latest_upstream"], "25.0.0")
        self.assertEqual(result["latest_compatible"], "25.0.0")
        self.assertEqual(
            result["updates"],
            [
                {
                    "variable": "CI_CANONICAL_NODE_VERSION",
                    "old": "24.19.0",
                    "new": "25.0.0",
                }
            ],
        )
        self.assertEqual(result["details"]["update_policy"], "latest_stable")
        self.assertEqual(reviews, [])

    def source_pyyaml_fixture(
        self,
    ) -> tuple[dict[str, str], dict[str, dict[str, list[dict[str, object]]]]]:
        artifact = "pyyaml-6.0.3.tar.gz"
        source: dict[str, object] = {
            "filename": artifact,
            "packagetype": "sdist",
            "yanked": False,
            "digests": {"sha256": "a" * 64},
            "url": "https://files.pythonhosted.org/packages/aa/bb/pyyaml-6.0.3.tar.gz",
        }
        values = {
            "CI_CANONICAL_PYTHON_VERSION": "3.15.2",
            "CI_CANONICAL_PYYAML_VERSION": "6.0.3",
            "CI_CANONICAL_PYYAML_ARTIFACT": artifact,
            "CI_CANONICAL_PYYAML_PLATFORM": "source-pure-python",
            "CI_CANONICAL_PYYAML_SHA256": "a" * 64,
        }
        return values, {"releases": {"6.0.3": [source]}}

    def test_reviewed_pyyaml_source_is_current_without_automatic_updates(self):
        values, payload = self.source_pyyaml_fixture()
        result, reviews = MAINTENANCE.resolve_pyyaml(
            entries(values), FakePyPiClient(payload)
        )
        self.assertEqual(result["status"], "current")
        self.assertEqual(result["updates"], [])
        self.assertEqual(result["details"]["update_policy"], "manual_only")
        self.assertEqual(reviews, [])

    def test_new_source_releases_require_manual_backend_and_artifact_review(self):
        for candidate in ("6.0.4", "6.1.0", "7.0.0"):
            with self.subTest(candidate=candidate):
                values, payload = self.source_pyyaml_fixture()
                payload["releases"][candidate] = [{"filename": "new-layout.tar.gz"}]
                result, reviews = MAINTENANCE.resolve_pyyaml(
                    entries(values), FakePyPiClient(payload)
                )
                self.assertEqual(result["status"], "current")
                self.assertEqual(result["updates"], [])
                self.assertEqual(result["latest_compatible"], "6.0.3")
                self.assertEqual(result["latest_upstream"], candidate)
                self.assertEqual(len(reviews), 1)
                self.assertEqual(
                    reviews[0]["review_kind"], "artifact_layout_transition"
                )
                self.assertFalse(reviews[0]["automatic_update_also_available"])
                self.assertIn("build-backend", reviews[0]["reason"])

    def test_pyyaml_source_provenance_is_fail_closed(self):
        values, payload = self.source_pyyaml_fixture()
        mutations = (
            ("filename", "different.tar.gz"),
            ("packagetype", "bdist_wheel"),
            ("yanked", True),
            ("yanked", "false"),
            ("digests", {"sha256": "b" * 64}),
            ("url", "https://evil.invalid/pyyaml-6.0.3.tar.gz"),
        )
        for field, invalid in mutations:
            with self.subTest(field=field, invalid=invalid):
                changed = deepcopy(payload)
                changed["releases"]["6.0.3"][0][field] = invalid
                result, reviews = MAINTENANCE.resolve_pyyaml(
                    entries(values), FakePyPiClient(changed)
                )
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["updates"], [])
                self.assertEqual(reviews, [])
        for variable, invalid in (
            ("CI_CANONICAL_PYYAML_PLATFORM", "manylinux_x86_64"),
            ("CI_CANONICAL_PYTHON_VERSION", "3.14.10"),
            ("CI_CANONICAL_PYTHON_VERSION", "3.15.1\u0660"),
            ("CI_CANONICAL_PYYAML_ARTIFACT", "pyyaml-6.0.3.zip"),
        ):
            with self.subTest(variable=variable):
                changed_values = dict(values, **{variable: invalid})
                result, _ = MAINTENANCE.resolve_pyyaml(
                    entries(changed_values), FakePyPiClient(payload)
                )
                self.assertEqual(result["status"], "blocked")

    def test_osv_baselines_are_manual_only_and_bound_to_historical_python_lines(self):
        values = {
            "CI_OSV_LEGACY_BASE_SHA": "a" * 40,
            "CI_OSV_LEGACY_BASE_VERSION": "3.13.7",
            "CI_OSV_PY314_BASE_SHA": "b" * 40,
            "CI_OSV_PY314_MAINTENANCE_BASE_SHA": "c" * 40,
            "CI_OSV_PY314_TOOLING_BASE_SHA": "d" * 40,
            "CI_OSV_PY314_BASE_VERSION": "3.14.10",
        }
        result = MAINTENANCE.resolve_osv_compatibility(entries(values))
        self.assertEqual(result["status"], "current")
        self.assertEqual(result["updates"], [])
        self.assertEqual(result["details"]["update_policy"], "manual_only")
        self.assertEqual(len(result["details"]["baselines"]), 4)
        self.assertEqual(
            result["details"]["baselines"]["3.14-maintenance"],
            {"sha": "c" * 40, "version": "3.14.10"},
        )
        self.assertEqual(
            result["details"]["baselines"]["3.14-tooling"],
            {"sha": "d" * 40, "version": "3.14.10"},
        )
        for variable, invalid in (
            ("CI_OSV_PY314_TOOLING_BASE_SHA", "A" * 40),
            ("CI_OSV_PY314_TOOLING_BASE_SHA", "d" * 39),
            ("CI_OSV_PY314_BASE_SHA", "A" * 40),
            ("CI_OSV_PY314_MAINTENANCE_BASE_SHA", "A" * 40),
            ("CI_OSV_PY314_MAINTENANCE_BASE_SHA", "c" * 39),
            ("CI_OSV_PY314_BASE_VERSION", "3.15.2"),
            ("CI_OSV_LEGACY_BASE_VERSION", "3.14.10"),
            ("CI_OSV_PY314_BASE_VERSION", "3.14.10rc1"),
        ):
            with self.subTest(variable=variable):
                changed = dict(values, **{variable: invalid})
                self.assertEqual(
                    MAINTENANCE.resolve_osv_compatibility(entries(changed))["status"],
                    "blocked",
                )

    def test_node_blocks_when_only_prerelease_or_malformed_records_exist(self) -> None:
        result, reviews = MAINTENANCE.resolve_node(
            entries({"CI_CANONICAL_NODE_VERSION": "24.19.0"}),
            FakeListClient(
                [
                    {"version": "v25.0.0-rc.1"},
                    {"version": "not-a-release"},
                ]
            ),
        )

        self.assertEqual(result["status"], "blocked")
        self.assertIn("no stable numeric releases", result["message"])
        self.assertEqual(reviews, [])

    def test_dynamic_ci_group_coverage_rejects_an_incomplete_tool_tuple(self) -> None:
        def resolve_groups() -> object:
            return MAINTENANCE._groups(
                entries(
                    {
                        "CI_SECURITY_TOOL_EXAMPLE_REPOSITORY": "owner/example",
                        "CI_SECURITY_TOOL_EXAMPLE_VERSION": "v1.0.0",
                    }
                ),
                MAINTENANCE.TOOL_GROUP_RE,
                {"REPOSITORY", "VERSION", "COMMIT", "ASSET_NAME", "SHA256"},
                "CI_SECURITY_TOOL_",
            )

        with self.assertRaises(MAINTENANCE.MaintenanceError):
            resolve_groups()

    def test_derived_ci_tool_asset_is_rechecked_after_its_version_change(self) -> None:
        checker = MAINTENANCE.load_runtime_checker(ROOT)
        lines = [
            'CI_SECURITY_TOOL_SCORECARD_VERSION="v1.0.0"',
            'CI_SECURITY_TOOL_SCORECARD_ASSET_NAME="scorecard_${CI_SECURITY_TOOL_SCORECARD_VERSION#v}_linux_amd64.tar.gz"',
        ]
        parsed = checker.parse_common_lines(lines)
        candidate = MAINTENANCE._candidate_entries_after_updates(
            checker,
            lines,
            parsed,
            [
                {
                    "variable": "CI_SECURITY_TOOL_SCORECARD_VERSION",
                    "old": "v1.0.0",
                    "new": "v1.0.1",
                }
            ],
        )
        self.assertEqual(
            candidate["CI_SECURITY_TOOL_SCORECARD_ASSET_NAME"].resolved,
            "scorecard_1.0.1_linux_amd64.tar.gz",
        )

    def test_codeql_action_uses_a_numeric_release_page_for_major_review(self) -> None:
        current = "v4.37.6"
        current_commit = "a" * 40
        compatible = "v4.37.7"
        compatible_commit = "b" * 40
        upstream = "v5.0.0"
        release_page = (
            "https://api.github.com/repos/github/codeql-action/releases?per_page=100"
        )
        identity = SimpleNamespace(slug="github/codeql-action")
        updater = SimpleNamespace(
            ACTION_RELEASE_RESOLUTION_LATEST="latest-release",
            ACTION_RELEASE_RESOLUTION_SAME_MAJOR="same-major-release",
            release_identity=lambda *_args, **_kwargs: identity,
            action_release_resolution=lambda _record, _name: "same-major-release",
            release_tag_commit=lambda _identity, tag: {
                current: current_commit,
                compatible: compatible_commit,
            }[tag],
            latest_release=lambda _identity: (_ for _ in ()).throw(
                AssertionError("CodeQL must not use releases/latest")
            ),
            release_page_url=lambda _identity: release_page,
            latest_stable_action_release=lambda _identity: {"tag_name": upstream},
            latest_same_major_action_release=lambda _identity, _current: {
                "tag_name": compatible
            },
            stable_release_tag=lambda release, _description: release["tag_name"],
        )
        fields = {
            "REPOSITORY": "CI_ACTION_CODEQL_REPOSITORY",
            "VERSION": "CI_ACTION_CODEQL_VERSION",
            "COMMIT": "CI_ACTION_CODEQL_COMMIT",
        }
        result, reviews = MAINTENANCE._resolve_action_pin(
            entries(
                {
                    fields["REPOSITORY"]: "github/codeql-action",
                    fields["VERSION"]: current,
                    fields["COMMIT"]: current_commit,
                }
            ),
            updater,
            {
                "actions": {
                    "github/codeql-action": {
                        "name": "github/codeql-action",
                        "version": current,
                        "immutable_commit": current_commit,
                        "release_resolution": "same-major-release",
                    }
                }
            },
            "CODEQL",
            fields,
        )

        self.assertEqual(result["status"], "outdated")
        self.assertEqual(result["latest_compatible"], compatible)
        self.assertEqual(result["latest_upstream"], upstream)
        self.assertEqual(result["source"], release_page)
        self.assertEqual(
            result["updates"],
            [
                {
                    "variable": "CI_ACTION_CODEQL_VERSION",
                    "old": current,
                    "new": compatible,
                },
                {
                    "variable": "CI_ACTION_CODEQL_COMMIT",
                    "old": current_commit,
                    "new": compatible_commit,
                },
            ],
        )
        self.assertEqual(reviews[0]["review_kind"], "major_version_transition")
        self.assertEqual(reviews[0]["latest_upstream"], upstream)
        self.assertEqual(
            reviews[0]["evidence_urls"],
            ["https://github.com/github/codeql-action/releases"],
        )

    def test_require_root_rejects_a_symlinked_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            real_root = parent / "real"
            common = real_root / "ci/lib/common.sh"
            common.parent.mkdir(parents=True)
            common.write_text(
                'CI_CANONICAL_PYTHON_VERSION="3.14.6"\n', encoding="utf-8"
            )
            symlink_root = parent / "linked"
            symlink_root.symlink_to(real_root, target_is_directory=True)
            with self.assertRaisesRegex(MAINTENANCE.MaintenanceError, "symlink"):
                MAINTENANCE.require_root(symlink_root)

    def test_maintenance_test_views_follow_catalog_after_crs_views_in_both_modes(
        self,
    ) -> None:
        for write in (False, True):
            with (
                self.subTest(write=write),
                mock.patch.object(
                    MAINTENANCE.subprocess,
                    "run",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, stdout="", stderr="")
                        for _ in range(4)
                    ]
                    + [
                        subprocess.CompletedProcess(
                            [],
                            1,
                            stdout="",
                            stderr="framework contract catalog is stale",
                        ),
                        subprocess.CompletedProcess(
                            [], 1, stdout="", stderr="maintenance test views are stale"
                        ),
                    ],
                ) as run,
            ):
                statuses = MAINTENANCE.generated_view_status(ROOT, write=write)
            self.assertEqual(
                [item["name"] for item in statuses][-3:],
                [
                    "crs-contract-views",
                    "framework-contract-catalog",
                    "maintenance-test-views",
                ],
            )
            self.assertEqual(statuses[-2]["status"], "blocked")
            self.assertIn("catalog is stale", statuses[-2]["message"])
            self.assertEqual(statuses[-1]["status"], "blocked")
            self.assertIn("test views are stale", statuses[-1]["message"])
            self.assertEqual(
                run.call_args_list[-2],
                mock.call(
                    [
                        MAINTENANCE.sys.executable,
                        str(ROOT / "ci/tools/generate-framework-contract-catalog.py"),
                        *([] if write else ["--check"]),
                    ],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                    text=True,
                ),
            )
            self.assertEqual(
                run.call_args_list[-1],
                mock.call(
                    [
                        MAINTENANCE.sys.executable,
                        str(ROOT / "ci/tools/sync-maintenance-test-views.py"),
                        "--write" if write else "--check",
                        "--root",
                        str(ROOT),
                    ],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                    text=True,
                ),
            )
        for path in (
            MAINTENANCE.MAINTENANCE_INVENTORY_PATH,
            MAINTENANCE.MAINTENANCE_ARCHIVE_PATH,
        ):
            self.assertIn(path, MAINTENANCE.GENERATED_VIEW_PATHS)
            self.assertIn(path, MAINTENANCE.ALLOWED_AUTOMATIC_PATHS)
        self.assertIn(
            MAINTENANCE.FRAMEWORK_CONTRACT_CATALOG_PATH,
            MAINTENANCE.GENERATED_VIEW_PATHS,
        )
        self.assertIn(
            MAINTENANCE.FRAMEWORK_CONTRACT_CATALOG_PATH,
            MAINTENANCE.ALLOWED_AUTOMATIC_PATHS,
        )

    def test_native_workflow_publisher_outputs_have_exact_transaction_authority(
        self,
    ) -> None:
        updater = MAINTENANCE.load_workflow_tool_updater(ROOT)
        self.assertEqual(
            updater.ALLOWED_UPDATE_PATHS - MAINTENANCE.ALLOWED_AUTOMATIC_PATHS,
            frozenset(),
        )
        self.assertTrue(
            updater.INTEGRATION_READONLY_INPUT_PATHS.isdisjoint(
                MAINTENANCE.ALLOWED_AUTOMATIC_PATHS
            )
        )
        for neighbor in (
            ".github/workflows/ci-findings-regressions-foreign.yml",
            ".github/workflows/ci-findings-regressions.yaml",
            ".github/workflows/connector-protected-nginx-exact-head.yml",
        ):
            with self.subTest(path=neighbor):
                self.assertNotIn(neighbor, MAINTENANCE.ALLOWED_AUTOMATIC_PATHS)
                with (
                    mock.patch.object(
                        MAINTENANCE, "_git_output", return_value=neighbor + "\n"
                    ),
                    mock.patch.object(MAINTENANCE, "_atomic_restore") as restore,
                    self.assertRaisesRegex(MAINTENANCE.MaintenanceError, "unsafe path"),
                ):
                    MAINTENANCE._rollback_allowed_views(ROOT, {})
                restore.assert_not_called()

    def test_actual_action_pin_projection_covers_the_findings_workflow(self) -> None:
        generator = MAINTENANCE._load_module(
            ROOT,
            "sync-canonical-workflow-pins.py",
            "canonical_workflow_projection_test",
        )
        values = generator.source_common(ROOT)
        values["CI_ACTION_CHECKOUT_COMMIT"] = "a" * 40
        errors, outputs = generator.workflow_values(ROOT, values)
        self.assertEqual(errors, [])
        paths = {str(path.relative_to(ROOT)) for path, _ in outputs}
        self.assertIn(".github/workflows/ci-findings-regressions.yml", paths)
        self.assertIn(".github/workflows/on-demand-execution-slices.yml", paths)
        self.assertEqual(len(paths), 18)
        self.assertTrue(paths.issubset(MAINTENANCE.ALLOWED_AUTOMATIC_PATHS))

    def test_findings_workflow_projection_is_applied_and_rolled_back_transactionally(
        self,
    ) -> None:
        checker = SimpleNamespace(
            UpdateChange=lambda **values: SimpleNamespace(**values),
            parse_common=lambda path: (
                ["PIN=old"],
                {"PIN": SimpleNamespace(default="old", line=1)},
            ),
            apply_updates=lambda path, lines, changes: path.write_bytes(b"PIN=new\n"),
        )
        for outcome in ("success", "write-failure", "check-failure"):
            with (
                self.subTest(outcome=outcome),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                for relative in MAINTENANCE.ALLOWED_AUTOMATIC_PATHS:
                    (root / relative).parent.mkdir(parents=True, exist_ok=True)
                common = root / "ci/lib/common.sh"
                workflow = root / ".github/workflows/ci-findings-regressions.yml"
                for path, body in (
                    (common, b"PIN=old\n"),
                    (workflow, b"original workflow\n"),
                ):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(body)
                for args in (
                    ("init", "--quiet"),
                    ("add", "."),
                    (
                        "-c",
                        "user.name=Fixture",
                        "-c",
                        "user.email=fixture@example.invalid",
                        "commit",
                        "--quiet",
                        "-m",
                        "trusted base",
                    ),
                ):
                    subprocess.run(
                        ["git", *args], cwd=root, check=True, capture_output=True
                    )
                plan = {
                    "maintenance_outcome": "safe_updates",
                    "safe_updates": [{"variable": "PIN", "old": "old", "new": "new"}],
                    "source_common_sha256": hashlib.sha256(b"PIN=old\n").hexdigest(),
                    "candidate_common_sha256": hashlib.sha256(b"PIN=new\n").hexdigest(),
                }
                plan["plan_sha256"] = hashlib.sha256(
                    MAINTENANCE._canonical_json(plan)
                ).hexdigest()

                def generate(_root, *, write):
                    if write:
                        workflow.write_bytes(b"updated workflow\n")
                    blocked = outcome == ("write-failure" if write else "check-failure")
                    return [
                        {
                            "name": "canonical-workflow-pins",
                            "status": "blocked" if blocked else "current",
                        }
                    ]

                with (
                    mock.patch.object(
                        MAINTENANCE, "load_runtime_checker", return_value=checker
                    ),
                    mock.patch.object(
                        MAINTENANCE, "generated_view_status", side_effect=generate
                    ),
                ):
                    if outcome == "success":
                        changed = MAINTENANCE.apply_safe_updates(
                            root, plan, expected_plan_sha256=plan["plan_sha256"]
                        )
                        self.assertEqual(
                            set(changed),
                            {
                                MAINTENANCE.COMMON_SH_PATH,
                                str(workflow.relative_to(root)),
                            },
                        )
                        self.assertEqual(common.read_bytes(), b"PIN=new\n")
                        self.assertEqual(workflow.read_bytes(), b"updated workflow\n")
                    else:
                        with self.assertRaisesRegex(
                            MAINTENANCE.MaintenanceError, "generated.view"
                        ):
                            MAINTENANCE.apply_safe_updates(
                                root, plan, expected_plan_sha256=plan["plan_sha256"]
                            )
                        self.assertEqual(common.read_bytes(), b"PIN=old\n")
                        self.assertEqual(workflow.read_bytes(), b"original workflow\n")
                        self.assertEqual(
                            MAINTENANCE._git_output(root, "status", "--porcelain=v1"),
                            "",
                        )

    def test_apply_safe_updates_rolls_back_on_generated_view_failure(self) -> None:
        class ApplyChecker:
            class UpdateChange:
                def __init__(self, **kwargs: object) -> None:
                    self.__dict__.update(kwargs)

            @staticmethod
            def parse_common(
                _path: Path,
            ) -> tuple[list[str], dict[str, SimpleNamespace]]:
                return ["PIN=old"], {"PIN": SimpleNamespace(default="old", line=1)}

            @staticmethod
            def apply_updates(
                path: Path, _lines: list[str], _changes: list[object]
            ) -> None:
                path.write_bytes(b"PIN=new\n")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            common = root / "ci/lib/common.sh"
            for relative in MAINTENANCE.ALLOWED_AUTOMATIC_PATHS:
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
            common.write_bytes(b"PIN=old\n")
            catalog = root / MAINTENANCE.FRAMEWORK_CONTRACT_CATALOG_PATH
            catalog.write_bytes(b"original catalog\n")
            inventory = root / MAINTENANCE.MAINTENANCE_INVENTORY_PATH
            inventory.write_bytes(b"original inventory\n")
            archive = root / MAINTENANCE.MAINTENANCE_ARCHIVE_PATH
            archive.write_bytes(b"original archive\n")
            subprocess.run(["git", "init", "--quiet"], cwd=root, check=True)
            subprocess.run(
                [
                    "git",
                    "add",
                    "ci/lib/common.sh",
                    str(catalog.relative_to(root)),
                    str(inventory.relative_to(root)),
                    str(archive.relative_to(root)),
                ],
                cwd=root,
                check=True,
            )
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Canonical Test",
                    "-c",
                    "user.email=canonical-test@example.invalid",
                    "commit",
                    "--quiet",
                    "-m",
                    "initial",
                ],
                cwd=root,
                check=True,
            )
            plan = {
                "maintenance_outcome": "safe_updates",
                "safe_updates": [{"variable": "PIN", "old": "old", "new": "new"}],
                "source_common_sha256": hashlib.sha256(b"PIN=old\n").hexdigest(),
                "candidate_common_sha256": hashlib.sha256(b"PIN=new\n").hexdigest(),
            }
            plan["plan_sha256"] = hashlib.sha256(
                MAINTENANCE._canonical_json(plan)
            ).hexdigest()

            def fail_test_view_generation(_root: Path, *, write: bool):
                self.assertTrue(write)
                catalog.write_bytes(b"partially regenerated catalog\n")
                inventory.write_bytes(b"partially regenerated inventory\n")
                archive.write_bytes(b"partially regenerated archive\n")
                return [{"name": "maintenance-test-views", "status": "blocked"}]

            with (
                mock.patch.object(
                    MAINTENANCE, "load_runtime_checker", return_value=ApplyChecker
                ),
                mock.patch.object(
                    MAINTENANCE,
                    "generated_view_status",
                    side_effect=fail_test_view_generation,
                ),
            ):
                with self.assertRaisesRegex(
                    MAINTENANCE.MaintenanceError, "generated-view synchronization"
                ):
                    MAINTENANCE.apply_safe_updates(
                        root,
                        plan,
                        expected_plan_sha256=plan["plan_sha256"],
                    )
            self.assertEqual(common.read_bytes(), b"PIN=old\n")
            self.assertEqual(catalog.read_bytes(), b"original catalog\n")
            self.assertEqual(inventory.read_bytes(), b"original inventory\n")
            self.assertEqual(archive.read_bytes(), b"original archive\n")
            self.assertEqual(
                subprocess.run(
                    ["git", "status", "--porcelain=v1"],
                    cwd=root,
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout,
                "",
            )

    def test_ci_tool_provider_transition_is_classified_before_release_lookup(
        self,
    ) -> None:
        updater = SimpleNamespace(
            release_identity=lambda _record, _name: SimpleNamespace(
                slug="ossf/scorecard"
            )
        )
        identity, transition = MAINTENANCE._tool_provider_identity(
            updater,
            {
                "name": "scorecard",
                "repository": "ossf/scorecard",
                "version": "v5.5.0",
                "upstream_release": "https://github.com/ossf/scorecard/releases/tag/v5.5.0",
            },
            "scorecard",
            "attacker/scorecard",
        )
        self.assertEqual(identity.slug, "ossf/scorecard")
        self.assertTrue(transition)


if __name__ == "__main__":
    unittest.main()
