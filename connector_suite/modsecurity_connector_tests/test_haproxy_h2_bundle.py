"""Synthetic corruption controls for original H2 bundles; never host evidence."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_test_framework import haproxy_h2_bundle as bundle
from modsecurity_test_framework.connector_context import connector_root, test_root, load_source
from modsecurity_connector_tests import test_haproxy_h2_acceptance as htx_tests
from modsecurity_connector_tests import test_haproxy_spop_h2_acceptance as spop_tests
from connector_suite.adapters.haproxy.harness import haproxy_h2_acceptance as htx
from connector_suite.adapters.haproxy.harness import haproxy_spop_h2_acceptance as spop


class H2BundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.parent, self.framework = connector_root(), test_root()
        self.identities = {"parent_sha": bundle._revision(self.parent, "HEAD"),
                           "framework_sha": bundle._revision(self.framework, "HEAD"),
                           "mrts_sha": bundle._revision(self.framework, "HEAD:tools/MRTS"),
                           "parent_framework_gitlink": bundle._revision(self.parent, "HEAD:modules/ModSecurity-test-Framework")}
        # Synthetic unit fixtures may be built while the implementation is dirty.
        # The real producer/CLI always checks clean current source worktrees.
        self.identity_patch = patch.object(bundle, "source_identities", return_value=self.identities)
        self.identity_patch.start()
        self.addCleanup(self.identity_patch.stop)
        self.builder = load_source(self.framework / "ci/provisioning/prepare-haproxy-h2-test-build.py")
        self.spop_builder = load_source(self.framework / "ci/provisioning/prepare-haproxy-spop-h2-test-build.py")
        self.manifests = self.build_manifests()

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True) + "\n")

    def build_manifests(self):
        build = self.root / "build"
        binary = build / "overlay/worktree/haproxy"
        binary.parent.mkdir(parents=True)
        build.chmod(0o700)
        binary.write_bytes(b"unit artifact; never executed")
        library = build / "libmodsecurity.so"
        library.write_bytes(b"unit library; never loaded")
        product = self.parent / "connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c"
        observed = binary.parent / "src/haproxy_modsecurity_htx_filter.c"
        observed.parent.mkdir()
        observed.write_text(self.builder.observe_filter(product.read_text()))
        manifest = {"schema_version": 1, "test_only_observer": True,
                    "parent_sha": self.identities["parent_sha"], "framework_sha": self.identities["framework_sha"],
                    "parent_source_sha256": self.builder.parent_source_hashes(self.parent),
                    "observer_source_sha256": self.builder.digest(self.framework / "ci/provisioning/prepare-haproxy-h2-test-build.py"),
                    "binary": str(binary), "binary_sha256": self.builder.digest(binary),
                    "modsecurity_library": str(library), "modsecurity_library_sha256": self.builder.digest(library),
                    "production_filter_sha256": self.builder.digest(product), "observed_filter_sha256": self.builder.digest(observed)}
        path = build / "h2-test-build.json"
        self.write(path, manifest)
        sbuild = self.root / "spop-build"
        source = self.parent / "connectors/haproxy"
        materialized = sbuild / "source/connectors/haproxy"
        before = {str(p.relative_to(source)): self.builder.digest(p) for p in source.rglob("*") if p.is_file() and not p.is_symlink()}
        observed_hashes = {}
        for name, transform in (("haproxy_spop_response_companion_backend.c", self.spop_builder.observe_backend),
                                ("haproxy_modsecurity_binding.c", self.spop_builder.observe_binding),
                                (self.spop_builder.runtime_observer_source(source / "src"),
                                 self.spop_builder.observe_runtime)):
            target = materialized / "src" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(transform((source / "src" / name).read_text()))
            observed_hashes["src/" + name] = self.builder.digest(target)
        sbinary = sbuild / "build/haproxy-spoa-runtime/haproxy-modsecurity-spoa"
        sbinary.parent.mkdir(parents=True)
        sbuild.chmod(0o700)
        sbinary.write_bytes(b"unit SPOP artifact; never executed")
        smanifest = {"test_only_observer": True, "parent_sha": self.identities["parent_sha"],
                     "framework_sha": self.identities["framework_sha"], "production_source_sha256": before,
                     "observer_source_sha256": self.builder.digest(self.framework / "ci/provisioning/prepare-haproxy-spop-h2-test-build.py"),
                     "observed_source_sha256": observed_hashes, "binary": str(sbinary), "binary_sha256": self.builder.digest(sbinary),
                     "modsecurity_library": str(library), "modsecurity_library_sha256": self.builder.digest(library),
                     "shared_source_sha256": {str(p.relative_to(self.parent)): self.builder.digest(p) for p in
                        [*(self.parent / "common").rglob("*.c"), *(self.parent / "common").rglob("*.h"),
                         self.parent / "connectors/profile_registry.c", self.parent / "connectors/profile_registry.h"]}}
        spath = sbuild / "spop-h2-test-build.json"
        self.write(spath, smanifest)
        return {"haproxy": path, "spoa": spath}

    def fixture(self, profile="haproxy_htx_h2"):
        root = self.root / profile
        root.mkdir(mode=0o700)
        case = root / "allow"
        case.mkdir(mode=0o700)
        if profile == "haproxy_htx_h2":
            values = htx_tests.ReaderContractTests().fixture()
            wire, access, native, common, upstream, cleanup = values[1:7]
            wire["tls_version"] = "TLSv1.3"
            config = htx.configuration(case, 8443, 8080, False)
            roles = {"master_pid": 101, "worker_pid": 102, "master_uid": 0, "worker_uid": 65534, "master_starttime": "101", "worker_starttime": "102",
                     "run_id": "unit", "case": "allow", "profile": profile}
            (case / "configtest.stdout").write_text("")
            (case / "configtest.stderr").write_text("")
            (case / "common.jsonl").write_text("".join(json.dumps(value) + "\n" for value in common))
            manifests = {"haproxy": self.manifests["haproxy"]}
            socket_root = None
        else:
            values = spop_tests.SPOPHTTP2AcceptanceTests().fixture()
            wire, access, native, agent, decisions, upstream, cleanup = values[1:]
            wire, access, upstream = [json.loads(json.dumps(value).replace("/acceptance/spop-allow/", "/acceptance/unit-allow/")) for value in (wire, access, upstream)]
            socket_root = self.root / "s"
            config = spop.configuration(case, 8443, 8080, 9000, socket_root / "allow/m.sock", False)
            (case / "spoe.cfg").write_text(spop.spoe_configuration())
            (case / "agent.conf").write_text(spop.agent_configuration(case, 9000, socket_root / "allow/m.sock"))
            (case / "agent.log").write_text(agent + "\n")
            (case / "decision.jsonl").write_text("".join(json.dumps(value) + "\n" for value in decisions))
            (case / "config-check.log").write_text("")
            roles = {"run_id": "unit", "case": "allow", "profile": profile,
                     "processes": {name: {"pid": pid, "uid": bundle.os.geteuid(), "ppid": 99, "state": "S", "starttime": str(pid)}
                                   for name, pid in (("agent", 101), ("haproxy", 102))}}
            manifests = self.manifests
        self.write(case / "wire.json", wire)
        (case / "access.log").write_text("".join(json.dumps(value) + "\n" for value in access))
        (case / "native.log").write_text(native + "\n")
        self.write(case / "upstream.json", upstream)
        self.write(case / "cleanup.json", cleanup)
        self.write(case / "roles.json", roles)
        self.write(case / "preflight/status.json", {"status": "PASS", "connector": "haproxy", "evidence_kind": "preflight", "profile": "haproxy-htx" if profile == "haproxy_htx_h2" else "haproxy-spoe-spop-h2"})
        (case / "haproxy.cfg").write_text(config)
        (case / "rules.conf").write_text(bundle.rendered_rules(
            self.framework, "allow", companion=profile == "haproxy_spop_htx_h2"))
        hashes = bundle.case_evidence_hashes(case, profile)
        proof = bundle._case_proof(case, profile, "allow", "unit", self.framework, hashes, str(socket_root) if socket_root else None)
        self.write(case / "result.json", proof)
        hmanifest = json.loads(self.manifests["haproxy"].read_text())
        report = {"status": "PASS", "run_id": "unit", "results": [proof]}
        if profile == "haproxy_htx_h2":
            report.update(profile="haproxy-native-htx", parent_sha=self.identities["parent_sha"], framework_sha=self.identities["framework_sha"],
                          mrts_sha=self.identities["mrts_sha"], binary_sha256=hmanifest["binary_sha256"], build_manifest_sha256=bundle.digest(self.manifests["haproxy"].read_bytes()))
        else:
            report.update(profile="haproxy-spop-htx-h2", source_revisions={"parent": self.identities["parent_sha"], "framework": self.identities["framework_sha"]},
                          driver_sha256=bundle.digest((self.framework / "connector_suite/adapters/haproxy/harness/haproxy_spop_h2_acceptance.py").read_bytes()))
        self.write(root / "report.json", report)
        bundle.produce_bundle(root, profile=profile, run_id="unit", parent=self.parent, framework=self.framework,
                              build_manifests=manifests, socket_root=socket_root)
        return root

    def validate(self, root, profile="haproxy_htx_h2", **kwargs):
        return bundle.validate_bundle(root, profile=profile, run_id="unit", parent=self.parent, framework=self.framework, **kwargs)

    def receipt(self, root, mutate):
        path = root / bundle.RECEIPT
        data = json.loads(path.read_text()); mutate(data); self.write(path, data)

    def reseal(self, root):
        # Update every derived label/hash as a caller regenerating a bundle
        # would. Rejection must come from reopened semantics, not stale hashes.
        case = root / "allow"
        receipt = json.loads((root / bundle.RECEIPT).read_text())
        hashes = bundle.case_evidence_hashes(case, receipt["profile"])
        record = json.loads((case / "result.json").read_text())
        record["sha256"] = hashes
        self.write(case / "result.json", record)
        report = json.loads((root / "report.json").read_text())
        report["results"] = [record if row["case_id"] == record["case_id"] else row for row in report["results"]]
        self.write(root / "report.json", report)
        receipt["cases"]["allow"] = {"evidence_sha256": hashes,
                                     "result_sha256": bundle.digest((case / "result.json").read_bytes())}
        receipt["report_sha256"] = bundle.digest((root / "report.json").read_bytes())
        self.write(root / bundle.RECEIPT, receipt)

    def test_closed_original_proofs_and_schema_for_both_profiles(self):
        schema = json.loads((self.framework / "tests/schemas/haproxy-h2-bundle.schema.json").read_text())
        for profile in bundle.PROFILES:
            root = self.fixture(profile)
            proof = self.validate(root, profile)
            self.assertEqual(proof["status"], "PASS")
            self.assertEqual(proof["evaluated"], 1)
            self.assertFalse(proof["complete_profile"])
            self.assertEqual(proof["catalog_promotion"], "not_performed")
            self.assertEqual(proof["request_body_contract"], "host_buffered")
            baseline = load_source(self.framework / "ci/checks/catalog/no_crs_baseline.py")
            self.assertEqual(baseline.json_schema_errors(json.loads((root / bundle.RECEIPT).read_text()), schema), [])

    def test_partial_bundle_cannot_satisfy_required_complete_profile(self):
        root = self.fixture()
        proof = self.validate(root, required_cases=("allow",))
        self.assertFalse(proof["complete_profile"])
        with self.assertRaisesRegex(ValueError, "required H2 profile cases are incomplete"):
            self.validate(root, required_cases=bundle.CASES)
        for selection in (("allow", "allow"), ("foreign",), "allow"):
            with self.subTest(selection=selection), self.assertRaisesRegex(ValueError, "required H2 case selection"):
                self.validate(root, required_cases=selection)

    def test_off_and_limit_controls_are_required_for_complete_profile(self):
        required = set(bundle.CASES)
        self.assertEqual(len(required), 12)
        self.assertEqual(required - set(bundle.DEFAULT_CASES),
                         {"phase4_off", "limit_reject", "limit_high_control", "limit_mime_control"})

    def test_run_profile_source_and_receipt_authority_cannot_be_substituted(self):
        root = self.fixture()
        original = (root / bundle.RECEIPT).read_bytes()
        for key, bad in (("schema_version", True), ("run_id", "foreign"), ("profile", "haproxy_spop_htx_h2"), ("runtime_root", str(root.parent)),
                         ("catalog_promotion", "PASS"), ("framework_source_sha256", {}), ("unknown", True)):
            with self.subTest(key=key):
                (root / bundle.RECEIPT).write_bytes(original)
                self.receipt(root, lambda value: value.update({key: bad}))
                with self.assertRaises((ValueError, OSError)):
                    self.validate(root)
        (root / bundle.RECEIPT).write_bytes(original)
        self.receipt(root, lambda value: value["identities"].update(framework_sha="0" * 40))
        with self.assertRaisesRegex(ValueError, "source tuple"):
            self.validate(root)
        with self.assertRaisesRegex(ValueError, "receipt seal"):
            self.validate(root, expected_receipt_sha256="0" * 64)

    def test_resealed_wire_cleanup_and_effective_inputs_still_fail(self):
        root = self.fixture()
        mutations = (("wire.json", lambda value: value.update(alpn="http/1.1")),
                     ("cleanup.json", lambda value: value.update(verified=False)),
                     ("roles.json", lambda value: value.update(worker_uid=0)),
                     ("roles.json", lambda value: value.update(master_uid=False)),
                     ("wire.json", lambda value: value["requests"][1].update(path="/foreign/target")))
        for name, mutate in mutations:
            with self.subTest(name=name):
                path = root / "allow" / name
                old = path.read_bytes();data = json.loads(old);mutate(data);self.write(path, data);self.reseal(root)
                with self.assertRaises(ValueError):
                    self.validate(root)
                path.write_bytes(old);self.reseal(root)
        path = root / "allow/haproxy.cfg";old=path.read_text();path.write_text(old.replace("phase4-mode safe", "phase4-mode strict"));self.reseal(root)
        with self.assertRaisesRegex(ValueError, "effective H2"):
            self.validate(root)

    def test_resealed_entity_and_end_stream_corruption_rejected_for_both_profiles(self):
        def unterminated(value):
            for row in value["terminal"].values():
                row["flags"] = 0
            for row in value["frames"]:
                if row.get("type") in (0, 1):
                    row["flags"] = 0
        mutations = {
            "target_truncated": lambda value: value["body_bytes"].update({"3": 1}),
            "peer_truncated": lambda value: value["body_bytes"].update({"1": 1}),
            "followup_truncated": lambda value: value["body_bytes"].update({"5": 1}),
            "wrong_complete_entity": lambda value: value["body_sha256"].update({"3": "0" * 64}),
            "missing_end_stream": unterminated,
            "terminal_not_original_frame": lambda value: value["frames"][-1].update(flags=0),
            "data_counter_disagrees": lambda value: value["frames"][0].update(size=1),
            "data_after_terminal": lambda value: value["frames"].append({"type": 0, "stream_id": 5, "size": 0, "flags": 0}),
        }
        for profile in bundle.PROFILES:
            root = self.fixture(profile);path = root / "allow/wire.json";original = path.read_bytes()
            for label, mutate in mutations.items():
                with self.subTest(profile=profile, mutation=label):
                    value = json.loads(original);mutate(value);self.write(path, value);self.reseal(root)
                    with self.assertRaises(ValueError):
                        self.validate(root, profile)
                    path.write_bytes(original);self.reseal(root)

    def test_resealed_cleanup_label_cannot_override_real_process_facts(self):
        for profile in bundle.PROFILES:
            root = self.fixture(profile);path = root / "allow/cleanup.json";original = path.read_bytes()
            mutations = {"upstream_live": lambda value: value.update(upstream_stopped=False),
                         "listener_live": lambda value: value.update(listeners_closed=False),
                         "forced_shutdown": lambda value: value.update(forced_kill=True),
                         "missing_returncode": lambda value: value["process_returncodes"].update(haproxy=None),
                         "failed_returncode": lambda value: value["process_returncodes"].update(haproxy=1),
                         "forced_returncode": lambda value: value["process_returncodes"].update(haproxy=-9),
                         "unknown_field": lambda value: value.update(foreign=True)}
            if profile == "haproxy_htx_h2":
                mutations.update(master_live=lambda value: value.update(master_stopped=False),
                                 workers_live=lambda value: value.update(bound_workers_running=[99999]))
            else:
                mutations.update(agent_failed=lambda value: value["process_returncodes"].update(agent=1),
                                 socket_live=lambda value: value.update(socket_removed=False))
            for label, mutate in mutations.items():
                with self.subTest(profile=profile, mutation=label):
                    value=json.loads(original);mutate(value);self.write(path, value);self.reseal(root)
                    with self.assertRaises(ValueError):
                        self.validate(root, profile)
                    path.write_bytes(original);self.reseal(root)

    def test_fully_resealed_process_pids_and_starttimes_must_be_positive(self):
        for profile in bundle.PROFILES:
            root = self.fixture(profile);path = root / "allow/roles.json";original = path.read_bytes()
            changes = []
            if profile == "haproxy_htx_h2":
                for name in ("master_pid", "worker_pid"):
                    changes.extend((name, value) for value in (-1, 0, 1, True))
                for name in ("master_starttime", "worker_starttime"):
                    changes.extend((name, value) for value in ("0", "-1", "", 1, "１", "1" * 21))
            else:
                for role in ("agent", "haproxy"):
                    changes.extend(((role, "pid"), value) for value in (-1, 0, 1, True))
                    changes.extend(((role, "starttime"), value) for value in ("0", "-1", "", 1, "１", "1" * 21))
            for field, invalid in changes:
                with self.subTest(profile=profile, field=field, invalid=invalid):
                    value = json.loads(original)
                    if profile == "haproxy_htx_h2":
                        value[field] = invalid
                    else:
                        value["processes"][field[0]][field[1]] = invalid
                    self.write(path, value);self.reseal(root)
                    expected = "native HTX process roles" if profile == "haproxy_htx_h2" else "observed SPOP process identity"
                    with self.assertRaisesRegex(ValueError, expected):
                        self.validate(root, profile)
                    path.write_bytes(original);self.reseal(root)

    def test_symlink_missing_and_oversize_evidence_rejected(self):
        root = self.fixture();path=root / "allow/wire.json";backup=path.with_name("wire-backup.json");path.rename(backup);path.symlink_to(backup.name)
        with self.assertRaisesRegex(ValueError, "unsafe evidence"):
            self.validate(root)
        path.unlink();backup.rename(path)
        (root / "allow/cleanup.json").unlink()
        with self.assertRaises(OSError):
            self.validate(root)
        oversized=self.root / "oversized"
        with oversized.open("wb") as stream:stream.truncate(bundle.LIMIT + 1)
        with self.assertRaisesRegex(ValueError, "bounded"):
            bundle._regular_bytes(oversized)

    def test_changed_binary_and_manifest_not_trusted(self):
        root=self.fixture()
        self.manifests["haproxy"].parent.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "private owned"):
            self.validate(root)
        self.manifests["haproxy"].parent.chmod(0o700)
        manifest=json.loads(self.manifests["haproxy"].read_text());Path(manifest["binary"]).write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "artifact"):
            self.validate(root)

    def test_duplicate_foreign_cases_and_json_fail_closed(self):
        root=self.fixture()
        self.receipt(root, lambda value: value["cases"].update(foreign=deepcopy(value["cases"]["allow"])))
        with self.assertRaisesRegex(ValueError, "case selection"):
            self.validate(root)
        for text in ('{"a":1,"a":2}', '{"a":NaN}'):
            with self.assertRaises(ValueError):bundle._json(text)
        for run in ("../escape", "foreign id", "x"*129):
            with self.assertRaises(ValueError):bundle.validate_run_id(run)


class H2SPOPOwnerObserverAnchorTests(unittest.TestCase):
    def test_owner_observer_preserves_following_native_match_writer(self):
        builder = load_source(test_root() / "ci/provisioning/prepare-haproxy-spop-h2-test-build.py")
        tail = "\n        if (context->success) { native_match_writer(); }\n        break;"
        source = "case RESPONSE_EOS:\n" + builder.RUNTIME_OBSERVER_ANCHOR + tail
        observed = builder.observe_runtime(source)
        self.assertEqual(observed.count("event=owner_eos"), 1)
        self.assertTrue(observed.endswith(tail))
        self.assertLess(observed.index("event=owner_eos"), observed.index("native_match_writer"))
        self.assertEqual(observed.count(builder.RUNTIME_OBSERVER_ANCHOR), 1)

    def test_owner_observer_rejects_missing_or_ambiguous_eos_anchor(self):
        builder = load_source(test_root() / "ci/provisioning/prepare-haproxy-spop-h2-test-build.py")
        for source in ("", builder.RUNTIME_OBSERVER_ANCHOR.replace("== 0", "!= 0"),
                       builder.RUNTIME_OBSERVER_ANCHOR * 2):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "owner EOS observer anchor"):
                builder.observe_runtime(source)


class H2SourceGitBoundaryTests(unittest.TestCase):
    def test_revision_selector_is_closed_before_git_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(bundle.subprocess, "check_output") as git:
                with self.assertRaisesRegex(ValueError, "selector"):
                    bundle._revision(Path(temporary), "--help")
                git.assert_not_called()

    def test_source_roots_are_closed_before_git_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            for invalid in (Path("relative"), root / "missing", root / "bad\nname", alias):
                with self.subTest(root=str(invalid)):
                    with patch.object(bundle.subprocess, "check_output") as git:
                        with self.assertRaises((ValueError, FileNotFoundError)):
                            bundle.source_identities(invalid, root)
                        git.assert_not_called()


if __name__ == "__main__":
    unittest.main()
