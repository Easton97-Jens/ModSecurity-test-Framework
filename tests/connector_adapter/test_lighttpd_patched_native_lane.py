"""Synthetic negative controls for native lighttpd evidence, not host proof."""
from __future__ import annotations

import copy
import json
import tempfile
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from connector_native_tests import lighttpd_patched_native as native
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import _lighttpd_rust_host_review_fixture as rust_fixture


class NativeLighttpdReviewTests(unittest.TestCase):
    def setUp(self):
        self.contract = {'LIGHTTPD_VERSION':'1.4.85','LIGHTTPD_SHA256':'a'*64,
            'LIGHTTPD_DOWNLOAD_URL':'https://example.test/lighttpd-1.4.85.tar.xz'}
        self.binding = {'connector_rust_source_sha256':'b'*64}
        self.review = {'schema_version':1,'profile':'lighttpd-patched','version':'1.4.85',
            'archive_sha256':'a'*64,'source_url':self.contract['LIGHTTPD_DOWNLOAD_URL'],
            'plugin_hook_abi':2,'native_engine_feature':True,'rust_source_sha256':'b'*64,
            'cargo_lock_sha256':'c'*64,'builder_sha256':'d'*64,'project_c_module_copied':False,
            'external_host_patch_applied':True,'release_patch_source_verified':True,
            'sdk_generated_sources_reproduced':False,'http_executed':False,
            'sdk_generated_sources':{f'generated-{n}':{} for n in range(38)}}

    def verify(self,review):
        native.verify_review(review,self.binding,self.contract,'d'*64,'c'*64)

    def test_exact_native_build_preserves_the_bootstrap_proof_boundary(self):
        self.verify(self.review)

    def test_native_source_sdk_abi_c_plugin_or_proof_claim_cannot_be_substituted(self):
        for key,value in [('profile','lighttpd-stock'),('version','1.4.84'),('plugin_hook_abi',1),
                ('native_engine_feature',False),('rust_source_sha256','e'*64),
                ('cargo_lock_sha256','e'*64),('builder_sha256','e'*64),
                ('project_c_module_copied',True),('external_host_patch_applied',False),
                ('release_patch_source_verified',False),('sdk_generated_sources_reproduced',True),
                ('http_executed',True),('sdk_generated_sources',{})]:
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(dict(self.review,**{key:value}))


class NativeLighttpdPhysicalTests(unittest.TestCase):
    @staticmethod
    def observed(incomplete=False):
        return {'status':200,'body':native.PREFIX+native.TAIL,'message_framing_complete':not incomplete,
            'first_byte_before_eos':True,'first_prefix_bytes':len(native.PREFIX)}

    def test_safe_complete_and_terminal_incomplete_responses_are_separate(self):
        native.verify_physical(self.observed(),status=200,body=native.PREFIX+native.TAIL,late=True)
        native.verify_physical(self.observed(True),status=200,incomplete=True,late=True)

    def test_late_action_requires_actual_prefix_and_exact_framing(self):
        for key,value in [('status',500),('message_framing_complete',1),
                ('first_byte_before_eos',False),('first_prefix_bytes',0),('body',b'foreign')]:
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_physical(dict(self.observed(),**{key:value}),status=200,late=True)
        with self.assertRaises(native.NativeLaneError):
            native.verify_physical(self.observed(),status=200,incomplete=True,late=True)


class NativeLighttpdEventTests(unittest.TestCase):
    @staticmethod
    def rehash(rows):
        previous = 0
        for row in rows:
            row['previous_event_hash'] = previous
            row['event_hash'] = previous = event_integrity_hash(row,previous)
        return rows

    @classmethod
    def rows(cls):
        fixture = Path(__file__).resolve().parents[2]/'connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json'
        base = json.loads(fixture.read_text())['common'][0]
        base.update(connector='lighttpd',integration_mode='patched-native-lighttpd',run_id='native-fixture',
            transaction_id='lighttpd-123-1',actual_action='',action='allow',requested_action='allow',
            rule_id='',client_disconnected=False,upstream_disconnected=False,connection_aborted=False,
            status='ok',event='phase_complete',cleanup_reason=None)
        rows = []
        for index,phase in enumerate([*native.PHASES,'logging'],1):
            row = copy.deepcopy(base)
            row.update(phase=phase,sequence=index)
            if phase == 'logging':
                row.update(event='transaction_cleanup',cleanup_reason='normal',eos_seen=True)
            rows.append(row)
        return cls.rehash(rows)

    def verify(self,rows,**overrides):
        case = {'name':'allow','phases':native.PHASES,'action':None,'rule':None,'visible':200}
        case.update(overrides)
        return native.verify_events(rows,run_id='native-fixture',host_pid=123,
            expected={'lighttpd-123-1':case},connector='lighttpd',integration_mode='patched-native-lighttpd',
            transaction_pattern=r'lighttpd-123-[1-9][0-9]*')

    def test_original_event_projection_and_single_cleanup_are_required(self):
        self.assertEqual(self.verify(self.rows())[0]['cleanup_count'],1)

    def test_wrong_host_family_profile_or_run_is_rejected_after_rehash(self):
        for key,value in [('connector','haproxy'),('transaction_id','lighttpd-124-1'),
                ('integration_mode','stock-lighttpd-sidecar'),('run_id','foreign')]:
            with self.subTest(key=key):
                rows = self.rows()
                for row in rows:
                    row[key] = value
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_missing_repeated_cleanup_and_changed_hash_are_rejected(self):
        with self.assertRaises(native.NativeLaneError):
            self.verify(self.rows()[:-1])
        rows = self.rows()
        rows.append(dict(rows[-1],sequence=6))
        with self.assertRaises(native.NativeLaneError):
            self.verify(self.rehash(rows))
        rows = self.rows()
        rows[0]['event_hash'] ^= 1
        with self.assertRaises(native.NativeLaneError):
            self.verify(rows)

    def test_byte_replay_does_not_replace_original_ingestion(self):
        rows = self.rows()
        rows[-2].update(body_bytes_seen=6,body_bytes_inspected=6)
        self.verify(self.rehash(rows),response_bytes=6)
        rows[-2]['body_bytes_seen'] = 12
        with self.assertRaises(native.NativeLaneError):
            self.verify(self.rehash(rows),response_bytes=6)


class NativeLighttpdStageReceiptTests(unittest.TestCase):
    def test_path_arguments_remain_json_serializable_even_on_failure(self):
        lane = object.__new__(native.Lane)
        with patch.object(native.NativeLane,'stage',return_value=1) as stage:
            self.assertEqual(lane.stage('failed',[Path('/selected/host'),'-tt']),1)
        self.assertEqual(stage.call_args.args,('failed',['/selected/host','-tt'],60))
        json.dumps(stage.call_args.args)


class NativeLighttpdReadinessTests(unittest.TestCase):
    def lane(self):
        lane = object.__new__(native.Lane)
        lane.host = Path('/selected/native-host')
        lane.native_pids = {}
        process = Mock(pid=20)
        process.poll.return_value = None
        pidfile = Mock()
        pidfile.exists.return_value = True
        return lane,process,pidfile

    def test_empty_created_pidfile_waits_for_publication_before_connecting(self):
        lane,process,pidfile = self.lane()
        pidfile.read_text.side_effect = ['', '21']
        with patch.object(native.Path,'resolve',return_value=lane.host), \
                patch.object(native.os,'getpgid',return_value=20), \
                patch.object(native.socket,'create_connection') as connect, \
                patch.object(native.time,'sleep') as pause:
            self.assertEqual(lane.ready(process,8080,pidfile),21)
        pause.assert_called_once_with(.02)
        connect.assert_called_once_with(('127.0.0.1',8080),timeout=.2)
        self.assertEqual(lane.native_pids,{20:21})

    def test_published_pid_still_requires_the_selected_executable(self):
        lane,process,pidfile = self.lane()
        pidfile.read_text.return_value = '21'
        with patch.object(native.Path,'resolve',return_value=Path('/different/host')), \
                patch.object(native.socket,'create_connection') as connect:
            with self.assertRaises(native.NativeLaneError):
                lane.ready(process,8080,pidfile)
        connect.assert_not_called()
        self.assertEqual(lane.native_pids,{})


class NativeLighttpdRustReviewDispatchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="rust-review-dispatch-")
        self.addCleanup(temporary.cleanup)
        self.fixture = rust_fixture.Fixture(Path(temporary.name))
        self.fixture.write(self.fixture.parent / "modsecurity-connectors/lighttpd/tools/build-native.py", b"SYNTHETIC legacy builder never run\n")
        lane = object.__new__(native.Lane)
        lane.context, lane.binding = self.fixture.context, self.fixture.binding
        lane.inputs, lane.receipt = {}, {"artifacts": {}}
        lane.directory = self.fixture.external
        lane.args = SimpleNamespace(lighttpd_build_review=self.fixture.path, lighttpd_build_review_sha256=self.fixture.sha256, modsecurity_version="3.0.19")
        lane.configuration_guards = Mock()
        def stage(name, command, timeout=60):
            if name == "rust-compiler":
                (lane.directory / "rust-compiler.stdout").write_text(self.fixture.review["rust_compiler"])
            if name == "sdk-identity":
                (lane.directory / "sdk-identity.stderr").write_text("LIBMODSECURITY_RUNTIME_VERSION=3.0.19\n")
            return 0
        lane.stage = Mock(side_effect=stage)
        self.lane = lane

    def test_exact_rust_type_dispatches_reader_and_keeps_all_common_gates(self):
        from connector_native_tests import lighttpd_rust_host_review as reader
        # Whole-archive legacy fixture remains a valid complete synthetic graph.
        with patch.object(reader, "select_artifacts", wraps=reader.select_artifacts) as select, patch.object(native, "verify_review") as old:
            self.lane.prepare_native_host()
        select.assert_called_once_with(self.fixture.path, self.fixture.sha256, self.fixture.context, self.fixture.binding)
        old.assert_not_called()
        self.assertEqual(self.lane.host, Path(self.fixture.artifacts["lighttpd"]["path"]))
        self.assertEqual([x.args[0] for x in self.lane.stage.call_args_list], ["rust-compiler", "sdk-identity", "host-context"])
        self.lane.configuration_guards.assert_called_once_with()
        self.assertEqual(self.lane.receipt["host_build_admission_scope"], "BUILD_ONLY")

    def test_rust_reader_failure_stops_before_compiler_or_preflight(self):
        from connector_native_tests import lighttpd_rust_host_review as reader
        with patch.object(reader, "select_artifacts", side_effect=reader.ReviewError("synthetic selected input drift")) as select, patch.object(native, "verify_review") as old:
            with self.assertRaises(native.NativeLaneError):
                self.lane.prepare_native_host()
        select.assert_called_once()
        old.assert_not_called()
        self.lane.stage.assert_not_called()
        self.lane.configuration_guards.assert_not_called()

    def test_legacy_c_review_keeps_existing_verifier_and_builder(self):
        from connector_native_tests import lighttpd_rust_host_review as reader
        self.fixture.review.pop("review_type")
        self.fixture.review["sdk_generated_sources"] = {str(i): self.fixture.inputs["configuration"] for i in range(38)}
        self.fixture.write(self.fixture.parent / "modsecurity-connectors/lighttpd/tools/build-native.py", b"SYNTHETIC legacy builder never run\n")
        self.fixture.save()
        self.lane.args.lighttpd_build_review_sha256 = self.fixture.sha256
        with patch.object(reader, "select_artifacts") as select, patch.object(native, "verify_review") as old:
            self.lane.prepare_native_host()
        select.assert_not_called()
        old.assert_called_once()
        self.assertEqual([x.args[0] for x in self.lane.stage.call_args_list], ["rust-compiler", "sdk-identity", "host-context"])
        self.lane.configuration_guards.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
