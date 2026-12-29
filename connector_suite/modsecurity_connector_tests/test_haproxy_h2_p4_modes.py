"""Synthetic original-proof corruption controls; no native H2 acceptance claim."""
from copy import deepcopy
import hashlib
import io
from types import SimpleNamespace
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from modsecurity_test_framework import haproxy_h2_bundle as bundle
from modsecurity_test_framework.connector_context import test_root, load_source
from connector_suite.adapters.haproxy.harness import haproxy_h2_acceptance as htx
from modsecurity_connector_tests import test_haproxy_h2_acceptance as ht
from modsecurity_connector_tests import test_haproxy_h2_bundle as bt

def extra_fixture(case):
    values = ht.ReaderContractTests().fixture()
    wire, access, native, decisions, upstream, cleanup = values[1:7]
    old_prefix = '/acceptance/unit-allow/'
    path_prefix = f'/acceptance/unit-{case}/'
    wire, access, upstream = [json.loads(json.dumps(x).replace(old_prefix, path_prefix)) for x in (wire, access, upstream)]
    ht.complete_wire_fixture(wire, case)
    wire['tls_version'] = 'TLSv1.3'
    target = access[1]['transaction_id']
    identities = {role: row['transaction_id'] for role, row in zip(('peer', 'target', 'followup'), access)}
    decisions = [row for row in decisions if row.get('phase') != 'response_body']
    decisions.extend(row for row in ht.native_observation_fixture(case, identities)
                     if row.get('phase') == 'response_body')
    metadata = upstream['paths'][path_prefix + 'target']
    body = b'acceptance-prefix-no-crs-response-body-marker' if case == 'phase4_off' else b'acceptance-prefix-bounded-response-tail-00000'
    metadata.update(fixture_body_bytes=45, fixture_body_sha256=hashlib.sha256(body).hexdigest(), fixture_content_type=bundle.STREAM_CONTENT_TYPE, first_chunk_write_started_monotonic=1e-08, first_chunk_written_monotonic=1e-08, released_monotonic=3e-08)
    upstream['first_byte_observation'] = {'stream_id': 3, 'wire_data_monotonic_ns': 20, 'monotonic_ns': 25, 'target_eos_held': True, 'target_eos_sent': False, 'target_response_finished': False}
    if case == 'phase4_off':
        decisions.append({'transaction_id': target, 'connector': 'haproxy', 'integration_mode': 'native-htx', 'rule_id': '1100301', 'phase': 'response_body', 'eos_seen': True, 'response_committed': True, 'status': 'blocked', 'http_status': 403, 'reason': 'native_rule_intervention', 'late_intervention_mode': 'off', 'requested_action': 'deny', 'actual_action': '', 'transport_result': 'not_observable'})
        native += ('\nmodsecurity-htx: response-body late intervention observed; transaction_id='
                   + target + ' phase=4 status=403 rule_id=1100301 requested_action=deny '
                   'resolved_policy_action=abort_connection host_action=abort_connection\n')
    if case == 'limit_reject':
        event = {'transaction_id': target, 'connector': 'haproxy', 'message_id': 'MSCONN_EVENT_BODY_LIMIT', 'phase': 'response_body', 'rule_id': '', 'status': 'blocked', 'requested_action': 'deny'}
        event.update(reason='response_body_limit_exceeded', http_status=403, response_committed=True)
        decisions.append(event)
        native += '\nmodsecurity-htx: fail-closed postcommit native response body failure; transaction_id=' + access[1]['transaction_id'] + '\n'
        wire['terminal']['3']['reset_code'] = 5
    return [case, wire, access, native, decisions, upstream, cleanup, 'unit']

def validate(values):
    return htx.validate_case(*values)

class H2ExtraModeTests(unittest.TestCase):

    def test_original_paused_upstream_writes_the_closed_synthetic_entities(self):
        for scenario, expected in (('phase4-off', b'acceptance-prefix-no-crs-response-body-marker'), ('limit-reject', b'acceptance-prefix-bounded-response-tail-00000'), ('limit-high-control', b'acceptance-prefix-bounded-response-tail-00000'), ('limit-mime-control', b'acceptance-prefix-bounded-response-tail-00000')):
            handler = htx.STREAM.Handler.__new__(htx.STREAM.Handler)
            handler.server = SimpleNamespace(scenario=scenario, content_type=bundle.STREAM_CONTENT_TYPE)
            handler.wfile = io.BytesIO()
            headers = {}
            handler.send_response = lambda status: self.assertEqual(status, 200)
            handler.send_header = lambda key, value: headers.update({key: value})
            handler.end_headers = lambda: None

            def release(name, row):
                self.assertEqual(handler.wfile.getvalue(), b'acceptance-prefix-')
                self.assertNotIn('eos_sent', row)
                return True
            handler.release_target = release
            metadata = {}
            handler.write_response('target', metadata)
            self.assertEqual(handler.wfile.getvalue(), expected)
            self.assertEqual(headers['Content-Length'], '45')
            self.assertEqual(metadata['fixture_body_sha256'], hashlib.sha256(expected).hexdigest())
            self.assertTrue(metadata['eos_sent'])

    def test_client_data_can_precede_writer_flush_completion(self):
        metadata = {}
        prefix = b'acceptance-prefix-'

        class ObserveDuringFlush(io.BytesIO):

            def flush(stream):
                if stream.getvalue() == prefix:
                    self.assertEqual(metadata.get('first_chunk_write_started_monotonic'), 10)
                    self.assertNotIn('first_chunk_written_monotonic', metadata)
        handler = htx.STREAM.Handler.__new__(htx.STREAM.Handler)
        handler.server = SimpleNamespace(scenario='phase4-off', content_type=bundle.STREAM_CONTENT_TYPE)
        handler.wfile = ObserveDuringFlush()
        handler.send_response = lambda status: None
        handler.send_header = lambda key, value: None
        handler.end_headers = lambda: None

        def release(name, row):
            row['released_monotonic'] = htx.STREAM.time.monotonic()
            return True
        handler.release_target = release
        with patch.object(htx.STREAM.time, 'monotonic', side_effect=(10, 12, 13, 14)):
            handler.write_response('target', metadata)
        self.assertEqual(metadata['first_chunk_written_monotonic'], 12)
        values = extra_fixture('phase4_off')
        wire = values[1]
        upstream = values[5]
        target = next((row['path'] for row in wire['requests'] if row['stream_id'] == 3))
        upstream['paths'][target].update(metadata)
        for frame in wire['frames']:
            frame['monotonic_ns'] = {20: 11000000000, 40: 14500000000, 50: 15000000000, 60: 16000000000}[frame['monotonic_ns']]
        upstream['first_byte_observation'].update(wire_data_monotonic_ns=11000000000, monotonic_ns=11500000000)
        self.assertEqual(validate(values)['status'], 'PASS')
        upstream['paths'][target]['first_chunk_write_started_monotonic'] = 11.25
        with self.assertRaises(ValueError):
            validate(values)

    def test_full_campaign_contains_eight_base_and_four_mode_cases(self):
        expected = ('allow', 'phase1', 'phase2', 'phase3', 'phase4_safe', 'phase4_strict', 'client_cancel', 'upstream_reset')
        self.assertEqual(bundle.DEFAULT_CASES, expected)
        self.assertEqual(htx.CASES, bundle.CASES)
        self.assertEqual(set(bundle.EXTRA_CASES), {'phase4_off', 'limit_reject', 'limit_high_control', 'limit_mime_control'})

    def test_closed_rules_select_exact_mime_and_limit_without_clear(self):
        for case in bundle.EXTRA_CASES:
            rules = bundle.rendered_rules(test_root(), case)
            self.assertNotIn('SecResponseBodyMimeTypesClear', rules)
            self.assertEqual(rules.count('SecResponseBodyMimeType '), 1)
            self.assertIn('SecRuleEngine On', rules)
            if case != 'phase4_off':
                self.assertIn('SecResponseBodyLimitAction Reject', rules)
                self.assertIn('SecResponseBodyLimit 64' if case == 'limit_high_control' else 'SecResponseBodyLimit 32', rules)
                self.assertIn('SecResponseBodyMimeType application/json' if case == 'limit_mime_control' else 'SecResponseBodyMimeType ' + bundle.STREAM_CONTENT_TYPE, rules)
        self.assertIn('phase4-mode off', htx.configuration(Path('/owned'), 8443, 8080, False, phase4_mode='off'))
        with self.assertRaises(ValueError):
            htx.configuration(Path('/owned'), 8443, 8080, False, phase4_mode='foreign')

    def test_all_extra_proofs_accept_only_complete_independent_witnesses(self):
        for case in bundle.EXTRA_CASES:
            with self.subTest(case=case):
                proof = validate(extra_fixture(case))
                self.assertEqual(proof['status'], 'PASS')
                self.assertEqual(proof['catalog_promotion'], 'not_performed')
                self.assertEqual(proof['target_reset_code'], 5 if case == 'limit_reject' else 8 if case == 'phase4_off' else None)

    def test_body_terminal_barrier_upstream_and_peer_corruptions_fail(self):
        for case in bundle.EXTRA_CASES:
            upstream_index = 5
            mutations = {'peer_body': lambda a: a[1]['body_bytes'].update({'1': 0}), 'target_digest': lambda a: a[1]['body_sha256'].update({'3': '0' * 64}), 'foreign_terminal': lambda a: a[1]['terminal'].update({'3': {'type': 3, 'reset_code': 8}}), 'firstbyte': lambda a: a[upstream_index]['first_byte_observation'].update(wire_data_monotonic_ns=99), 'upstream_digest': lambda a: next(iter(a[upstream_index]['paths'].values())).update(fixture_body_sha256='0' * 64), 'connection_close': lambda a: a[1]['frames'].append({'type': 7, 'stream_id': 0})}
            mutations['upstream_digest'] = lambda a: a[upstream_index]['paths'][next((r['path'] for r in a[1]['requests'] if r['stream_id'] == 3))].update(fixture_body_sha256='0' * 64)
            for name, mutate in mutations.items():
                values = extra_fixture(case)
                mutate(values)
                with self.subTest(case=case, mutation=name), self.assertRaises(ValueError):
                    validate(values)

    def test_off_requires_engine_rule_and_exact_native_abort(self):
        values = extra_fixture('phase4_off')
        values[4] = []
        with self.assertRaises(ValueError):
            validate(values)
        values = extra_fixture('phase4_off')
        values[3] = values[3].replace('host_action=abort_connection', 'host_action=abort_connection_foreign')
        with self.assertRaises(ValueError):
            validate(values)
        values = extra_fixture('phase4_off')
        values[3] = values[3].replace('host_action=abort_connection', 'host_action=log_only')
        with self.assertRaises(ValueError):
            validate(values)

    def test_reject_native_action_requires_one_exact_transaction_witness(self):
        original = extra_fixture('limit_reject')
        transaction = original[2][1]['transaction_id']
        stage = 'native response body failure'
        witness = 'modsecurity-htx: fail-closed postcommit ' + stage + '; transaction_id=' + transaction
        self.assertEqual(original[3].count(witness), 1)
        mutations = {'missing': lambda text: text.replace(witness, ''), 'duplicate': lambda text: text + witness + '\n', 'foreign_transaction': lambda text: text.replace(witness, witness.replace(transaction, 'foreign')), 'transaction_suffix': lambda text: text.replace(witness, witness.replace(transaction, transaction + '-foreign')), 'wrong_stage': lambda text: text.replace(witness, witness.replace(stage, 'response body'))}
        for name, mutate in mutations.items():
            values = deepcopy(original)
            values[3] = mutate(values[3])
            with self.subTest(mutation=name), self.assertRaisesRegex(ValueError, 'unique target native failure action'):
                validate(values)

    def test_reject_requires_original_owner_limit_and_exact_target_native_action(self):
        event_index = 4
        for mutation in (lambda a: a[event_index][-1].update(transaction_id='foreign'), lambda a: a[event_index][-1].update(message_id='MSCONN_EVENT_CONNECTOR_ERROR'), lambda a: a[event_index][-1].update(rule_id='1100301'), lambda a: a.__setitem__(3, a[3].replace('postcommit', 'unobserved')), lambda a: a[1]['terminal']['3'].update(reset_code=99), lambda a: a[1]['terminal']['3'].update(size=99)):
            values = extra_fixture('limit_reject')
            mutation(values)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate(values)

class H2ExtraOriginalBundleTests(unittest.TestCase):

    def setUp(self):
        self.base = bt.H2BundleTests()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.original_root = self.base.root
        self.fixture_index = 0

    def fixture(self, profile, case):
        base = self.base
        self.assertEqual(profile, 'haproxy_htx_h2')
        root = base.fixture()
        (root / bundle.RECEIPT).unlink()
        original = root / 'allow'
        directory = root / case
        original.rename(directory)
        values = extra_fixture(case)
        wire, access, native = values[1:4]
        decisions, upstream, cleanup = values[4:7]
        base.write(directory / 'wire.json', wire)
        base.write(directory / 'upstream.json', upstream)
        (directory / 'native.log').write_text(native + '\n')
        (directory / 'access.log').write_text(''.join((json.dumps(x) + '\n' for x in access)))
        (directory / 'common.jsonl').write_text(''.join((json.dumps(x) + '\n' for x in decisions)))
        config = htx.configuration(directory, 8443, 8080, False, phase4_mode=bundle.phase4_mode(case))
        (directory / 'haproxy.cfg').write_text(config)
        (directory / 'rules.conf').write_text(bundle.rendered_rules(base.framework, case))
        roles = json.loads((directory / 'roles.json').read_text())
        roles['case'] = case
        base.write(directory / 'roles.json', roles)
        hashes = bundle.case_evidence_hashes(directory, profile)
        proof = bundle._case_proof(directory, profile, case, 'unit', base.framework, hashes)
        base.write(directory / 'result.json', proof)
        report = json.loads((root / 'report.json').read_text())
        report['results'] = [proof]
        base.write(root / 'report.json', report)
        bundle.produce_bundle(root, profile=profile, run_id='unit', parent=base.parent, framework=base.framework, build_manifests={'haproxy': base.manifests['haproxy']})
        return root

    def reseal(self, root, case):
        b = self.base
        directory = root / case
        receipt = json.loads((root / bundle.RECEIPT).read_text())
        hashes = bundle.case_evidence_hashes(directory, receipt['profile'])
        record = json.loads((directory / 'result.json').read_text())
        record['sha256'] = hashes
        b.write(directory / 'result.json', record)
        report = json.loads((root / 'report.json').read_text())
        report['results'] = [record]
        b.write(root / 'report.json', report)
        receipt['cases'][case] = {'evidence_sha256': hashes, 'result_sha256': bundle.digest((directory / 'result.json').read_bytes())}
        receipt['report_sha256'] = bundle.digest((root / 'report.json').read_bytes())
        b.write(root / bundle.RECEIPT, receipt)

    def test_default_completeness_requires_the_full_twelve_case_campaign(self):
        root = self.base.fixture()
        report = json.loads((root / 'report.json').read_text())
        for names, complete in ((bundle.DEFAULT_CASES, False), (bundle.EXTRA_CASES, False), (bundle.DEFAULT_CASES[:-1], False), (bundle.CASES, True)):
            with patch.object(bundle, '_admit_report', return_value=(report, dict.fromkeys(names))), patch.object(bundle, '_reopen_case_entries', return_value=[{} for _ in names]):
                self.assertEqual(self.base.validate(root)['complete_profile'], complete)

    def test_resealed_effective_input_corruptions_rejected_for_native_profile(self):
        for profile in bundle.PROFILES:
            for case in bundle.EXTRA_CASES:
                root = self.fixture(profile, case)
                directory = root / case
                self.assertEqual(self.base.validate(root)['status'], 'PASS')
                schema = json.loads((self.base.framework / 'tests/schemas/haproxy-h2-bundle.schema.json').read_text())
                baseline = load_source(self.base.framework / 'ci/checks/catalog/no_crs_baseline.py')
                self.assertEqual(baseline.json_schema_errors(json.loads((root / bundle.RECEIPT).read_text()), schema), [])
                path = directory / 'rules.conf'
                original = path.read_text()
                path.write_text(original + '\nSecRuleEngine Off\n')
                self.reseal(root, case)
                with self.subTest(profile=profile, case=case), self.assertRaises(ValueError):
                    self.base.validate(root)
                path.write_text(original)
                self.reseal(root, case)
                config = directory / 'haproxy.cfg'
                original_config = config.read_text()
                config.write_text(original_config.replace('phase4-mode ' + bundle.phase4_mode(case), 'phase4-mode strict'))
                self.reseal(root, case)
                with self.assertRaises(ValueError):
                    self.base.validate(root)
                self.fixture_index += 1
                self.base.root = self.original_root / ('c' + str(self.fixture_index))
                self.base.root.mkdir(mode=448)
