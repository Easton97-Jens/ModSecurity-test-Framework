"""Regression guards for source-bound Envoy host and physical-action evidence."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest

import yaml

from connector_native_tests import envoy_native as native
from modsecurity_test_framework.event_integrity import event_integrity_hash


class EnvoyConfigurationTests(unittest.TestCase):
    @staticmethod
    def source():
        # A representative source-template shape; actual host runs always load
        # and hash the selected Parent template rather than this unit fixture.
        return yaml.safe_dump({
            "static_resources": {"listeners": [{
                "filter_chains": [{"filters": [{"typed_config": {
                    "http_filters": [{
                        "name": "envoy.filters.http.ext_proc",
                        "typed_config": {
                            "processing_mode": {"request_body_mode": "STREAMED",
                                                "response_body_mode": "STREAMED"},
                            "failure_mode_allow": False, "allow_mode_override": False,
                            "message_timeout": "0.2s",
                        }}]}}]}]}]}})

    def render(self, source=None, mode="streaming"):
        return yaml.safe_load(native.render_configuration(
            source or self.source(), ports={"service": 9001, "upstream": 9002},
            certificate=Path("/external/tls/certificate.pem"),
            key=Path("/external/tls/private.key"), version="1.40.2",
            request_mode=mode))

    @staticmethod
    def manager(configuration):
        return configuration["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]

    def test_explicit_correlation_retains_the_transport_failure_controls(self):
        manager = self.manager(self.render())
        self.assertTrue(manager["preserve_external_request_id"])
        processor = manager["http_filters"][0]["typed_config"]
        self.assertEqual(processor["message_timeout"], "0.2s")
        self.assertFalse(processor["failure_mode_allow"])
        self.assertFalse(processor["allow_mode_override"])
        self.assertEqual(processor["metadata_options"]["receiving_namespaces"]["untyped"],
                         ["msconnector"])

    def test_buffered_requests_do_not_change_streaming_responses(self):
        processor = self.manager(self.render(mode="buffered"))["http_filters"][0]["typed_config"]
        self.assertEqual(processor["processing_mode"],
                         {"request_body_mode": "BUFFERED", "response_body_mode": "STREAMED"})

    def test_unqualified_modes_and_changed_source_controls_are_rejected(self):
        with self.assertRaises(native.NativeLaneError):
            self.render(mode="none")
        source = self.source().replace("failure_mode_allow: false", "failure_mode_allow: true")
        with self.assertRaises(native.NativeLaneError):
            self.render(source)
        with self.assertRaises(native.NativeLaneError):
            self.render(self.source() + "\nunresolved: '@UNSUPPLIED@'\n")


class EnvoyCompositeConfigurationTests(unittest.TestCase):
    @staticmethod
    def source():
        document = yaml.safe_load(EnvoyConfigurationTests.source())
        listener = document["static_resources"]["listeners"][0]
        listener["filter_chains"][0]["transport_socket"] = {
            "typed_config": {"common_tls_context": {}}}
        manager = EnvoyConfigurationTests.manager(document)
        processor = manager["http_filters"][0]["typed_config"]
        processor["processing_mode"].update(request_header_mode="SKIP",
                                             request_body_mode="NONE",
                                             response_header_mode="SEND")
        processor["grpc_service"] = {"envoy_grpc": {"cluster_name": "composite"}, "timeout": "0.2s"}
        processor["metadata_options"] = {"forwarding_namespaces": {
            "untyped": ["envoy.filters.http.ext_authz"]}}
        manager["http_filters"][:0] = [
            {"name": "envoy.filters.http.header_mutation", "typed_config": {"mutations": {
                "request_mutations": [{"remove": "x-msconnector-composite-lease"}]}}},
            {"name": "envoy.filters.http.ext_authz", "typed_config": {
                "failure_mode_allow": False, "grpc_service": copy.deepcopy(processor["grpc_service"]),
                "with_request_body": {"max_request_bytes": 33, "allow_partial_message": False,
                                      "pack_as_bytes": True}}}]
        return document

    def render(self, document, mode="streaming"):
        return yaml.safe_load(native.render_configuration(
            yaml.safe_dump(document), ports={"service": 9001, "upstream": 9002},
            certificate=Path("/external/tls/certificate.pem"),
            key=Path("/external/tls/private.key"), version="1.40.2",
            request_mode=mode, adapter="ext_authz"))

    def test_observer_stays_response_only_for_both_runtime_request_modes(self):
        for mode in ("streaming", "buffered"):
            manager = EnvoyConfigurationTests.manager(self.render(self.source(), mode))
            processor = manager["http_filters"][2]["typed_config"]
            self.assertEqual(processor["processing_mode"], {
                "request_header_mode": "SKIP", "request_body_mode": "NONE",
                "response_header_mode": "SEND", "response_body_mode": "STREAMED"})
            self.assertEqual(processor["metadata_options"]["forwarding_namespaces"], {
                "untyped": ["envoy.filters.http.ext_authz"]})

    def test_partial_body_wrong_namespace_and_missing_header_removal_are_refused(self):
        for fault in ("partial", "namespace", "header", "second-request-owner"):
            document = self.source()
            filters = EnvoyConfigurationTests.manager(document)["http_filters"]
            if fault == "partial":
                filters[1]["typed_config"]["with_request_body"]["allow_partial_message"] = True
            elif fault == "namespace":
                filters[2]["typed_config"]["metadata_options"]["forwarding_namespaces"] = {"typed": ["other"]}
            elif fault == "header":
                filters[0]["typed_config"]["mutations"]["request_mutations"] = []
            else:
                filters[2]["typed_config"]["processing_mode"]["request_header_mode"] = "SEND"
            with self.subTest(fault=fault), self.assertRaises(native.NativeLaneError):
                self.render(document)


class EnvoyCompositeOriginTests(unittest.TestCase):
    def test_original_request_decisions_gate_origin_and_keep_complete_body_bytes(self):
        cases = [{"transaction_id": "deny", "upstream_expected": False, "expected_request_bytes": 0},
                 {"transaction_id": "allow", "upstream_expected": True, "expected_request_bytes": 33}]
        observation = {"transaction_id": "allow", "request_bytes": 33,
                       "internal_lease_header_present": False}
        self.assertEqual(native.verify_composite_upstream([observation], cases)["requests"], 1)
        for rows in ([observation, observation], [],
                     [dict(observation, transaction_id="deny")],
                     [dict(observation, request_bytes=32)],
                     [dict(observation, internal_lease_header_present=True)]):
            with self.subTest(rows=rows), self.assertRaises(native.NativeLaneError):
                native.verify_composite_upstream(rows, cases)

    def test_http_origin_requires_explicit_private_context_removal_evidence(self):
        cases = [{"transaction_id": "allow", "upstream_expected": True, "expected_request_bytes": 3}]
        row = {"transaction_id": "allow", "request_bytes": 3,
               "internal_lease_header_present": False, "internal_context_header_present": False}
        self.assertTrue(native.verify_composite_upstream([row], cases, private_http=True)[
            "internal_context_headers_removed"])
        for value in (True, None):
            with self.subTest(value=value), self.assertRaises(native.NativeLaneError):
                native.verify_composite_upstream([dict(row, internal_context_header_present=value)],
                                                cases, private_http=True)


class EnvoyHttpConfigurationTests(unittest.TestCase):
    @staticmethod
    def source():
        document = EnvoyCompositeConfigurationTests.source()
        filters = EnvoyConfigurationTests.manager(document)["http_filters"]
        filters[0]["typed_config"]["mutations"]["request_mutations"].extend(
            {"remove": name} for name in native.HTTP_CONTEXT)
        authorization = filters[1]["typed_config"]
        authorization.pop("grpc_service")
        authorization.update(
            encode_raw_headers=True, status_on_error={"code": "ServiceUnavailable"},
            allowed_headers={"patterns": [{"safe_regex": {"regex": ".*"}}]},
            http_service={
                "server_uri": {"uri": "http://msconnector-authorization",
                               "cluster": "msconnector_http_authorization", "timeout": "0.2s"},
                "authorization_request": {"headers_to_add": [
                    {"key": key, "value": value} for key, value in native.HTTP_CONTEXT.items()]},
                "authorization_response": {
                    **{name: {"patterns": [{"safe_regex": {"regex": "^$"}}]} for name in (
                        "allowed_upstream_headers", "allowed_upstream_headers_to_append",
                        "allowed_client_headers_on_success")},
                    "allowed_client_headers": {"patterns": [
                        {"exact": "content-type"}, {"exact": "location"}]},
                    "dynamic_metadata_from_headers": {"patterns": [
                        {"exact": name} for name in ("version", "lease", "terminal")]}}})
        document["static_resources"]["clusters"] = [{
            "name": "msconnector_http_authorization", "connect_timeout": "0.2s",
            "load_assignment": {"endpoints": [{"lb_endpoints": [{"endpoint": {"address": {
                "pipe": {"path": "@AUTHZ_HTTP_SOCKET@"}}}}]}]}}]
        return document

    def render(self, document, **overrides):
        arguments = dict(ports={"service": 9001, "upstream": 9002},
                         certificate=Path("/external/tls/certificate.pem"),
                         key=Path("/external/tls/private.key"), version="1.40.2",
                         request_mode="streaming", adapter="ext_authz", authz_transport="http",
                         authz_socket=Path("/external/private/a.sock"))
        arguments.update(overrides)
        return yaml.safe_load(native.render_configuration(yaml.safe_dump(document), **arguments))

    def test_private_http_does_not_change_the_response_only_observer(self):
        for mode in ("streaming", "buffered"):
            configuration = self.render(self.source(), request_mode=mode)
            filters = EnvoyConfigurationTests.manager(configuration)["http_filters"]
            self.assertEqual(filters[2]["typed_config"]["processing_mode"]["request_header_mode"], "SKIP")
            self.assertEqual(filters[2]["typed_config"]["processing_mode"]["request_body_mode"], "NONE")
            self.assertNotIn("grpc_service", filters[1]["typed_config"])
            self.assertIn("grpc_service", filters[2]["typed_config"])

    def test_context_metadata_forwarding_and_tcp_fallback_changes_are_refused(self):
        for fault in ("context", "removal", "upstream", "client", "metadata", "tcp", "timeout", "grpc"):
            document = self.source()
            filters = EnvoyConfigurationTests.manager(document)["http_filters"]
            authorization = filters[1]["typed_config"]
            service = authorization["http_service"]
            if fault == "context":
                service["authorization_request"]["headers_to_add"][-1]["value"] = "%REQ(CONTENT-LENGTH)%"
            elif fault == "removal":
                filters[0]["typed_config"]["mutations"]["request_mutations"].pop()
            elif fault in {"upstream", "client"}:
                name = "allowed_upstream_headers" if fault == "upstream" else "allowed_client_headers_on_success"
                service["authorization_response"][name] = {"patterns": [{"safe_regex": {"regex": ".*"}}]}
            elif fault == "metadata":
                service["authorization_response"]["dynamic_metadata_from_headers"]["patterns"].pop()
            elif fault == "tcp":
                endpoint = document["static_resources"]["clusters"][0]["load_assignment"]["endpoints"][0]
                endpoint["lb_endpoints"][0]["endpoint"]["address"] = {
                    "socket_address": {"address": "127.0.0.1", "port_value": 9001}}
            elif fault == "timeout":
                service["server_uri"]["timeout"] = "5s"
            else:
                authorization["grpc_service"] = {}
            with self.subTest(fault=fault), self.assertRaises(native.NativeLaneError):
                self.render(document)

    def test_missing_relative_and_overlong_socket_paths_are_refused(self):
        for path in (None, Path("relative.sock"), Path("/external/../a.sock"), Path("/" + "x" * 108)):
            with self.subTest(path=path), self.assertRaises(native.NativeLaneError):
                self.render(self.source(), authz_socket=path)

    def test_actual_socket_evidence_rejects_regular_files_and_public_permissions(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMP_ROOT"], prefix="evhs-") as temporary:
            path = Path(temporary) / "a.sock"
            path.write_bytes(b"fixture")
            with self.assertRaises(native.NativeLaneError):
                native.private_socket_evidence(path)
            path.unlink()
            # CI storage roots may exceed sockaddr_un's path bound. Bind via
            # our open directory descriptor while validating the real inode
            # at its canonical storage path; no cwd or shared state changes.
            directory = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with socket.socket(socket.AF_UNIX) as listener:
                    listener.bind(f"/proc/self/fd/{directory}/a.sock")
                    path.chmod(0o600)
                    self.assertEqual(native.private_socket_evidence(path)["socket_mode"], "0600")
                    path.chmod(0o666)
                    with self.assertRaises(native.NativeLaneError):
                        native.private_socket_evidence(path)
                    path.chmod(0o600)
                    path.parent.chmod(0o755)
                    with self.assertRaises(native.NativeLaneError):
                        native.private_socket_evidence(path)
            finally:
                os.close(directory)

    def test_fixed_context_and_association_headers_are_observed_without_retaining_values(self):
        for name in (*native.HTTP_CONTEXT, *native.ASSOCIATION_HEADERS):
            with self.subTest(name=name):
                self.assertTrue(native.internal_headers_present({name: "fixture"}, response=True))
        self.assertFalse(native.internal_headers_present({"content-type": "text/plain"}, response=True))


class EnvoyPhysicalEvidenceTests(unittest.TestCase):
    @staticmethod
    def observed(truncated=False):
        return {"status": 200, "body": native.PREFIX if truncated else native.PREFIX + native.LATE,
                "truncated": truncated, "first_byte_before_eos": True,
                "first_prefix_bytes": len(native.PREFIX),
                "framing_error": "IncompleteRead" if truncated else None}

    def test_actual_prefix_can_support_safe_completion_or_strict_truncation(self):
        for truncated in (False, True):
            with self.subTest(truncated=truncated):
                native.verify_physical_observation(
                    self.observed(truncated), expected_body=native.PREFIX + native.LATE,
                    expected_status=200, truncated=truncated, late=True)

    def test_late_action_requires_the_client_barrier_even_with_expected_status(self):
        for key, value in (("first_byte_before_eos", False), ("first_prefix_bytes", 0)):
            observed = self.observed(True)
            observed[key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_physical_observation(
                        observed, expected_body=native.PREFIX + native.LATE,
                        expected_status=200, truncated=True, late=True)

    def test_local_reply_or_missing_transport_error_cannot_be_promoted_to_an_abort(self):
        for key, value in (("status", 500), ("body", native.PREFIX + b"foreign-data"),
                           ("truncated", False), ("framing_error", None)):
            observed = self.observed(True)
            observed[key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_physical_observation(
                        observed, expected_body=native.PREFIX + native.LATE,
                        expected_status=200, truncated=True, late=True)


    def test_sent_payload_and_completed_http_message_are_separate_observations(self):
        observed = self.observed(True)
        observed["body"] = native.PREFIX + native.LATE
        native.verify_physical_observation(
            observed, expected_body=native.PREFIX + native.LATE,
            expected_status=200, truncated=True, late=True)
        with self.assertRaises(native.NativeLaneError):
            native.verify_physical_observation(
                observed, expected_body=native.PREFIX + native.LATE,
                expected_status=200, truncated=False, late=True)


class EnvoyEventEvidenceTests(unittest.TestCase):
    @staticmethod
    def rows():
        fixture = Path(__file__).resolve().parents[2] / \
            "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        base = json.loads(fixture.read_text())["common"][0]
        base.update(connector="envoy", integration_mode="ext_proc", run_id="envoy-fixture",
                    transaction_id="envoy-123-1", action="allow", requested_action="allow",
                    actual_action="none", rule_id="", reason="", http_status=0,
                    response_committed=False, connection_aborted=False,
                    client_disconnected=False, upstream_disconnected=False,
                    cleanup_reason=None, status="ok", event="phase_complete")
        rows = []
        previous = 0
        for index, phase in enumerate(("request_headers", "request_body", "response_headers",
                                       "response_body", "logging"), 1):
            row = copy.deepcopy(base)
            row.update(phase=phase, sequence=index, previous_event_hash=previous)
            if phase == "logging":
                row.update(event="transaction_cleanup", cleanup_reason="normal", eos_seen=True)
            row["event_hash"] = previous = event_integrity_hash(row, previous)
            rows.append(row)
        return rows

    @staticmethod
    def cases():
        return [{"transaction_id": "envoy-123-1", "name": "allow", "late": False}]

    @staticmethod
    def rehash(rows):
        previous = 0
        for row in rows:
            row["previous_event_hash"] = previous
            row["event_hash"] = previous = event_integrity_hash(row, previous)
        return rows

    def verify(self, rows):
        return native.verify_events(rows, "envoy-fixture", 123, self.cases())

    def test_complete_native_transaction_uses_the_independent_common_projection(self):
        observed = self.verify(self.rows())
        self.assertEqual(observed, {"transactions": 1, "events": 5,
                                   "cleanup_reasons": {"normal": 1},
                                   "original_hashes_verified": True})

    def test_composite_events_require_their_own_adapter_identity(self):
        rows = self.rows()
        for row in rows:
            row["integration_mode"] = "ext_authz"
        self.rehash(rows)
        self.assertEqual(native.verify_events(rows, "envoy-fixture", 123, self.cases(),
                                             adapter="ext_authz")["transactions"], 1)
        with self.assertRaises(native.NativeLaneError):
            self.verify(rows)
        with self.assertRaises(native.NativeLaneError):
            native.verify_events(self.rows(), "envoy-fixture", 123, self.cases(), adapter="ext_authz")

    def test_host_body_rejection_has_no_invented_native_transaction(self):
        cases = self.cases() + [{"transaction_id": "envoy-123-2", "host_buffer_reject": True}]
        self.assertEqual(native.verify_events(self.rows(), "envoy-fixture", 123, cases)["transactions"], 1)
        extra = copy.deepcopy(self.rows()[0])
        extra["transaction_id"] = "envoy-123-2"
        extra["sequence"] = 1
        extra["previous_event_hash"] = self.rows()[-1]["event_hash"]
        extra["event_hash"] = event_integrity_hash(extra, extra["previous_event_hash"])
        with self.assertRaises(native.NativeLaneError):
            native.verify_events(self.rows() + [extra], "envoy-fixture", 123, cases)

    def test_changed_native_fields_fail_original_hash_verification(self):
        rows = self.rows()
        rows[0]["http_status"] = 451
        with self.assertRaises(native.NativeLaneError):
            self.verify(rows)

    def test_rehashed_records_cannot_change_operator_or_transaction_ownership(self):
        for key, value in (("run_id", "client-run"), ("transaction_id", "envoy-456-1"),
                           ("connector", "other")):
            rows = self.rows()
            for row in rows:
                row[key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_missing_duplicate_or_wrong_cleanup_cannot_pass_even_after_rehash(self):
        missing = self.rows()[:-1]
        duplicate = self.rows()
        duplicate.append(copy.deepcopy(duplicate[-1]))
        duplicate[-1]["sequence"] = 6
        wrong = self.rows()
        wrong[-1]["cleanup_reason"] = "transaction_error"
        for rows in (missing, duplicate, wrong):
            with self.subTest(length=len(rows)):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_rpc_events_cannot_invent_the_clients_physical_abort(self):
        for key, value in (("event", "host_action"), ("connection_aborted", True)):
            rows = self.rows()
            rows[3][key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_redirect_is_distinct_from_deny_in_native_rule_evidence(self):
        rows = self.rows()
        rows.pop(3)
        for index, row in enumerate(rows, 1):
            row["sequence"] = index
        rows[2].update(event="engine_decision", action="redirect", requested_action="redirect",
                       rule_id="992005", http_status=307,
                       reason="ModSecurity rule requested an intervention")
        cases = [{"transaction_id": "envoy-123-1", "name": "redirect",
                  "rule_id": "992005", "requested_action": "redirect", "native_http_status": 307}]
        observed = native.verify_events(
            self.rehash(rows), "envoy-fixture", 123, cases)
        self.assertEqual(observed["transactions"], 1)
        rows[2].update(action="deny", requested_action="deny", http_status=403)
        with self.assertRaises(native.NativeLaneError):
            native.verify_events(self.rehash(rows), "envoy-fixture", 123, cases)


    def test_native_limit_retains_its_typed_event_and_error_cleanup(self):
        rows = self.rows()
        rows[3].update(event="body_limit", action="deny", requested_action="deny",
                       http_status=403, rule_id="", reason="response_body_limit_exceeded",
                       body_limit_outcome="reject", eos_seen=True, response_committed=True)
        rows[-1].update(status="error", cleanup_reason="transaction_error")
        cases = [{"transaction_id": "envoy-123-1", "name": "native-limit",
                  "native_limit": True, "late": True}]
        observed = native.verify_events(self.rehash(rows), "envoy-fixture", 123, cases)
        self.assertEqual(observed["cleanup_reasons"], {"transaction_error": 1})
        for position, field, value in ((3, "event", "engine_decision"),
                                       (4, "status", "ok"), (3, "rule_id", "992004")):
            changed = copy.deepcopy(rows)
            changed[position][field] = value
            with self.subTest(field=field):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_events(self.rehash(changed), "envoy-fixture", 123, cases)



class EnvoyHostCauseTests(unittest.TestCase):
    def test_native_server_error_is_not_an_authorization_transport_error(self):
        cases = [{"transaction_id": "envoy-123-1", "request_terminal": True, "native_http_status": 503}]
        clients = [{"transaction_id": "envoy-123-1", "observed": {"status": 503}}]
        row = {"transaction_id": "envoy-123-1", "http_status": 503,
               "response_body_bytes": 21, "flags": "UAEX", "details": "ext_authz_denied"}
        self.assertEqual(native.verify_host_log([row], cases, clients, "off")["transactions"], 1)
        for fault in ({**row, "details": "ext_authz_error"}, {**row, "http_status": 403}):
            with self.subTest(fault=fault), self.assertRaises(native.NativeLaneError):
                native.verify_host_log([fault], cases, clients, "off")

    def test_strict_host_error_is_distinct_from_a_timeout_and_visible_status(self):
        cases = [{"transaction_id": "envoy-123-1", "late": True}]
        clients = [{"transaction_id": "envoy-123-1", "observed": {"status": 200}}]
        rows = [{"transaction_id": "envoy-123-1", "http_status": 500,
                 "response_body_bytes": 18, "flags": "LR",
                 "details": "ext_proc_error_gRPC_error_10{late_rule}"}]
        observed = native.verify_host_log(rows, cases, clients, "strict")
        self.assertEqual(observed["observed"]["envoy-123-1"]["client_visible_status"], 200)
        self.assertEqual(observed["observed"]["envoy-123-1"]["http_status"], 500)
        rows[0]["details"] = "ext_proc_error_gRPC_error_4{deadline}"
        with self.assertRaises(native.NativeLaneError):
            native.verify_host_log(rows, cases, clients, "strict")

    def test_host_records_require_the_original_case_and_native_reject_code(self):
        cases = [{"transaction_id": "envoy-123-1", "native_limit": True}]
        clients = [{"transaction_id": "envoy-123-1", "observed": {"status": 200}}]
        row = {"transaction_id": "envoy-123-1", "http_status": 500,
               "response_body_bytes": 22, "flags": "LR",
               "details": "ext_proc_error_gRPC_error_9{native_reject}"}
        self.assertEqual(native.verify_host_log([row], cases, clients, "safe")["transactions"], 1)
        for records in ([], [row, row], [{**row, "transaction_id": "envoy-456-1"}]):
            with self.subTest(count=len(records)):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_host_log(records, cases, clients, "safe")



class ServiceSelectionTests(unittest.TestCase):
    def test_http_selection_is_explicit_and_requires_composite_before_allocation(self):
        native.validate_transport("ext_authz", "http")
        for adapter in ("ext_proc", "ext_authz"):
            native.validate_transport(adapter, "grpc")
        for adapter, transport in (("ext_proc", "http"), ("ext_authz", "other")):
            with self.subTest(adapter=adapter), self.assertRaises(native.NativeLaneError):
                native.validate_transport(adapter, transport)
    def test_existing_entry_keeps_both_original_adapter_defaults(self):
        for adapter in ("ext_proc", "ext_authz"):
            self.assertEqual(native.service_selection(adapter, "engvoyext_proc"),
                             ("modsecurity-connector-envoy-ext-proc", "engvoyext_proc"))

    def test_standalone_entry_selects_only_the_canonical_composite(self):
        self.assertEqual(native.service_selection("ext_authz", "envoy-ext-authz"),
                         ("modsecurity-connector-envoy-ext-authz", "envoy-ext-authz"))
        with self.assertRaises(ValueError):
            native.service_selection("ext_proc", "envoy-ext-authz")

    def test_unregistered_package_or_adapter_cannot_be_selected(self):
        with self.assertRaises(ValueError):
            native.service_selection("ext_authz", "unregistered-binary")
        with self.assertRaises(ValueError):
            native.service_selection("unregistered-adapter", "engvoyext_proc")

if __name__ == "__main__":
    unittest.main()
