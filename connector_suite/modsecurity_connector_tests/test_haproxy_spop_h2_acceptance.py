"""Cross-process claim and lifecycle corruption controls for real SPOP/H2."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from modsecurity_connector_tests.test_haproxy_h2_acceptance import (
    complete_wire_fixture, cleanup_fixture, native_observation_fixture)

PATH = Path(__file__).resolve().parents[1] / "adapters/haproxy/harness/haproxy_spop_h2_acceptance.py"
SPEC = importlib.util.spec_from_file_location("spop_h2_acceptance", PATH)
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class SPOPHTTP2AcceptanceTests(unittest.TestCase):
    def test_failed_port_reservation_starts_no_upstream_listener(self):
        allocated = []

        class Upstream:
            def __init__(self, scenario, paths):
                self.listener = socket.socket()
                self.listener.bind(("127.0.0.1", 0))
                self.listener.listen()
                self.stop = threading.Event()
                allocated.append(self)

            def serve_forever(self):
                self.stop.wait(3)

        shared = SimpleNamespace(SCENARIOS={"allow": "streaming"},
                                 STREAM=SimpleNamespace(Upstream=Upstream))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = SimpleNamespace(run_id="unit")
            try:
                with patch.object(ADAPTER.subprocess, "run"), patch.object(
                        ADAPTER, "free_port", side_effect=OSError("reservation failed")):
                    with self.assertRaisesRegex(OSError, "reservation failed"):
                        ADAPTER.run_case(args, "allow", root / "case", root / "socket", shared)
            finally:
                for upstream in allocated:
                    upstream.stop.set()
                    upstream.listener.close()
            self.assertEqual(allocated, [], "a failed reservation created a live upstream")

    def test_native_runtime_root_rejects_traversal_links_and_existing_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            candidate = root / "owned"
            self.assertEqual(ADAPTER.reserve_runtime_root(candidate), candidate)
            self.assertEqual(candidate.stat().st_mode & 0o777, 0o700)
            (candidate / "sentinel").write_text("retained")
            with self.assertRaises(ValueError):
                ADAPTER.reserve_runtime_root(candidate)
            self.assertEqual((candidate / "sentinel").read_text(), "retained")
            traversal = root / ".." / "forbidden-runtime-root"
            with self.assertRaises(ValueError):
                ADAPTER.reserve_runtime_root(traversal)
            link = root / "link"
            link.symlink_to(candidate, target_is_directory=True)
            linked_child = link / "child"
            with self.assertRaises(ValueError):
                ADAPTER.reserve_runtime_root(linked_child)
            self.assertFalse((candidate / "child").exists())

    def fixture(self, case="allow"):
        access, native, agent, decisions, sent = [], [], [], [], []
        for index, (role, stream) in enumerate((("peer", 1), ("target", 3), ("followup", 5)), 1):
            transaction = f"{index:08x}-0000-4000-8000-000000000000"
            handle_hash = str(index) * 64
            htx = f"haproxy-htx-{index}"
            uri = "/acceptance/spop-allow/" + role
            access.append({"uri": uri, "transaction_id": htx, "spop_transaction_id": transaction,
                           "status": 200, "http_major": 2, "alpn": "h2", "client_port": 12345})
            sent.append({"stream_id": stream, "path": uri, "method": "GET", "body_bytes": 0,
                         "body_sha256": ADAPTER.hashlib.sha256(b"").hexdigest()})
            native.extend((f"modsecurity-htx-test: cleanup transaction_id={htx} native_released=1 companion_closed=1",
                           f"modsecurity-htx-test: claim transaction_id={htx} handle_sha256={handle_hash}"))
            agent.extend((f"spop-h2-test: event=cleanup transaction_id={transaction} native_cleanup_returned=1 contract_cleared=1",
                          f"spop-h2-test: event=handoff transaction_id={transaction} handle_sha256={handle_hash} lease={index}",
                          f"spop-h2-test: event=claim transaction_id=none handle_sha256={handle_hash} lease={index}"))
            decisions.append({"transaction_id": transaction, "modsecurity_processed": True,
                              "connector": "haproxy", "integration_mode": "spoe-spop-agent", "status": "ok",
                              "phase": 2, "rule_id": 0, "eos_seen": True, "body_truncated": False,
                              "body_bytes_seen": 0, "body_bytes_inspected": 0})
            if role != "target" or case not in ("phase1", "phase2", "phase3", "client_cancel", "upstream_reset"):
                rule, status, disruptive = ((1100301, 403, 1) if role == "target" and case in (
                    "phase4_safe", "phase4_strict", "phase4_off") else (0, 200, 0))
                if role == "target" and case == "limit_reject":
                    rule, status, disruptive = 0, 403, 1
                agent.append(f"spop-h2-test: event=owner_eos transaction_id={transaction} "
                             f"phase=4 rule_id={rule} status={status} disruptive={disruptive}")
        transactions = {role: row["spop_transaction_id"] for role, row in zip(("peer", "target", "followup"), access)}
        decisions.extend(native_observation_fixture(
            case, transactions, request_mode="spoe-spop-agent", response_mode="spop-htx-response-companion"))
        wire = {"alpn": "h2", "tls_verified": True, "tls_version": "TLSv1.3", "body_bytes": {"1": 26, "3": 26, "5": 26}, "status": {str(value): 200 for value in (1, 3, 5)},
                "frames": [{"type": 0, "stream_id": 3, "size": 18, "monotonic_ns": 20}],
                "terminal": {str(value): {"type": 0, "flags": 1} for value in (1, 3, 5)}, "requests": sent}
        upstream = {"first_byte_before_eos": True, "first_byte_observation": {"stream_id": 3, "wire_data_monotonic_ns": 20,
                    "monotonic_ns": 25, "target_eos_held": True, "target_eos_sent": False, "target_response_finished": False},
                    "paths": {"/acceptance/spop-allow/target": {"first_chunk_write_started_monotonic": 0.00000001, "first_chunk_written_monotonic": 0.00000001, "released_monotonic": 0.00000003}}, "driver_error": None, "target_cleanup_before_peer_release": True, "all_cleanup_before_tls_close": True}
        complete_wire_fixture(wire, case, companion=True)
        cleanup = cleanup_fixture(companion=True)
        return [case, wire, access, "\n".join(native), "\n".join(agent), decisions, upstream, cleanup]

    def test_actual_three_role_cross_process_join(self):
        self.assertEqual(ADAPTER.validate_case(*self.fixture())["status"], "PASS")

    def test_early_spop_deny_retires_unclaimed_context_without_inventing_lease(self):
        args = self.fixture("phase1")
        args[1]["body_bytes"]["3"] = 0
        args[1]["status"]["3"] = 403
        args[2][1]["status"] = 403
        args[5][1]["rule_id"] = 1100001
        args[5][1]["phase"] = 1
        args[5][1].update(live_executed=True, decision="deny", disruptive=True,
                          intervention_status=403, http_status=403,
                          reason="modsecurity_disruptive_intervention", reason_code="modsecurity_disruptive_intervention")
        target = args[2][1]["spop_transaction_id"]
        args[3] = "\n".join(line for line in args[3].splitlines() if "transaction_id=haproxy-htx-2 " not in line)
        args[3] += "\nmodsecurity-htx-test: context_detached host_stream_id=2 handle_present=0 native_released=1 companion_closed=0"
        args[4] = "\n".join(line for line in args[4].splitlines() if not
                            (f"event=handoff transaction_id={target}" in line or
                             "event=claim transaction_id=none handle_sha256=" + "2" * 64 in line))
        self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
        args[3] = args[3].replace("handle_present=0", "handle_present=1")
        with self.assertRaises(ValueError):
            ADAPTER.validate_case(*args)

    def test_owner_eos_rule_and_independent_host_action_are_required(self):
        for case, action in (("phase4_safe", "log_only"), ("phase4_strict", "abort_connection")):
            args = self.fixture(case)
            args[1]["body_bytes"]["3"] = 45 if case == "phase4_safe" else 18
            owner = args[2][1]["spop_transaction_id"]
            args[3] += f"\nmodsecurity-htx: response-companion phase-4 intervention; transaction_id=haproxy-htx-2 rule_id= requested=deny host_action={action}"
            if case == "phase4_strict":
                self.assertEqual(args[1]["terminal"]["3"]["reset_code"], 8)
            self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
            for old, new in (("rule_id=1100301", "rule_id=1100302"),
                             (f"transaction_id={owner} phase=4", "transaction_id=foreign phase=4"),
                             ("status=403 disruptive=1", "status=200 disruptive=0")):
                corrupted = deepcopy(args)
                corrupted[4] = corrupted[4].replace(old, new)
                with self.subTest(case=case, old=old), self.assertRaises(ValueError):
                    ADAPTER.validate_case(*corrupted)
            duplicate = deepcopy(args)
            target_eos = next(line for line in args[4].splitlines()
                              if f"event=owner_eos transaction_id={owner} " in line)
            duplicate[4] += "\n" + target_eos
            with self.assertRaises(ValueError):
                ADAPTER.validate_case(*duplicate)
            missing_host = deepcopy(args)
            missing_host[3] = "\n".join(args[3].splitlines()[:-1])
            with self.assertRaises(ValueError):
                ADAPTER.validate_case(*missing_host)

    def test_disruptive_p4_retained_common_outcome_must_agree_with_host_and_wire(self):
        for case in ("phase4_safe", "phase4_strict"):
            args = self.fixture(case)
            aborted = case == "phase4_strict"
            action = "abort_connection" if aborted else "log_only"
            args[3] += ("\nmodsecurity-htx: response-companion phase-4 intervention; "
                        "transaction_id=haproxy-htx-2 rule_id= requested=deny host_action=" + action)
            outcome = {"transaction_id": args[2][1]["spop_transaction_id"], "connector": "haproxy",
                "integration_mode": "spop-htx-response-companion", "phase": "response_body",
                "reason": "native_response_intervention", "message_id": "MSCONN_EVENT_PHASE4_LATE_INTERVENTION",
                "event": "phase4_intervention", "status": "blocked", "http_status": 403,
                "requested_action": "deny", "action": action, "rule_id": "1100301", "eos_seen": True,
                "response_committed": True, "late_intervention": True, "actual_action": action,
                "transport_result": "connection_aborted" if aborted else "log_only",
                "connection_aborted": aborted, "original_http_status": 200,
                "visible_http_status": 0 if aborted else 200}
            args[5].append(outcome)
            if aborted:
                # Native Strict sends RELEASE, never a fictional OUTCOME.
                with self.assertRaises(ValueError):
                    ADAPTER.validate_case(*args)
                continue
            self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
            for changes in ({"actual_action": "log_only" if aborted else "abort_connection"},
                            {"transport_result": "log_only" if aborted else "connection_aborted"},
                            {"connection_aborted": not aborted}, {"visible_http_status": 403},
                            {"status": "error", "event": "engine_timeout"}, {"reason": "unknown"},
                            {"requested_action": "allow"}, {"http_status": 200},
                            {"rule_id": "0"}, {"event": ""}, {"message_id": "MSCONN_EVENT_RESPONSE_BLOCKED"},
                            {"action": "deny"},
                            {"phase": "response_headers", "actual_action": "abort_connection"},
                            {"phase": 4, "actual_action": "abort_connection"},
                            {"phase": None, "actual_action": "abort_connection"}):
                values = deepcopy(args)
                values[5][-1].update(changes)
                with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                    ADAPTER.validate_case(*values)
            duplicate = deepcopy(args)
            duplicate[5].append(dict(outcome))
            with self.assertRaises(ValueError):
                ADAPTER.validate_case(*duplicate)

    def test_safe_cannot_ignore_extra_common_abort_or_technical_error(self):
        original = self.fixture("phase4_safe")
        original[3] += ("\nmodsecurity-htx: response-companion phase-4 intervention; "
                        "transaction_id=haproxy-htx-2 rule_id= requested=deny host_action=log_only")
        for addition in ({"reason": "native_response_intervention", "actual_action": "abort_connection",
                          "transport_result": "connection_aborted", "connection_aborted": True},
                         {"event": "engine_timeout", "status": "error"}):
            for phase in ("response_body", "response_headers", 4, None):
                values = deepcopy(original)
                values[5].append({"transaction_id": original[2][1]["spop_transaction_id"],
                                  "phase": phase, **addition})
                with self.subTest(addition=addition, phase=phase), self.assertRaises(ValueError):
                    ADAPTER.validate_case(*values)

    def test_handle_lease_and_cleanup_corruption_fail_closed(self):
        for field, old, replacement in ((3, "handle_sha256=" + "2" * 64, "handle_sha256=" + "9" * 64),
                                        (4, "lease=2", "lease=99"),
                                        (4, "native_cleanup_returned=1", "native_cleanup_returned=0"),
                                        (3, "companion_closed=1", "companion_closed=0")):
            with self.subTest(field=field, old=old):
                args = self.fixture()
                args[field] = args[field].replace(old, replacement, 1)
                with self.assertRaises(ValueError):
                    ADAPTER.validate_case(*args)

    def test_safe_requires_normal_eos_bodies_and_first_byte_barrier(self):
        args = self.fixture("phase4_safe")
        owner = args[2][1]["spop_transaction_id"]
        args[3] += "\nmodsecurity-htx: response-companion phase-4 intervention; transaction_id=haproxy-htx-2 rule_id= requested=deny host_action=log_only"
        self.assertEqual(ADAPTER.validate_case(*args)["status"], "PASS")
        for mutation in (lambda a: a[1]["terminal"].update({"3": {"type": 3, "reset_code": 8}}),
                         lambda a: a[1].update(body_bytes={}), lambda a: a[1]["body_bytes"].update({"3": 0}),
                         lambda a: a[6].pop("first_byte_before_eos"),
                         lambda a: a[6]["first_byte_observation"].update(wire_data_monotonic_ns=99),
                         lambda a: a[6]["paths"]["/acceptance/spop-allow/target"].update(released_monotonic=0.000000015), lambda a: a[1]["terminal"]["3"].update(flags=0)):
            corrupted = deepcopy(args); mutation(corrupted)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ADAPTER.validate_case(*corrupted)

    def phase2_fixture(self):
        values = self.fixture("phase2")
        _, wire, access, native, agent, decisions, upstream, _ = values
        target = access[1]["spop_transaction_id"]
        bodies = ((1, b"no-crs-request-body-marker"), (2, b"benign-request-body"))
        for index, body in bodies:
            wire["requests"][index].update(method="POST", body_bytes=len(body),
                                            body_sha256=ADAPTER.hashlib.sha256(body).hexdigest())
            decisions[index].update(body_bytes_seen=len(body), body_bytes_inspected=len(body))
        access[1]["status"] = wire["status"]["3"] = 403
        decisions[1].update(rule_id=1100101, phase=2, live_executed=True, decision="deny", disruptive=True,
                            intervention_status=403, http_status=403,
                            reason="modsecurity_disruptive_intervention", reason_code="modsecurity_disruptive_intervention")
        # The healthy P2 getter intentionally refuses disruptive owners. This
        # legacy blocked row proves the native rule/phase, not invented EOS.
        for key in ("status", "eos_seen", "body_truncated", "body_bytes_seen", "body_bytes_inspected"):
            decisions[1].pop(key, None)
        values[3] = "\n".join(line for line in native.splitlines()
                                if "transaction_id=haproxy-htx-2 " not in line)
        values[3] += "\nmodsecurity-htx-test: context_detached host_stream_id=2 handle_present=0 native_released=1 companion_closed=0"
        values[4] = "\n".join(line for line in agent.splitlines() if not (
            f"event=handoff transaction_id={target}" in line
            or "event=claim transaction_id=none handle_sha256=" + "2" * 64 in line))
        upstream["paths"][wire["requests"][2]["path"]] = {
            "arrivals": 1, "method": "POST", "body_bytes": len(b"benign-request-body"),
            "body_sha256": ADAPTER.hashlib.sha256(b"benign-request-body").hexdigest()}
        return values

    def test_p2_block_has_healthy_benign_post_control_bound_to_upstream(self):
        original = self.phase2_fixture()
        self.assertEqual(ADAPTER.validate_case(*original)["status"], "PASS")
        followup = original[2][2]["spop_transaction_id"]
        mutations = {
            "wrong_native_phase": lambda values: next(row for row in values[5]
                if row.get("modsecurity_processed") and row.get("transaction_id") == followup).update(phase=1),
            "native_allow_instead_of_deny": lambda values: values[5][1].update(
                decision="pass", disruptive=False, intervention_status=200, http_status=200,
                reason="modsecurity_rule_observed", reason_code="modsecurity_rule_observed"),
            "missing_native_eos": lambda values: next(row for row in values[5]
                if row.get("modsecurity_processed") and row.get("transaction_id") == followup).pop("eos_seen"),
            "wrong_inspected": lambda values: next(row for row in values[5]
                if row.get("modsecurity_processed") and row.get("transaction_id") == followup).update(body_bytes_inspected=0),
            "truncated_native": lambda values: next(row for row in values[5]
                if row.get("modsecurity_processed") and row.get("transaction_id") == followup).update(body_truncated=True),
            "client_hash_only": lambda values: values[6]["paths"].pop(values[1]["requests"][2]["path"]),
            "foreign_upstream_body": lambda values: values[6]["paths"][values[1]["requests"][2]["path"]].update(body_sha256="0" * 64),
            "get_relabelled_post": lambda values: values[6]["paths"][values[1]["requests"][2]["path"]].update(method="GET"),
        }
        for label, mutate in mutations.items():
            values = deepcopy(original)
            mutate(values)
            with self.subTest(mutation=label), self.assertRaises(ValueError):
                ADAPTER.validate_case(*values)

    def test_precommit_response_denial_keeps_native_outcome_semantics(self):
        row = {"connector": "haproxy", "integration_mode": "spop-htx-response-companion",
               "message_id": "MSCONN_EVENT_RESPONSE_BLOCKED", "event": "phase3_intervention",
               "reason": "native_response_intervention", "status": "blocked", "http_status": 403,
               "action": "deny", "requested_action": "deny", "actual_action": "deny",
               "transport_result": "http_status", "visible_http_status": 403,
               "original_http_status": 200, "response_committed": False, "connection_aborted": False}
        ADAPTER._validate_native_early_denial("phase3", row)
        for changes in ({"requested_action": "allow"}, {"actual_action": "log_only"},
                        {"status": "error"}, {"visible_http_status": 200},
                        {"transport_result": "not_observable"}, {"response_committed": True},
                        {"event": ""}, {"event": "phase4_intervention"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ADAPTER._validate_native_early_denial("phase3", {**row, **changes})

    def interrupted_fixture(self, case):
        values = self.fixture(case)
        target = values[2][1]["spop_transaction_id"]
        row = {"transaction_id": target, "phase": "response_body", "connector": "haproxy",
               "integration_mode": "", "message_id": "MSCONN_EVENT_CONNECTOR_ERROR",
               "event": "connector_error", "reason": "connector_error", "status": "error",
               "requested_action": "error", "action": "error", "actual_action": "",
               "rule_id": "", "transport_result": "", "http_status": 0,
               "original_http_status": 0, "visible_http_status": 0,
               "body_bytes_seen": 0, "body_bytes_inspected": 0}
        for flag in ("late_intervention", "response_started", "response_committed", "headers_sent",
                     "body_started", "body_truncated", "connection_aborted", "client_disconnected",
                     "upstream_disconnected", "cancelled", "eos_seen"):
            row[flag] = False
        values[5].append(row)
        if case == "upstream_reset":
            values[6]["paths"][values[2][1]["uri"]]["upstream_aborted"] = True
        return values

    def test_interrupted_target_accepts_only_its_original_generic_teardown(self):
        for case in ("client_cancel", "upstream_reset"):
            original = self.interrupted_fixture(case)
            self.assertEqual(ADAPTER.validate_case(*original)["status"], "PASS")
            for changes in ({"message_id": "MSCONN_EVENT_ENGINE_TIMEOUT"},
                            {"event": "engine_timeout"}, {"reason": "protocol_error"},
                            {"requested_action": "deny"}, {"actual_action": "abort_connection"},
                            {"phase": "response_headers"}, {"phase": 4}, {"phase": None},
                            {"connection_aborted": True}, {"upstream_disconnected": True},
                            {"cancelled": True}, {"eos_seen": True},
                            {"transaction_id": original[2][0]["spop_transaction_id"]}):
                values = deepcopy(original)
                values[5][-1].update(changes)
                with self.subTest(case=case, changes=changes), self.assertRaises(ValueError):
                    ADAPTER.validate_case(*values)
            duplicate = deepcopy(original)
            duplicate[5].append(dict(duplicate[5][-1]))
            with self.assertRaises(ValueError):
                ADAPTER.validate_case(*duplicate)
            missing_cause = deepcopy(original)
            if case == "client_cancel":
                missing_cause[1]["frames"] = [row for row in missing_cause[1]["frames"]
                    if row.get("type") != "client_rst_stream"]
            else:
                missing_cause[6]["paths"][missing_cause[2][1]["uri"]].pop("upstream_aborted")
            with self.assertRaises(ValueError):
                ADAPTER.validate_case(*missing_cause)
            for other in ("phase4_safe", "phase4_off", "limit_reject", "phase4_strict"):
                with self.subTest(other=other), self.assertRaises(ValueError):
                    ADAPTER._validate_target_phase4_common(other, [original[5][-1]], original[5][-1]["transaction_id"])

    def test_all_claims_must_belong_to_observed_handoffs(self):
        original = self.fixture()
        mutations = ((3, "\nmodsecurity-htx-test: claim transaction_id=foreign handle_sha256=" + "9" * 64),
                     (4, "\nspop-h2-test: event=claim transaction_id=none handle_sha256=" + "9" * 64 + " lease=9"),
                     (4, "\nspop-h2-test: event=handoff transaction_id=foreign malformed=1"))
        for index, addition in mutations:
            values = deepcopy(original)
            values[index] += addition
            with self.subTest(index=index), self.assertRaises(ValueError):
                ADAPTER.validate_case(*values)

    def test_native_p4_matches_require_complete_bound_observation(self):
        original = self.fixture()
        target = original[2][1]["spop_transaction_id"]
        mutations = {
            "missing_complete": lambda values: values.__setitem__(5, [row for row in values[5]
                if not (row.get("transaction_id") == target and row.get("event") == "phase_complete")]),
            "missing_match": lambda values: values.__setitem__(5, [row for row in values[5]
                if not (row.get("transaction_id") == target and row.get("event") == "rule_match")]),
            "duplicate_complete": lambda values: values[5].extend([dict(row) for row in list(values[5])
                if row.get("transaction_id") == target and row.get("event") == "phase_complete"]),
            "foreign_match": lambda values: next(row for row in values[5]
                if row.get("event") == "rule_match").update(transaction_id="foreign"),
            "incomplete_snapshot": lambda values: next(row for row in values[5]
                if row.get("event") == "phase_complete").update(
                    event="observation_incomplete", reason="native_phase4_matches_incomplete", status="unsupported"),
            "wrong_phase": lambda values: next(row for row in values[5]
                if row.get("event") == "rule_match").update(phase="response_headers"),
            "wrong_rule": lambda values: next(row for row in values[5]
                if row.get("event") == "rule_match").update(rule_id=1100303),
            "wrong_owner_eos": lambda values: values.__setitem__(4, values[4].replace(
                f"event=owner_eos transaction_id={target} phase=4 rule_id=0 status=200 disruptive=0",
                f"event=owner_eos transaction_id={target} phase=4 rule_id=0 status=403 disruptive=1")),
        }
        for label, mutate in mutations.items():
            values = deepcopy(original)
            mutate(values)
            with self.subTest(mutation=label), self.assertRaises(ValueError):
                ADAPTER.validate_case(*values)

    def test_later_host_outcome_cannot_hide_abort_or_unsupported_transport(self):
        original = self.fixture()
        completed = next(row for row in original[5] if row.get("event") == "phase_complete")
        healthy = {**completed, "event": "host_outcome", "reason": "native_phase4_host_outcome",
                   "actual_action": "allow", "action": "allow", "status": "ok",
                   "transport_result": "http_status", "visible_http_status": 200,
                   "original_http_status": 200, "connection_aborted": False}
        allowed = deepcopy(original)
        allowed[5].append(healthy)
        self.assertEqual(ADAPTER.validate_case(*allowed)["status"], "PASS")
        mutations = ({"actual_action": "abort_connection", "status": "blocked", "connection_aborted": True,
                      "transport_result": "connection_aborted"},
                     {"transport_result": "unknown", "status": "unsupported"},
                     {"visible_http_status": 403}, {"status": "ok", "connection_aborted": True})
        for changes in mutations:
            values = deepcopy(original)
            values[5].append({**healthy, **changes})
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ADAPTER.validate_case(*values)
        duplicate = deepcopy(allowed)
        duplicate[5].append(dict(healthy))
        with self.assertRaises(ValueError):
            ADAPTER.validate_case(*duplicate)

    def test_duplicate_request_or_foreign_common_row_is_rejected(self):
        for addition in (dict(self.fixture()[5][0]),
                         {"transaction_id": "foreign", "event": "rule_match", "phase": "response_body"}):
            values = self.fixture()
            values[5].append(addition)
            with self.subTest(addition=addition), self.assertRaises(ValueError):
                ADAPTER.validate_case(*values)

    def test_real_wire_file_writer_failure_closes_socket_and_retains_failure(self):
        from tests.runners.native_h2_probe import StatusDecoder, WireClient
        left, right = socket.socketpair()
        class TLSWrapper:
            def version(self): return "TLSv1.3"
            def close(self): left.close()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "wire.json"
            output.write_text("existing writer record")
            client = WireClient.__new__(WireClient)
            client.socket = TLSWrapper(); client.decoder = StatusDecoder(); client.output = output
            client.records = []; client.bytes = {}; client.terminal = {}; client.sent = []; client.status = {}
            client.body_hashes = {}
            try:
                error = ADAPTER.close_wire(client, None)
                self.assertIn("wire evidence writer failed", error)
                self.assertEqual(left.fileno(), -1)
                self.assertEqual(output.read_text(), "existing writer record")
            finally:
                right.close()

    def test_reused_cross_process_handle_is_rejected(self):
        args = self.fixture()
        args[3] = args[3].replace("2" * 64, "1" * 64)
        args[4] = args[4].replace("2" * 64, "1" * 64)
        with self.assertRaises(ValueError):
            ADAPTER.validate_case(*args)

    def test_protocol_status_foreign_transactions_and_late_cleanup_fail_closed(self):
        mutations = [lambda args: args[1]["status"].update({"3": 403}),
                     lambda args: args[2][0].update(alpn="http/1.1"),
                     lambda args: args[2][2].update(client_port=12346),
                     lambda args: args[5][1].update(modsecurity_processed=False),
                     lambda args: args[6].update(target_cleanup_before_peer_release=False),
                     lambda args: args[6].update(all_cleanup_before_tls_close=False),
                     lambda args: args[7].update(socket_removed=False),
                     lambda args: args[1]["requests"].pop()]
        for mutation in mutations:
            args = deepcopy(self.fixture())
            mutation(args)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ADAPTER.validate_case(*args)


if __name__ == "__main__":
    unittest.main()
