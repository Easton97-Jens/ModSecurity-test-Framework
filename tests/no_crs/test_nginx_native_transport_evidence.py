"""Transport reader controls use synthetic fixtures, never native runtime proof."""
from copy import deepcopy
import json
import unittest

from modsecurity_test_framework.runners import nginx_native_transport_evidence as reader


RUN = "unit-run"


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def rows_encoded(values):
    return b"\n".join(encoded(row) for row in values) + b"\n"


def unit_fixture(case_id):
    token = reader.digest((RUN + ":" + case_id).encode())[:32]
    paths = {label: "/no-crs/transport/" + token + "/" + label for label in ("target", "control")}
    preheader = case_id in reader.PREHEADER_CASES
    request_body = case_id in reader.P2_CASES or case_id == "client_idle_timeout"
    status = 502 if preheader else None if request_body else 200
    target_body = b"upstream error\n" if preheader else reader.BODY_PREFIX
    if request_body:
        target_wire = b""
    elif case_id == "upstream_close_without_eos":
        target_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1c\r\n" + reader.BODY_PREFIX + b"\r\n"
    else:
        size = len(target_body) if preheader else 4096
        target_wire = f"HTTP/1.1 {status} expected\r\nContent-Length: {size}\r\n\r\n".encode() + target_body
    if case_id in {"upstream_reset_after_headers", "client_disconnect_after_response_headers"}:
        target_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n"
    control_wire = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(reader.CONTROL_BODY)}\r\n\r\n".encode()
                    + reader.CONTROL_BODY)
    raw = {"target-response.bin": target_wire, "control-response.bin": control_wire}
    clients = {}
    for index, label in enumerate(("target", "control")):
        partial = label == "target" and request_body
        method = "POST" if partial else "GET"
        request = f"{method} {paths[label]} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n".encode()
        if partial:
            request += b"Content-Length: 16\r\n"
        raw[label + "-request.bin"] = request + b"\r\n" + (b"a" * 8 if partial else b"")
        wire = raw[label + "-response.bin"]
        clients[label] = {
            "uri": paths[label], "method": method, "client_port": 40100 + index,
            "sent_request_body_bytes": 8 if partial else 0,
            "declared_request_body_bytes": 16 if partial else 0,
            "elapsed_ms": 202 if "timeout" in case_id and label == "target" else 10,
            "wire_bytes": len(wire), "wire_sha256": reader.digest(wire), "peer_eof": True,
            **reader.wire_response(wire),
        }
    target = clients["target"]
    target["boundary_ns"] = 20
    if case_id in reader.CLIENT_RESPONSE_CASES:
        target["client_action"] = ("close_after_headers" if case_id == "client_disconnect_after_response_headers"
                                   else "close_after_first_chunk")
    elif case_id == "client_idle_timeout":
        target["client_action"] = "hold_open_after_eight_of_sixteen_body_bytes"
        target["peer_eof"] = True
    elif case_id in reader.P2_CASES:
        target["client_action"] = ("close_after_eight_of_sixteen_body_bytes"
                                   if case_id == "client_cancelled_during_request_body"
                                   else "half_close_after_eight_of_sixteen_body_bytes")
    roles = {"run_id": RUN, "master_pid": 100, "worker_pid": 101, "master_uid": 0, "worker_uid": 65534}
    cleanup = {"run_id": RUN, "master_pid": 100, "worker_pid": 101, "verified": True,
               "master_running": False, "worker_running": False, "listener_open": False}
    accesses, events = [], []
    for label in ("target", "control"):
        complete = label == "control" or preheader
        tx = label + "-tx"
        internal = 408 if case_id == "client_idle_timeout" else 400
        accesses.append({"uri": paths[label], "transaction_id": tx, "connection": label + "-connection",
                         "remote_port": clients[label]["client_port"],
                         "status": 200 if label == "control" else internal if request_body else status})
        base = {"connector": "nginx", "integration_mode": reader.MODE, "transaction_id": tx,
                "uri": paths[label], "rule_id": "", "status": "ok"}
        events.append({**base, "phase": "request_headers", "event": "request_headers_complete"})
        if complete:
            events.append({**base, "phase": "response_body", "event": "phase4_completion"})
        elif clients[label]["body_bytes"]:
            events.append({**base, "phase": "response_body", "event": "phase4_append", "body_bytes_seen": 28})
        reason = "normal" if complete else "phase_sequence"
        events.append({**base, "phase": "logging", "event": "transaction_cleanup",
                       "message_id": "MSCONN_TRANSACTION_CLEANUP", "action": "allow", "actual_action": "allow",
                       "cleanup_reason": reason, "reason":
                       "common_return=0;common_complete=1;native_cleanup_completed=1;error_class=" +
                       ("none" if complete else reason)})
    actions = [{"uri": paths[label], "action": "request_received", "monotonic_ns": 10}
               for label in ("target", "control")]
    diagnostic = ""
    if case_id in reader.PREHEADER_CASES:
        action = "abortive_socket_closed" if case_id in reader.RESET_CASES else "close_before_headers"
        actions.append({"uri": paths["target"], "action": action, "monotonic_ns": 30})
        diagnostic = "Connection reset by peer" if case_id in reader.RESET_CASES else "upstream prematurely closed connection"
    elif case_id in reader.RESET_CASES:
        actions += [
            {"uri": paths["target"], "action": "client_boundary_acknowledged", "monotonic_ns": 21,
             "observed": True, "boundary": "headers" if case_id == "upstream_reset_after_headers" else "first_chunk"},
            {"uri": paths["target"], "action": "abortive_socket_closed", "monotonic_ns": 30},
        ]
        diagnostic = "Connection reset by peer"
    elif case_id == "upstream_timeout":
        actions.append({"uri": paths["target"], "action": "first_chunk_flushed", "monotonic_ns": 15})
        diagnostic = "upstream timed out"
    elif case_id in {"upstream_close_without_eos", "upstream_content_length_short"}:
        actions.append({"uri": paths["target"], "action": "close_incomplete_body", "monotonic_ns": 30})
        diagnostic = "upstream prematurely closed connection"
    elif case_id in reader.CLIENT_RESPONSE_CASES or case_id in reader.P2_CASES:
        diagnostic = "client prematurely closed"
    if request_body:
        actions = [row for row in actions if row["uri"] != paths["target"]]
    raw.update({
        "roles.json": encoded(roles), "cleanup.json": encoded(cleanup),
        "client-observations.json": encoded(clients), "origin-observations.json": encoded(actions),
        "native-access.jsonl": rows_encoded(accesses), "phase1-events.jsonl": rows_encoded(events),
        "nginx-error.log": (paths["target"] + " " + diagnostic).encode(),
        "nginx.conf": b"client_body_timeout 200ms;\nproxy_read_timeout 200ms;\n",
    })
    receipt = {"schema_version": 1, "case_id": case_id, "run_id": RUN, "operation": reader.OPERATION,
               "connector": "nginx", "integration_mode": reader.MODE, "configtest_exit_code": 0,
               "native_observation_valid": True, "driver_error": None,
               "roles": roles, "cleanup": cleanup, "target_uri": paths["target"], "control_uri": paths["control"]}
    reseal(receipt, raw)
    return receipt, raw


def reseal(receipt, raw):
    receipt["raw_sha256"] = {leaf: reader.digest(value) for leaf, value in raw.items()}


def add_native_p2_ingestion(receipt, raw):
    clients = json.loads(raw["client-observations.json"])
    clients["target"].update(began_ns=1, phase1_admitted_ns=10, native_append_observed_ns=15,
                             boundary_ns=20, ended_ns=30)
    raw["client-observations.json"] = encoded(clients)
    events = [json.loads(row) for row in raw["phase1-events.jsonl"].splitlines()]
    first = next(row for row in events if row["transaction_id"] == "target-tx")
    index = next(index for index, row in enumerate(events)
                 if row["transaction_id"] == "target-tx" and row["event"] == "transaction_cleanup")
    events[index]["cleanup_reason"] = "client_cancel"
    events[index]["reason"] = "common_return=0;common_complete=1;native_cleanup_completed=1;error_class=client_cancel"
    events[index:index] = [
        {**first, "event": "request_body_append", "phase": "request_body", "body_bytes_seen": 8,
         "body_bytes_inspected": 8, "eos_seen": False},
        {**first, "event": "client_cancelled", "phase": "request_body", "status": "error",
         "reason": "host_request_body_disconnect", "eos_seen": False},
    ]
    raw["phase1-events.jsonl"] = rows_encoded(events)
    reseal(receipt, raw)


class NativeTransportEvidenceTests(unittest.TestCase):
    def validate(self, case, receipt, raw):
        return reader.validate_transport(case_id=case, run_id=RUN, receipt=receipt, raw=raw)

    def test_existing_completed_error_response_keeps_normal_cleanup(self):
        for case in reader.PREHEADER_CASES:
            with self.subTest(case=case):
                receipt, raw = unit_fixture(case)
                originals = deepcopy((receipt, raw))
                facts = self.validate(case, receipt, raw)
                self.assertEqual(facts["actual_status"], 502)
                self.assertTrue(facts["response_complete"])
                self.assertEqual(facts["transport_fields"]["transport_result"], ["completed"])
                self.assertEqual(facts["transport_fields"]["cleanup_reason"], ["normal"])
                self.assertEqual((receipt, raw), originals)

    def test_interrupted_response_causes_are_derived_from_original_witnesses(self):
        cases = reader.CASES - reader.P2_CASES - reader.PREHEADER_CASES
        for case in cases:
            with self.subTest(case=case):
                receipt, raw = unit_fixture(case)
                facts = self.validate(case, receipt, raw)
                self.assertEqual(facts["native_release_count"], 1)
                self.assertFalse(facts["response_complete"])
                self.assertEqual(len(facts["transaction_ids"]), 2)

    def test_incomplete_request_requires_actual_incremental_engine_ingestion(self):
        for case in reader.P2_CASES:
            receipt, raw = unit_fixture(case)
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "incremental ingestion"):
                self.validate(case, receipt, raw)

    def test_native_ingestion_precedes_measured_interruption(self):
        for case in reader.P2_CASES:
            with self.subTest(case=case):
                receipt, raw = unit_fixture(case)
                add_native_p2_ingestion(receipt, raw)
                proof = self.validate(case, receipt, raw)
                self.assertIsNone(proof["actual_status"])
                self.assertEqual(proof["host_status"], 400)
                self.assertEqual(proof["transport_phase"], "request_body")
                self.assertEqual(proof["transport_fields"]["cleanup_reason"], ["client_cancel"])

    def test_phase2_observation_barrier_is_causal_and_typed(self):
        case = "client_disconnect_before_request_body_eos"
        for field, value in (("native_append_observed_ns", None), ("native_append_observed_ns", True),
                             ("native_append_observed_ns", 20), ("native_append_observed_ns", 25),
                             ("phase1_admitted_ns", 16), ("ended_ns", 19)):
            receipt, raw = unit_fixture(case)
            add_native_p2_ingestion(receipt, raw)
            clients = json.loads(raw["client-observations.json"])
            clients["target"][field] = value
            raw["client-observations.json"] = encoded(clients)
            reseal(receipt, raw)
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "before the client interruption"):
                self.validate(case, receipt, raw)

    def test_native_prefix_counts_and_terminal_phase_are_required(self):
        case = "client_disconnect_during_request_body"
        for mutation in ("short_prefix", "too_many", "eos", "missing_cancel", "cancel_after_cleanup"):
            receipt, raw = unit_fixture(case)
            add_native_p2_ingestion(receipt, raw)
            events = [json.loads(row) for row in raw["phase1-events.jsonl"].splitlines()]
            append = next(row for row in events if row["event"] == "request_body_append")
            cancelled = next(row for row in events if row["event"] == "client_cancelled")
            if mutation == "short_prefix":
                append.update(body_bytes_seen=4, body_bytes_inspected=4)
            elif mutation == "too_many":
                append.update(body_bytes_seen=16, body_bytes_inspected=16)
            elif mutation == "eos":
                append["eos_seen"] = True
            elif mutation == "missing_cancel":
                events.remove(cancelled)
            else:
                events.remove(cancelled)
                events.append(cancelled)
            raw["phase1-events.jsonl"] = rows_encoded(events)
            reseal(receipt, raw)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.validate(case, receipt, raw)

    def test_modified_bytes_or_reused_transaction_are_rejected(self):
        case = "transport_upstream_abort"
        receipt, raw = unit_fixture(case)
        raw["target-response.bin"] += b"x"
        with self.assertRaisesRegex(ValueError, "digest differs"):
            self.validate(case, receipt, raw)
        receipt, raw = unit_fixture(case)
        accesses = [json.loads(row) for row in raw["native-access.jsonl"].splitlines()]
        accesses[1]["transaction_id"] = accesses[0]["transaction_id"]
        raw["native-access.jsonl"] = rows_encoded(accesses)
        reseal(receipt, raw)
        with self.assertRaises(ValueError):
            self.validate(case, receipt, raw)

    def test_removed_cleanup_or_fake_release_marker_is_rejected_after_resealing(self):
        for mutation in ("remove", "fake", "duplicate"):
            case = "upstream_content_length_short"
            receipt, raw = unit_fixture(case)
            events = [json.loads(row) for row in raw["phase1-events.jsonl"].splitlines()]
            cleanup_index = next(index for index, row in enumerate(events)
                                 if row["transaction_id"] == "target-tx" and row["event"] == "transaction_cleanup")
            if mutation == "remove":
                events.pop(cleanup_index)
            elif mutation == "fake":
                events[cleanup_index]["reason"] = events[cleanup_index]["reason"].replace("native_cleanup_completed=1", "native_cleanup_completed=10")
            else:
                events.insert(cleanup_index, deepcopy(events[cleanup_index]))
            raw["phase1-events.jsonl"] = rows_encoded(events)
            reseal(receipt, raw)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.validate(case, receipt, raw)

    def test_unsynchronized_reset_or_missing_host_cause_is_rejected(self):
        case = "upstream_reset_during_body"
        for mutation in ("unsynchronized", "missing_diagnostic"):
            receipt, raw = unit_fixture(case)
            if mutation == "unsynchronized":
                actions = json.loads(raw["origin-observations.json"])
                next(row for row in actions if row["action"] == "client_boundary_acknowledged")["observed"] = False
                raw["origin-observations.json"] = encoded(actions)
            else:
                raw["nginx-error.log"] = b""
            reseal(receipt, raw)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.validate(case, receipt, raw)

    def test_wrong_case_binding_and_false_root_identity_are_rejected(self):
        case = "transport_upstream_abort"
        for mutation in ("path", "root"):
            receipt, raw = unit_fixture(case)
            if mutation == "path":
                receipt["target_uri"] = "/foreign"
            else:
                roles = json.loads(raw["roles.json"])
                roles["master_uid"] = False
                raw["roles.json"] = encoded(roles)
                receipt["roles"] = roles
            reseal(receipt, raw)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.validate(case, receipt, raw)

    def test_nonfinite_json_and_duplicate_keys_are_rejected(self):
        for value in (b'{"x":NaN}', b'{"x":Infinity}', b'{"x":1e999}', b'{"x":1,"x":2}'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                reader.decode(value)

    def test_chunked_parser_preserves_missing_terminal_boundary(self):
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        short = reader.wire_response(head + b"3\r\nabc\r\n")
        complete = reader.wire_response(head + b"3\r\nabc\r\n0\r\n\r\n")
        self.assertEqual(short["body_bytes"], 3)
        self.assertFalse(short["framing_complete"])
        self.assertTrue(complete["framing_complete"])
        with self.assertRaises(ValueError):
            reader.wire_response(head + b"3\r\nabcxx")
