"""Original H1 wires and native owner witnesses must describe one transaction."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import load_source, test_root

PROOF = load_source(test_root() / "connector_suite/adapters/haproxy/harness/combined_spop_htx/observer_h1.py")


def encoded(value):
    return json.dumps(value, sort_keys=True).encode() + b"\n"


def jsonl(rows):
    return b"".join(encoded(row) for row in rows)


class H1ObserverProofTests(unittest.TestCase):
    def fixture(self, case, root):
        run = "unit-h1-observer"
        roles = {"profile": PROOF.PROFILE, "run_id": run, "case": case,
                 "processes": {"agent": {"pid": 101, "uid": os.geteuid(), "starttime": "123"},
                               "haproxy": {"pid": 102, "uid": os.geteuid(), "starttime": "124"}},
                 "endpoints": {"host": 21001, "agent": 21002, "upstream": 21003,
                               "socket": str(root.parent / "s/m.sock")}}
        raw = {name: b"" for name in PROOF.LEAVES}
        readiness = {"transport": "tcp_connect_close", "host_port": 21001, "client_port": 31000, "bytes_sent": 0}
        access = [{"uri": "<BADREQ>", "status": 400, "transaction_id": "haproxy-htx-0",
                   "spop_transaction_id": "-", "client_port": 31000, "http_major": 1}]
        decisions, operations, native, agent, upstream = [], [], [], [], {}
        for index, role in enumerate(("target", "followup")):
            path = f"/h1-observer/{run}-{case}/{role}"
            transaction = f"{index + 1:08x}-0000-4000-8000-000000000001"
            htx = f"haproxy-htx-{index + 1}"
            handle, lease = str(index + 1) * 64, str(index + 11)
            early = case in PROOF.REQUEST_CASES and role == "target"
            client_port = 31001 + index if case in (*PROOF.REQUEST_CASES, *PROOF.TERMINAL_CASES) else 31001
            status = 403 if early or case == "phase3" and role == "target" else 200
            body = b"Forbidden" if status == 403 else PROOF.response_entity(case) if role == "target" else PROOF.FOLLOWUP
            raw[f"request-{index}.bin"] = PROOF.request_message(path, case=case, role=role)
            raw[f"response-{index}.bin"] = (f"HTTP/1.1 {status} Example\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
            if case in PROOF.TERMINAL_CASES and role == "target":
                body = PROOF.RESPONSE if case == "phase4_strict" else PROOF.FIRST_PREFIX
                raw[f"response-{index}.bin"] = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + f"{len(body):x}\r\n".encode() + body + b"\r\n")
            access.append({"uri": path, "status": status, "http_major": 1,
                           "transaction_id": htx, "spop_transaction_id": transaction, "client_port": client_port})
            decisions.append({"transaction_id": transaction, "request_id": transaction, "phase": int(case[-1]) if early else 2,
                              "modsecurity_processed": True, "request_headers_seen": True, "request_body_seen": True,
                              "live_executed": True, "runtime_mode": "production", "disruptive": early,
                              "http_status": status if early else 200, "decision": "deny" if early else "pass",
                              "rule_id": (1100001 if case == "phase1" else 1100101) if early else 0})
            if not early:
                decisions[-1].update(connector="haproxy", integration_mode="spoe-spop-agent", status="ok",
                                     eos_seen=True, body_truncated=False,
                                     body_bytes_seen=len(PROOF.BODY), body_bytes_inspected=len(PROOF.BODY))
            agent.append(f"spop-h2-test: event=cleanup transaction_id={transaction} native_cleanup_returned=1 contract_cleared=1")
            if early:
                native += ["modsecurity-htx-test: cleanup transaction_id= native_released=1 companion_closed=0",
                           f"modsecurity-htx-test: context_detached host_stream_id={index + 1} handle_present=0 native_released=1 companion_closed=0"]
            else:
                agent += [f"spop-h2-test: event=handoff transaction_id={transaction} handle_sha256={handle} lease={lease}",
                          f"spop-h2-test: event=claim transaction_id=none handle_sha256={handle} lease={lease}"]
                native += [f"modsecurity-htx-test: claim transaction_id={htx} handle_sha256={handle}",
                           f"modsecurity-htx-test: cleanup transaction_id={htx} native_released=1 companion_closed=1",
                           f"modsecurity-htx-test: context_detached host_stream_id={index + 1} handle_present=1 native_released=1 companion_closed=1"]
            if role == "target" and not early:
                decision = {"transaction_id": transaction, "http_status": 403, "requested_action": "deny",
                            "rule_id": "1100201" if case == "phase3" else "1100301",
                            "phase": "response_headers" if case == "phase3" else "response_body",
                            "message_id": "MSCONN_EVENT_RESPONSE_BLOCKED" if case == "phase3" else "MSCONN_EVENT_PHASE4_LATE_INTERVENTION",
                            "event": "phase3_intervention" if case == "phase3" else "phase4_intervention",
                            "status": "blocked"}
                if case in ("phase4_safe", "phase4_off", "phase4_strict"):
                    decision.update(actual_action="log_only", visible_http_status=200, original_http_status=200,
                                    headers_sent=True, body_started=True, response_committed=True, eos_seen=True,
                                    connection_aborted=False, body_bytes_seen=len(PROOF.RESPONSE),
                                    body_bytes_inspected=len(PROOF.RESPONSE))
                    agent.append(f"spop-h2-test: event=owner_eos transaction_id={transaction} phase=4 rule_id=1100301 status=403 disruptive=1")
                    if case in ("phase4_safe", "phase4_strict"):
                        action = "log_only" if case == "phase4_safe" else "abort_connection"
                        native.append(f"response-companion phase-4 intervention; transaction_id={htx} rule_id= requested=deny host_action={action}")
                elif case == "phase4_reject":
                    agent.append(f"spop-h2-test: event=owner_eos transaction_id={transaction} phase=4 rule_id=0 status=403 disruptive=1")
                    native.append(f"modsecurity-htx: response-companion phase-4 native body-limit intervention; transaction_id={htx} requested=deny host_action=abort_connection body_limit=1")
                else:
                    decision.update(connector="haproxy", integration_mode="spop-htx-response-companion",
                                    reason="native_response_intervention", action="deny", connection_aborted=False,
                                    actual_action="deny", original_http_status=200, visible_http_status=403,
                                    headers_sent=False, response_committed=False, transport_result="http_status")
                if case not in ("phase4_off", "phase4_strict", "phase4_reject"):
                    decisions.append(decision)
            elif not early:
                agent.append(f"spop-h2-test: event=owner_eos transaction_id={transaction} phase=4 rule_id=0 status=200 disruptive=0")
            operations.append({"path": path, "client_port": client_port,
                               "request_sha256": PROOF.digest(raw[f"request-{index}.bin"]),
                               "response_sha256": PROOF.digest(raw[f"response-{index}.bin"])})
            if case in PROOF.TERMINAL_CASES and role == "target":
                terminal = PROOF.parse_incomplete_response(raw[f"response-{index}.bin"], terminal="peer_eof")
                observation = {key: value for key, value in terminal.items() if key != "body"}
                observation.update(run_id=run, case=case, role=role, path=path, client_port=client_port,
                    request_sha256=PROOF.digest(raw[f"request-{index}.bin"]),
                    response_sha256=PROOF.digest(raw[f"response-{index}.bin"]))
                operations[-1]["terminal_observation"] = observation
            if not early:
                upstream[path] = {"count": 1, "method": "POST", "body_sha256": PROOF.digest(PROOF.BODY), "status": 200}
        first_byte = None
        if case in PROOF.STREAMING_CASES:
            observation = {"path": operations[0]["path"], "client_port": operations[0]["client_port"],
                           "observed_ns": 200, "body_bytes": len(PROOF.FIRST_PREFIX),
                           "body_sha256": PROOF.digest(PROOF.FIRST_PREFIX)}
            operations[0]["first_byte"] = observation
            first_byte = {"path": observation["path"], "prefix_bytes": len(PROOF.FIRST_PREFIX),
                          "prefix_sha256": PROOF.digest(PROOF.FIRST_PREFIX), "prefix_sent_ns": 100,
                          "client_observation": observation, "release_ns": 300, "eos_sent_ns": 400}
        raw["preflight/status.json"] = encoded({"status": "PASS", "connector": "haproxy",
            "profile": "haproxy-spoe-spop-h1-observer", "evidence_kind": "preflight"})
        raw.update({"access.log": jsonl(access), "decision.jsonl": jsonl(decisions),
                    "native.log": ("\n".join(native) + "\n").encode(), "agent.log": ("\n".join(agent) + "\n").encode(),
                    "client.json": encoded({"run_id": run, "case": case, "requests": operations, "readiness": readiness}),
                    "upstream.json": encoded({"driver_error": None, "requests": upstream}), "roles.json": encoded(roles),
                    "cleanup.json": encoded({"verified": True, "tls_removed": True, "process_returncodes": {"agent": 0, "haproxy": 0},
                                             "forced_kill": False, "upstream_stopped": True, "listeners_closed": True, "socket_removed": True}),
                    "rules.conf": PROOF.rules(case).encode(), "spoe.cfg": PROOF.owner.spoe_configuration().encode(),
                    "agent.conf": PROOF.owner.agent_configuration(root, 21002, Path(roles["endpoints"]["socket"])).encode(),
                    "haproxy.cfg": PROOF.configuration(root, 21001, 21003, 21002, Path(roles["endpoints"]["socket"]), case=case).encode()})
        if first_byte is not None:
            record = json.loads(raw["upstream.json"])
            record["first_byte"] = first_byte
            raw["upstream.json"] = encoded(record)
        return run, raw

    def test_terminal_cases_reopen_action_wire_owner_and_fresh_followup(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.TERMINAL_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                result = PROOF.validate_case(case, run, raw, case_root=root)
                self.assertEqual(result["status"], "PASS")
                self.assertTrue(result["same_transaction_companion_join"])
                self.assertTrue(result["first_byte_before_eos"])
                self.assertFalse(result["same_tcp_connection"])
                self.assertEqual(result["legitimate_followup_status"], 200)
                self.assertEqual(result["target_host_action"], "abort_connection")
                self.assertEqual(result["target_client_observation"], "truncated_response")
                self.assertEqual(result["target_framing"], "chunked")
                self.assertEqual(result["target_rule_id"], 1100301 if case == "phase4_strict" else 0)

    def test_terminal_case_requires_original_native_action_and_unfinished_wire(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.TERMINAL_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                wire = raw["response-0.bin"] + b"0\r\n\r\n"
                client = json.loads(raw["client.json"])
                client["requests"][0]["response_sha256"] = PROOF.digest(wire)
                client["requests"][0]["terminal_observation"]["response_sha256"] = PROOF.digest(wire)
                controls = [{"response-0.bin": wire, "client.json": encoded(client)},
                            {"native.log": raw["native.log"].replace(b"abort_connection", b"log_only")},
                            {"native.log": raw["native.log"] + b'{"event":"connector_error"}\n'}]
                for index, changed in enumerate(controls):
                    with self.subTest(case=case, control=index), self.assertRaises(ValueError):
                        PROOF.validate_case(case, run, {**raw, **changed}, case_root=root)

    def test_reject_requires_exact_owner_eos_and_typed_native_action(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_reject"
            run, raw = self.fixture("phase4_reject", root)
            rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(row["phase"] == 2 and row["status"] == "ok" for row in rows))
            target_eos = next(line for line in raw["agent.log"].splitlines(keepends=True)
                              if b"event=owner_eos" in line and b"status=403" in line)
            controls = [{"agent.log": raw["agent.log"].replace(target_eos, b"")},
                        {"agent.log": raw["agent.log"] + target_eos}]
            for old, new in ((rows[0]["transaction_id"].encode(), rows[1]["transaction_id"].encode()),
                             (b"phase=4", b"phase=2"), (b"rule_id=0", b"rule_id=1100301"),
                             (b"status=403", b"status=200"), (b"disruptive=1", b"disruptive=0")):
                controls.append({"agent.log": raw["agent.log"].replace(target_eos, target_eos.replace(old, new))})
            for key, value in (("phase", 4), ("status", "error"),
                               ("error_code", "native_error"), ("eos_seen", False)):
                changed = [dict(row) for row in rows]
                changed[0][key] = value
                controls.append({"decision.jsonl": jsonl(changed)})
            invented = {"transaction_id": rows[0]["transaction_id"], "connector": "haproxy",
                        "phase": "response_body", "http_status": 403, "status": "blocked",
                        "requested_action": "deny", "rule_id": 0,
                        "message_id": "MSCONN_EVENT_BODY_LIMIT", "event": "body_limit",
                        "reason": "response_body_limit_exceeded", "body_limit_outcome": "reject"}
            controls.append({"decision.jsonl": jsonl(rows + [invented])})
            action = next(line for line in raw["native.log"].splitlines(keepends=True)
                          if b"native body-limit intervention;" in line)
            for old, new in ((b"abort_connection", b"log_only"),
                             (b"haproxy-htx-1", b"haproxy-htx-2"),
                             (b"body_limit=1", b"body_limit=0"),
                             (b"requested=deny", b"requested=allow")):
                changed_action = action.replace(old, new)
                controls.extend(({"native.log": raw["native.log"].replace(action, changed_action)},
                                 {"native.log": raw["native.log"] + changed_action}))
            controls.extend([
                {"native.log": raw["native.log"] + action},
                {"native.log": raw["native.log"].replace(action, b"")},
                {"native.log": raw["native.log"] +
                    b'{"message_id":"MSCONN_EVENT_CONNECTOR_ERROR","status":"blocked"}\n'},
                {"native.log": raw["native.log"] +
                    b"modsecurity-htx: fail-closed postcommit response-companion body; transaction_id=haproxy-htx-1\n"}])
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_reject", run, {**raw, **changed}, case_root=root)

    def test_strict_requires_a_closed_single_native_intervention_set(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_strict"
            run, raw = self.fixture("phase4_strict", root)
            original = next(line for line in raw["native.log"].splitlines(keepends=True)
                            if b"response-companion phase-4 intervention;" in line)
            for extra in (original, original.replace(b"abort_connection", b"log_only"),
                          original.replace(b"haproxy-htx-1", b"haproxy-htx-2"),
                          original.replace(b"requested=deny", b"requested=allow"),
                          original.replace(b"rule_id= ", b"rule_id=1100999 "),
                          original.rstrip()+b" unexpected=1\n"):
                with self.subTest(extra=extra), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_strict", run,
                        {**raw, "native.log": raw["native.log"] + extra}, case_root=root)

    def test_terminal_observation_cannot_borrow_a_connection_or_peer_terminal(self):
        import copy
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_strict"
            run, raw = self.fixture("phase4_strict", root)
            original = json.loads(raw["client.json"])
            controls = []
            for key, value in (("terminal", "timeout"), ("path", "/foreign"), ("complete", True),
                               ("intervention_verified", True), ("client_port", 31002),
                               ("received_body_bytes", 1), ("body_sha256", "0" * 64)):
                client = copy.deepcopy(original)
                client["requests"][0]["terminal_observation"][key] = value
                controls.append({"client.json": encoded(client)})
            client = copy.deepcopy(original)
            access = [json.loads(row) for row in raw["access.log"].splitlines()]
            access[2]["client_port"] = client["requests"][1]["client_port"] = 31001
            controls.append({"client.json": encoded(client), "access.log": jsonl(access)})
            controls.append({"agent.log": raw["agent.log"].replace(b"rule_id=1100301", b"rule_id=0")})
            controls.append({"native.log": raw["native.log"] +
                b"modsecurity-htx: fail-closed postcommit foreign; transaction_id=haproxy-htx-1\n"})
            controls.append({"native.log": raw["native.log"] +
                b'{"message_id":"MSCONN_EVENT_CONNECTOR_ERROR","status":"blocked"}\n'})
            controls.append({"native.log": raw["native.log"] +
                b"response-companion phase-4 native body-limit intervention; transaction_id=haproxy-htx-1 requested=deny host_action=abort_connection body_limit=1\n"})
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_strict", run, {**raw, **changed}, case_root=root)

    def test_off_proves_owner_deny_without_terminal_host_action(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_off"
            run, raw = self.fixture("phase4_off", root)
            result = PROOF.validate_case("phase4_off", run, raw, case_root=root)
            self.assertEqual(result["effective_phase4_mode"], "off")
            self.assertTrue(result["first_byte_before_eos"])
            self.assertTrue(result["same_tcp_connection"])
            controls = [
                {"haproxy.cfg": raw["haproxy.cfg"].replace(b"phase4-mode off", b"phase4-mode safe")},
                {"native.log": raw["native.log"] + b"response-companion phase-4 intervention; transaction_id=haproxy-htx-1 host_action=log_only\n"},
                {"native.log": raw["native.log"] + b"modsecurity-htx: fail-closed postcommit foreign\n"},
                {"agent.log": raw["agent.log"].replace(b"rule_id=1100301", b"rule_id=0")},
                {"agent.log": raw["agent.log"] + b"spop-h2-test: event=owner_eos transaction_id=foreign phase=4 rule_id=1100301 status=403 disruptive=1\n"},
                {"response-0.bin": raw["response-0.bin"][:-1]},
            ]
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_off", run, {**raw, **changed}, case_root=root)

    def test_off_resealed_control_requires_complete_body_same_connection_and_first_byte(self):
        import copy
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_off"
            run, raw = self.fixture("phase4_off", root)
            client = json.loads(raw["client.json"])
            access = [json.loads(row) for row in raw["access.log"].splitlines()]
            changed_client, changed_access = copy.deepcopy(client), copy.deepcopy(access)
            changed_client["requests"][1]["client_port"] = 31002
            changed_access[2]["client_port"] = 31002
            body = raw["response-0.bin"].replace(PROOF.RESPONSE, b"x" * len(PROOF.RESPONSE))
            body_client = copy.deepcopy(client)
            body_client["requests"][0]["response_sha256"] = PROOF.digest(body)
            upstream = json.loads(raw["upstream.json"])
            upstream["first_byte"]["release_ns"] = 200
            cleanup = json.loads(raw["cleanup.json"])
            cleanup["socket_removed"] = False
            target_eos = next(row for row in raw["agent.log"].splitlines(keepends=True)
                              if b"event=owner_eos" in row and b"rule_id=1100301" in row)
            controls = [
                {"client.json": encoded(changed_client), "access.log": jsonl(changed_access)},
                {"client.json": encoded(body_client), "response-0.bin": body},
                {"upstream.json": encoded(upstream)},
                {"cleanup.json": encoded(cleanup)},
                {"agent.log": raw["agent.log"] + target_eos},
            ]
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_off", run, {**raw, **changed}, case_root=root)

    def test_original_h1_target_and_followup_join_in_both_response_phases(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in ("phase3", "phase4_safe"):
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                result = PROOF.validate_case(case, run, raw, case_root=root)
                self.assertEqual(result["status"], "PASS")
                self.assertTrue(result["same_transaction_companion_join"])
                self.assertEqual(result["legitimate_followup_status"], 200)
                self.assertEqual(result["first_byte_before_eos"], True if case == "phase4_safe" else "NOT_MEASURED")

    def test_phase3_requires_complete_native_precommit_denial_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase3"
            run, raw = self.fixture("phase3", root)
            self.assertEqual(PROOF.validate_case("phase3", run, raw, case_root=root)["status"], "PASS")
            contradictions = (("connector", "nginx"), ("integration_mode", "spoe-spop-agent"),
                              ("reason", "technical_failure"), ("action", "log_only"),
                              ("connection_aborted", True))
            for key, value in contradictions:
                for missing in (True, False):
                    rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                    target = next(row for row in rows if row.get("phase") == "response_headers")
                    if missing:
                        target.pop(key)
                    else:
                        target[key] = value
                    contradictory_raw = {**raw, "decision.jsonl": jsonl(rows)}
                    with self.subTest(field=key, missing=missing), self.assertRaises(ValueError):
                        PROOF.validate_case("phase3", run, contradictory_raw, case_root=root)

    def test_first_byte_requires_original_target_prefix_before_upstream_release(self):
        import copy
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_safe"
            run, raw = self.fixture("phase4_safe", root)
            original_client = json.loads(raw["client.json"])
            original_upstream = json.loads(raw["upstream.json"])
            controls = []
            for key, value in (("observed_ns", 300), ("observed_ns", True), ("observed_ns", 99),
                               ("path", "/foreign"), ("client_port", 31002),
                               ("body_bytes", 0), ("body_bytes", True), ("body_sha256", "0" * 64)):
                client, upstream = copy.deepcopy(original_client), copy.deepcopy(original_upstream)
                client["requests"][0]["first_byte"][key] = value
                upstream["first_byte"]["client_observation"] = client["requests"][0]["first_byte"]
                controls.append({"client.json": encoded(client), "upstream.json": encoded(upstream)})
            for key, value in (("release_ns", 200), ("release_ns", 401), ("eos_sent_ns", 299),
                               ("prefix_sent_ns", 201), ("prefix_bytes", 0),
                               ("path", "/foreign"), ("prefix_sha256", "0" * 64)):
                upstream = copy.deepcopy(original_upstream)
                upstream["first_byte"][key] = value
                controls.append({"upstream.json": encoded(upstream)})
            upstream = copy.deepcopy(original_upstream)
            upstream["first_byte"]["client_observation"]["observed_ns"] = 199
            controls.append({"upstream.json": encoded(upstream)})
            upstream = copy.deepcopy(original_upstream)
            del upstream["first_byte"]
            controls.append({"upstream.json": encoded(upstream)})
            client = copy.deepcopy(original_client)
            del client["requests"][0]["first_byte"]
            controls.append({"client.json": encoded(client)})
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_safe", run, {**raw, **changed}, case_root=root)

    def test_client_observes_prefix_before_receiving_the_tail_once(self):
        connection = mock.Mock()
        connection.getsockname.return_value = ("127.0.0.1", 31001)
        header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(PROOF.RESPONSE)}\r\n\r\n".encode()
        observed = []
        def receive(_limit):
            if not receive.started:
                receive.started = True
                return header + PROOF.FIRST_PREFIX
            self.assertEqual(len(observed), 1)
            return PROOF.RESPONSE[len(PROOF.FIRST_PREFIX):]
        receive.started = False
        connection.recv.side_effect = receive
        with mock.patch.object(PROOF.socket, "create_connection", return_value=connection):
            client = PROOF.H1Client(21001)
            _, response = client.request("/target", observe_first_byte=observed.append)
        self.assertEqual(PROOF.parse_message(response)["body"], PROOF.RESPONSE)
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["body_bytes"], len(PROOF.FIRST_PREFIX))
        self.assertEqual(observed[0]["body_sha256"], PROOF.digest(PROOF.FIRST_PREFIX))

    def test_fragmented_prefix_is_accumulated_before_releasing_upstream(self):
        connection = mock.Mock()
        connection.getsockname.return_value = ("127.0.0.1", 31001)
        header = f"HTTP/1.1 200 OK\r\nContent-Length: {len(PROOF.RESPONSE)}\r\n\r\n".encode()
        pieces = iter((header, PROOF.FIRST_PREFIX[:3], PROOF.FIRST_PREFIX[3:],
                       PROOF.RESPONSE[len(PROOF.FIRST_PREFIX):]))
        observed, calls = [], []
        def receive(_limit):
            value = next(pieces)
            if value == PROOF.RESPONSE[len(PROOF.FIRST_PREFIX):]:
                self.assertEqual(len(observed), 1)
            else:
                self.assertEqual(len(observed), 0)
            calls.append(value)
            return value
        connection.recv.side_effect = receive
        with mock.patch.object(PROOF.socket, "create_connection", return_value=connection):
            client = PROOF.H1Client(21001)
            _, response = client.request("/target", observe_first_byte=observed.append)
        self.assertEqual(PROOF.parse_message(response)["body"], PROOF.RESPONSE)
        self.assertEqual(len(calls), 4)
        self.assertEqual(len(observed), 1)
        self.assertEqual(observed[0]["body_bytes"], len(PROOF.FIRST_PREFIX))

    def test_upstream_tail_is_released_only_by_the_original_prefix_callback(self):
        import threading
        paths = {"target": "/target", "followup": "/followup"}
        upstream = PROOF.Upstream("phase4_safe", paths)
        thread = threading.Thread(target=upstream.serve_forever)
        client = None
        thread.start()
        try:
            client = PROOF.H1Client(upstream.server_port)
            observed = []
            def release(value):
                self.assertFalse(upstream.release_tail.is_set())
                self.assertNotIn("eos_sent_ns", upstream.proof["first_byte"])
                observed.append(value)
                upstream.observe_first_byte(value)
            _, response = client.request(paths["target"], observe_first_byte=release)
            self.assertEqual(PROOF.parse_message(response)["body"], PROOF.RESPONSE)
            client.close()
            client = None
        finally:
            if client:
                client.close()
            upstream.shutdown()
            upstream.server_close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(observed), 1)
        self.assertEqual(PROOF.validate_first_byte(observed[0], upstream.proof["first_byte"],
                                                 paths["target"], observed[0]["client_port"]), observed[0])
        with self.assertRaises(ValueError):
            upstream.observe_first_byte(observed[0])

    def test_original_request_phase_denials_have_independent_legitimate_followups(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.REQUEST_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                result = PROOF.validate_case(case, run, raw, case_root=root)
                self.assertEqual(result["status"], "PASS")
                self.assertTrue(result["request_deny_with_legitimate_control"])
                self.assertFalse(result["same_transaction_companion_join"])
                self.assertTrue(result["legitimate_followup_companion_join"])
                self.assertEqual(result["target_phase"], int(case[-1]))
                self.assertTrue(result["target_upstream_absent"])
                self.assertTrue(result["target_response_lease_absent"])
                self.assertEqual(result["legitimate_followup_status"], 200)
                self.assertEqual(result["first_byte_before_eos"], "NOT_MEASURED")

    def test_request_transaction_identity_rejects_non_ascii_digits_before_owner_join(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase1"
            run, raw = self.fixture("phase1", root)
            context = PROOF._request_envelope("phase1", run, raw, root)
            context["access"][0]["transaction_id"] = "haproxy-htx-\u0661"
            with mock.patch.object(PROOF.owner, "_validate_response_owner") as join:
                with self.assertRaisesRegex(ValueError, "native transaction identity"):
                    PROOF._request_operation("phase1", "target", 0, raw, context)
                join.assert_not_called()

    def test_request_denial_requires_original_input_phase_rule_and_processing(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.REQUEST_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                controls = []
                for key, value in (("phase", 3), ("phase", True), ("rule_id", 1100999),
                                   ("rule_id", str(rows[0]["rule_id"])), ("disruptive", False),
                                   ("modsecurity_processed", False), ("live_executed", False),
                                   ("runtime_mode", "test"), ("request_id", "foreign"),
                                   ("request_headers_seen", False), ("request_body_seen", False),
                                   ("http_status", 200), ("decision", "pass")):
                    changed = [dict(row) for row in rows]
                    changed[0][key] = value
                    controls.append({"decision.jsonl": jsonl(changed)})
                controls += [{"decision.jsonl": jsonl(rows + [rows[0]])},
                             {"request-0.bin": raw["request-0.bin"].replace(b"block", b"allow")
                              if case == "phase1" else raw["request-0.bin"].replace(PROOF.REQUEST_MARKER, PROOF.BODY)},
                             {"rules.conf": raw["rules.conf"].replace(b"phase:1", b"phase:2")
                              if case == "phase1" else raw["rules.conf"].replace(b"phase:2", b"phase:1")}]
                for index, changed in enumerate(controls):
                    with self.subTest(case=case, control=index), self.assertRaises(ValueError):
                        PROOF.validate_case(case, run, {**raw, **changed}, case_root=root)

    def test_early_request_denial_cannot_borrow_a_response_lease_or_upstream_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.REQUEST_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                target = "00000001-0000-4000-8000-000000000001"
                upstream = json.loads(raw["upstream.json"])
                path = f"/h1-observer/{run}-{case}/target"
                upstream["requests"][path] = {"count": 1, "method": "POST", "status": 200,
                                               "body_sha256": PROOF.digest(PROOF.request_body(case, "target"))}
                controls = [{"upstream.json": encoded(upstream)},
                            {"agent.log": raw["agent.log"] + f"spop-h2-test: event=handoff transaction_id={target} handle_sha256={'1' * 64} lease=11\n".encode()},
                            {"native.log": raw["native.log"] + f"modsecurity-htx-test: claim transaction_id=haproxy-htx-1 handle_sha256={'1' * 64}\n".encode()},
                            {"native.log": raw["native.log"].replace(b"handle_present=0", b"handle_present=1")},
                            {"agent.log": raw["agent.log"].replace(b"lease=12", b"lease=0")},
                            {"agent.log": raw["agent.log"].replace(b"handle_sha256=" + b"2" * 64,
                                                                 b"handle_sha256=" + b"3" * 64, 1)},
                            {"native.log": raw["native.log"] + raw["native.log"].splitlines(keepends=True)[0]},
                            {"agent.log": raw["agent.log"] + b'{"event":"connector_error"}\n'}]
                for index, changed in enumerate(controls):
                    with self.subTest(case=case, control=index), self.assertRaises(ValueError):
                        PROOF.validate_case(case, run, {**raw, **changed}, case_root=root)

    def test_early_denial_cleanup_requires_both_native_rows_and_ordered_detach(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.REQUEST_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                lines = raw["native.log"].splitlines(keepends=True)
                target_cleanup, target_detach, followup_claim, followup_cleanup, followup_detach = lines
                self.assertIn(b"cleanup transaction_id= native_released=1 companion_closed=0", target_cleanup)
                self.assertEqual(PROOF.validate_case(case, run, raw, case_root=root)["status"], "PASS")
                controls = [
                    raw["native.log"].replace(target_cleanup, b"", 1),
                    raw["native.log"].replace(target_cleanup, target_cleanup.replace(b"transaction_id= ", b"transaction_id=foreign "), 1),
                    raw["native.log"].replace(target_cleanup, target_cleanup.replace(b"native_released=1", b"native_released=0"), 1),
                    raw["native.log"].replace(target_cleanup, target_cleanup.replace(b"companion_closed=0", b"companion_closed=1"), 1),
                    raw["native.log"] + target_cleanup,
                    raw["native.log"] + target_detach,
                    followup_claim + followup_cleanup + followup_detach + target_cleanup + target_detach,
                    target_cleanup + followup_detach + followup_claim + followup_cleanup + target_detach,
                    target_cleanup + followup_claim + followup_cleanup + target_detach + followup_detach,
                    target_cleanup + target_detach + followup_claim + followup_detach + followup_cleanup,
                ]
                for index, native in enumerate(controls):
                    with self.subTest(case=case, control=index), self.assertRaises(ValueError):
                        PROOF.validate_case(case, run, {**raw, "native.log": native}, case_root=root)

    def test_request_denial_needs_complete_independent_control_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase2"
            run, raw = self.fixture("phase2", root)
            upstream = json.loads(raw["upstream.json"])
            upstream["requests"] = {}
            client = json.loads(raw["client.json"])
            client["requests"][1]["client_port"] = client["requests"][0]["client_port"]
            cleanup = json.loads(raw["cleanup.json"])
            cleanup["socket_removed"] = False
            controls = [{"upstream.json": encoded(upstream)}, {"client.json": encoded(client)},
                        {"cleanup.json": encoded(cleanup)}, {"response-1.bin": raw["response-1.bin"][:-1]},
                        {"agent.log": raw["agent.log"].replace(b"native_cleanup_returned=1", b"native_cleanup_returned=0", 1)},
                        {"native.log": raw["native.log"].replace(b"native_released=1", b"native_released=0", 1)}]
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase2", run, {**raw, **changed}, case_root=root)

    def test_only_the_recorded_zero_byte_readiness_row_is_admitted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase3"
            run, raw = self.fixture("phase3", root)
            access = [json.loads(line) for line in raw["access.log"].splitlines()]
            controls = []
            for key, value in (("uri", "/foreign"), ("status", 200), ("spop_transaction_id", "foreign"),
                               ("transaction_id", "haproxy-htx-1"), ("client_port", 31002), ("http_major", 2), ("http_major", True)):
                rows = [dict(row) for row in access]
                rows[0][key] = value
                controls.append({"access.log": jsonl(rows)})
            controls += [{"access.log": jsonl(access + [access[0]])},
                         {"access.log": jsonl(access[1:])},
                         {"access.log": jsonl(access + [{**access[0], "uri": "/foreign"}])}]
            for key, value in (("bytes_sent", 1), ("bytes_sent", False), ("host_port", 21002),
                               ("client_port", 0), ("transport", "http_request")):
                client = json.loads(raw["client.json"])
                client["readiness"][key] = value
                controls.append({"client.json": encoded(client)})
            client = json.loads(raw["client.json"])
            client["readiness"]["client_port"] = 31001
            controls.append({"client.json": encoded(client), "access.log": jsonl([{**access[0], "client_port": 31001}] + access[1:])})
            for index, changes in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase3", run, {**raw, **changes}, case_root=root)

    def test_readiness_probe_records_the_original_socket_without_sending_bytes(self):
        probe = mock.MagicMock()
        probe.__enter__.return_value = probe
        probe.getsockname.return_value = ("127.0.0.1", 31000)
        original = {}
        with mock.patch.object(PROOF.socket, "create_connection", return_value=probe) as connect:
            self.assertTrue(PROOF.record_readiness(21001, original))
        self.assertEqual(original, {"transport": "tcp_connect_close", "host_port": 21001,
                                    "client_port": 31000, "bytes_sent": 0})
        connect.assert_called_once_with(("127.0.0.1", 21001), timeout=0.2)
        probe.send.assert_not_called()
        probe.sendall.assert_not_called()
        probe.__exit__.assert_called_once()
        with mock.patch.object(PROOF.socket, "create_connection", side_effect=ConnectionRefusedError):
            self.assertFalse(PROOF.record_readiness(21001, {}))

    def test_terminal_exchange_dispatches_incomplete_target_and_fresh_complete_control(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.TERMINAL_CASES:
                root = Path(directory) / case
                root.mkdir()
                paths = {role: f"/h1-observer/unit-{case}/{role}" for role in ("target", "followup")}
                target, followup = mock.Mock(port=31001), mock.Mock(port=31002)
                terminal = {"terminal": "peer_eof", "complete": False}
                target.request_incomplete.return_value = (b"target-request", b"target-wire", terminal)
                followup.request.return_value = (b"control-request", b"control-wire")
                operations = []
                with mock.patch.object(PROOF, "H1Client", side_effect=[target, followup]) as clients:
                    PROOF.exchange_requests(21001, case, paths, root, operations, mock.Mock())
                self.assertEqual(clients.call_count, 2)
                target.request.assert_not_called()
                target.request_incomplete.assert_called_once()
                followup.request.assert_called_once()
                followup.request_incomplete.assert_not_called()
                self.assertEqual(operations[0]["terminal_observation"], terminal)
                self.assertEqual(operations[0]["client_port"], 31001)
                self.assertEqual(operations[1]["client_port"], 31002)
                self.assertNotIn("terminal_observation", operations[1])
                self.assertEqual((root / "response-0.bin").read_bytes(), b"target-wire")
                self.assertEqual((root / "response-1.bin").read_bytes(), b"control-wire")
                self.assertTrue(target.close.called)
                followup.close.assert_called()

    def test_request_exchange_closes_client_when_original_response_fails(self):
        client = mock.Mock()
        client.request.side_effect = OSError("incomplete original response")
        operations = []
        paths = {"target": "/target", "followup": "/followup"}
        root = Path("unused-on-request-failure")
        with mock.patch.object(PROOF, "H1Client", return_value=client), self.assertRaises(OSError):
            PROOF.exchange_requests(21001, "phase4_safe", paths, root, operations, mock.Mock())
        client.close.assert_called_once_with()
        self.assertEqual(operations, [])

    def test_foreign_duplicate_or_missing_original_owner_witnesses_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_safe"
            run, raw = self.fixture("phase4_safe", root)
            controls = []
            controls.append({**raw, "agent.log": raw["agent.log"].replace(b"lease=11", b"lease=12", 1)})
            for lease in (b"0", b"00", b"12", b"18446744073709551615", b"18446744073709551616",
                          "١١".encode(), "１１".encode()):
                controls.append({**raw, "agent.log": raw["agent.log"].replace(b"lease=11", b"lease=" + lease)})
            controls.append({**raw, "agent.log": raw["agent.log"]
                             + b"spop-h2-test: event=cleanup transaction_id=00000001-0000-4000-8000-000000000001 native_cleanup_returned=0 contract_cleared=0\n"})
            controls.append({**raw, "agent.log": raw["agent.log"].replace(b"1" * 64, b"3" * 64, 1)})
            controls.append({**raw, "native.log": raw["native.log"].replace(b"haproxy-htx-1", b"haproxy-htx-9", 1)})
            controls.append({**raw, "agent.log": raw["agent.log"] + raw["agent.log"].splitlines(keepends=True)[0]})
            controls.append({**raw, "agent.log": b"\n".join(line for line in raw["agent.log"].splitlines()
                                                           if b"event=claim" not in line) + b"\n"})
            controls.append({**raw, "native.log": raw["native.log"] + raw["native.log"].splitlines(keepends=True)[0]})
            controls.append({**raw, "native.log": raw["native.log"].replace(b"handle_sha256=" + b"1" * 64 + b"\n",
                             b"handle_sha256=" + b"1" * 64 + b" error=invalid_state\n")})
            controls.append({**raw, "native.log": raw["native.log"]
                             + b"modsecurity-htx-test: claim transaction_id=haproxy-htx-1 handle_sha256=" + b"3" * 64 + b"\n"})
            controls.append({**raw, "native.log": raw["native.log"]
                             + b"modsecurity-htx-test: cleanup transaction_id=haproxy-htx-1 native_released=0 companion_closed=0\n"})
            controls.append({**raw, "agent.log": raw["agent.log"].replace(b"event=owner_eos", b"event=unrelated")})
            controls.append({**raw, "native.log": b"result=PASS\nsame_transaction_companion_join=true\n"})
            controls.append({**raw, "native.log": raw["native.log"] + b'{"event":"connector_error"}\n'})
            controls.append({**raw, "agent.log": raw["agent.log"] + b'{"event":"protocol_error"}\n'})
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_safe", run, changed, case_root=root)

    def test_successful_p2_requires_complete_same_owner_native_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                self.assertEqual(PROOF.validate_case(case, run, raw, case_root=root)["status"], "PASS")
                for index, row in enumerate(rows):
                    if row.get("phase") != 2 or row.get("disruptive") is not False:
                        continue
                    self.assertEqual(row["status"], "ok")
                    for key, value in (("status", None), ("status", ""), ("status", "blocked"),
                                       ("status", "error"), ("status", "unsupported"),
                                       ("connector", "nginx"), ("integration_mode", "native-htx-filter"),
                                       ("integration_mode", ""), ("request_id", "foreign"),
                                       ("transaction_id", "foreign"), ("phase", True), ("phase", "2"),
                                       ("eos_seen", False), ("eos_seen", 1),
                                       ("body_truncated", True), ("body_truncated", None),
                                       ("body_truncated", 0), ("body_truncated", "false"),
                                       ("body_bytes_seen", 0), ("body_bytes_seen", True),
                                       ("body_bytes_seen", len(PROOF.BODY) + 1),
                                       ("body_bytes_inspected", 0), ("body_bytes_inspected", True),
                                       ("body_bytes_inspected", 8), ("body_bytes_inspected", len(PROOF.BODY) + 1)):
                        changed = [dict(value) for value in rows]
                        changed[index][key] = value
                        decision_bytes = jsonl(changed)
                        with self.subTest(case=case, index=index, key=key, value=value), self.assertRaises(ValueError):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)
                    for key in ("status", "connector", "integration_mode", "eos_seen", "body_truncated", "body_bytes_seen", "body_bytes_inspected"):
                        changed = [dict(value) for value in rows]
                        del changed[index][key]
                        decision_bytes = jsonl(changed)
                        with self.subTest(case=case, index=index, missing=key), self.assertRaises(ValueError):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)

    def test_early_request_denial_cannot_be_relabelled_as_healthy_p2(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.REQUEST_CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                rows[0].update(connector="haproxy", integration_mode="spoe-spop-agent", status="ok", eos_seen=True,
                               body_bytes_seen=len(PROOF.request_body(case, "target")),
                               body_bytes_inspected=len(PROOF.request_body(case, "target")))
                decision_bytes = jsonl(rows)
                with self.subTest(case=case), self.assertRaises(ValueError):
                    PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)

    def test_every_explicit_native_decision_connector_must_be_haproxy(self):
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                # Early-denial observations omit the snapshot. Healthy P2
                # observations carry the exact live owner's complete snapshot.
                if case in PROOF.REQUEST_CASES:
                    self.assertNotIn("connector", rows[0])
                else:
                    self.assertEqual(rows[0]["connector"], "haproxy")
                self.assertEqual(PROOF.validate_case(case, run, raw, case_root=root)["status"], "PASS")
                valid = [dict(row, connector="haproxy") for row in rows]
                self.assertEqual(PROOF.validate_case(case, run,
                    {**raw, "decision.jsonl": jsonl(valid)}, case_root=root)["status"], "PASS")
                for index in range(len(rows)):
                    for connector in ("nginx", "", None, False, 7):
                        changed = [dict(row) for row in rows]
                        changed[index]["connector"] = connector
                        decision_bytes = jsonl(changed)
                        with self.subTest(case=case, index=index, connector=connector), self.assertRaisesRegex(ValueError, "connector"):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)

    def test_host_and_agent_logs_admit_no_extra_structured_event_kind(self):
        message_ids = ("MSCONN_EVENT_INTERNAL_ERROR", "MSCONN_EVENT_CONFIG_ERROR", "MSCONN_EVENT_RULE_PARSE_ERROR",
                       "MSCONN_EVENT_ENGINE_TIMEOUT", "MSCONN_EVENT_ENGINE_UNAVAILABLE", "MSCONN_EVENT_INVALID_ENGINE_RESPONSE",
                       "MSCONN_EVENT_CONNECTOR_ERROR", "MSCONN_EVENT_PROTOCOL_ERROR", "MSCONN_EVENT_UNSUPPORTED_CAPABILITY",
                       "MSCONN_EVENT_CLIENT_CANCEL", "MSCONN_EVENT_UPSTREAM_DISCONNECT", "MSCONN_EVENT_UNKNOWN_FUTURE_CODE")
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                for name in ("native.log", "agent.log"):
                    for message_id in message_ids:
                        event = {"message_id": message_id, "event": "phase3_intervention", "status": "blocked",
                                 "connector": "haproxy", "phase": "response_headers", "http_status": 403}
                        plain = encoded(event)
                        escaped = plain.replace(b'message_id', b'message_\\u0069d').replace(b'INTERNAL', b'INTERN\\u0041L')
                        for payload in (plain, escaped, b"[WARNING] (1) : " + escaped,
                                        encoded([event]), plain.rstrip()+plain,
                                        b'{"message_id":"MSCONN_EVENT_INTERNAL_ERROR","message_id":null}\n'):
                            with self.subTest(case=case, log=name, message_id=message_id), self.assertRaises(ValueError):
                                PROOF.validate_case(case, run, {**raw, name: raw[name] + payload}, case_root=root)

    def test_native_decision_taxonomy_rejects_all_unexpected_and_cross_kind_metadata(self):
        forbidden = ("MSCONN_EVENT_INTERNAL_ERROR", "MSCONN_EVENT_CONFIG_ERROR", "MSCONN_EVENT_RULE_PARSE_ERROR",
                     "MSCONN_EVENT_UNSUPPORTED_CAPABILITY", "MSCONN_EVENT_CLIENT_CANCEL", "MSCONN_EVENT_UPSTREAM_DISCONNECT",
                     "MSCONN_EVENT_UNKNOWN_FUTURE_CODE", "", False, 7, [], {})
        pairs = ((None, None), ("MSCONN_EVENT_RESPONSE_BLOCKED", "phase3_intervention"),
                 ("MSCONN_EVENT_PHASE4_LATE_INTERVENTION", "phase4_intervention"),
                 ("MSCONN_EVENT_BODY_LIMIT", "body_limit"))
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                self.assertEqual(PROOF.validate_case(case, run, raw, case_root=root)["status"], "PASS")
                for index, row in enumerate(rows):
                    for message_id in forbidden:
                        changed = [dict(value) for value in rows]
                        changed[index]["message_id"] = message_id
                        decision_bytes = jsonl(changed)
                        with self.subTest(case=case, index=index, message_id=message_id), self.assertRaises(ValueError):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)
                    original_pair = (row.get("message_id"), row.get("event"))
                    for message_id, event in pairs:
                        if (message_id, event) == original_pair:
                            continue
                        changed = [dict(value) for value in rows]
                        changed[index].update(message_id=message_id, event=event)
                        decision_bytes = jsonl(changed)
                        with self.subTest(case=case, index=index, pair=(message_id, event)), self.assertRaises(ValueError):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)
                    for event in ("engine_timeout", "config_error", "rule_parse_error", "unsupported_capability",
                                  "client_cancel", "upstream_disconnect", "unknown_event"):
                        changed = [dict(value) for value in rows]
                        changed[index]["event"] = event
                        decision_bytes = jsonl(changed)
                        with self.subTest(case=case, index=index, event=event), self.assertRaises(ValueError):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)

    def test_technical_decision_message_ids_cannot_supply_any_native_phase_pass(self):
        technical_ids = ("MSCONN_EVENT_ENGINE_TIMEOUT", "MSCONN_EVENT_ENGINE_UNAVAILABLE",
                         "MSCONN_EVENT_INVALID_ENGINE_RESPONSE", "MSCONN_EVENT_INVALID_TRANSACTION_STATE",
                         "MSCONN_EVENT_CONNECTOR_ERROR", "MSCONN_EVENT_PROTOCOL_ERROR")
        with tempfile.TemporaryDirectory() as directory:
            for case in PROOF.CASES:
                root = Path(directory) / case
                run, raw = self.fixture(case, root)
                self.assertEqual(PROOF.validate_case(case, run, raw, case_root=root)["status"], "PASS")
                rows = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                for message_id in technical_ids:
                    changed = [dict(row) for row in rows]
                    changed[0]["message_id"] = message_id
                    for decision_bytes in (jsonl(changed),
                            jsonl(changed).replace(b'message_id', b'message_\\u0069d').replace(b'TIMEOUT', b'TIMEO\\u0055T')):
                        with self.subTest(case=case, message_id=message_id), self.assertRaisesRegex(ValueError, "technical native"):
                            PROOF.validate_case(case, run, {**raw, "decision.jsonl": decision_bytes}, case_root=root)

    def test_unrelated_p2_or_wrong_run_cannot_supply_request_evaluation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase3"
            run, raw = self.fixture("phase3", root)
            rows = [json.loads(line) for line in raw["decision.jsonl"].splitlines()]
            rows[0]["transaction_id"] = "foreign"
            changed = {**raw, "decision.jsonl": jsonl(rows)}
            with self.assertRaisesRegex(ValueError, "P1/P2"):
                PROOF.validate_case("phase3", run, changed, case_root=root)
            with self.assertRaises(ValueError):
                PROOF.validate_case("phase3", "other-run", raw, case_root=root)

    def test_client_upstream_and_effective_inputs_are_independent_requirements(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_safe"
            run, raw = self.fixture("phase4_safe", root)
            controls = [{**raw, "response-0.bin": raw["response-0.bin"][:-1]},
                        {**raw, "request-0.bin": raw["request-0.bin"].replace(PROOF.BODY, b"x" * len(PROOF.BODY))},
                        {**raw, "rules.conf": raw["rules.conf"].replace(b"SecRuleEngine On", b"SecRuleEngine Off")},
                        {**raw, "haproxy.cfg": raw["haproxy.cfg"].replace(b"phase4-mode safe", b"phase4-mode off")}]
            upstream = json.loads(raw["upstream.json"])
            next(iter(upstream["requests"].values()))["body_sha256"] = "0" * 64
            controls.append({**raw, "upstream.json": encoded(upstream)})
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_safe", run, changed, case_root=root)

    def test_extra_original_operations_invalid_ports_and_technical_events_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase4_safe"
            run, raw = self.fixture("phase4_safe", root)
            upstream = json.loads(raw["upstream.json"])
            upstream["requests"]["/foreign"] = {"count": 1, "method": "POST", "body_sha256": PROOF.digest(PROOF.BODY), "status": 200}
            controls = [{**raw, "upstream.json": encoded(upstream)}]
            access = [json.loads(line) for line in raw["access.log"].splitlines()]
            client = json.loads(raw["client.json"])
            access[1]["client_port"] = client["requests"][0]["client_port"] = 65536
            controls.append({**raw, "access.log": jsonl(access), "client.json": encoded(client)})
            decisions = [json.loads(line) for line in raw["decision.jsonl"].splitlines()]
            controls.append({**raw, "decision.jsonl": jsonl(decisions + [{
                "transaction_id": decisions[0]["transaction_id"], "rule_id": 0, "status": "error",
                "event": "adapter_error", "error": "invalid_transaction_state", "modsecurity_processed": False}])})
            decisions[0]["error"] = "invalid_transaction_state"
            controls.append({**raw, "decision.jsonl": jsonl(decisions)})
            for index, changed in enumerate(controls):
                with self.subTest(control=index), self.assertRaises(ValueError):
                    PROOF.validate_case("phase4_safe", run, changed, case_root=root)

    def test_cleanup_and_real_process_facts_cannot_be_overridden_by_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "phase3"
            run, raw = self.fixture("phase3", root)
            cleanup = json.loads(raw["cleanup.json"])
            cleanup["upstream_stopped"] = False
            changed = {**raw, "cleanup.json": encoded(cleanup)}
            with self.assertRaises(ValueError):
                PROOF.validate_case("phase3", run, changed, case_root=root)
            roles = json.loads(raw["roles.json"])
            roles["processes"]["agent"].update(pid=0, starttime="0")
            changed = {**raw, "roles.json": encoded(roles)}
            with self.assertRaises(ValueError):
                PROOF.validate_case("phase3", run, changed, case_root=root)

    def test_retained_run_reopens_originals_and_rejects_resealed_semantic_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            framework = test_root()
            ids = {"parent_sha": "a" * 40, "framework_sha": "b" * 40}
            admission = {"producer_identity": "test_only_observer", "source_identities": ids,
                         "build_manifests": {name: {"path": str(root / (name + ".json")), "sha256": "0" * 64}
                                             for name in ("haproxy", "spoa")},
                         "binaries": {"haproxy": "/native/haproxy", "spoa": "/native/spoa"}}
            receipt = {"schema_version": 1, "profile": PROOF.PROFILE, "run_id": "unit-h1-observer",
                       "admission": admission, "source_sha256": PROOF.source_hashes(test_root()), "cases": {}}
            for case in PROOF.CASES:
                case_root = root / case
                case_root.mkdir(mode=0o700)
                run, raw = self.fixture(case, case_root)
                for name, value in raw.items():
                    path = case_root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(value)
                receipt["cases"][case] = {name: PROOF.digest(value) for name, value in raw.items()}
            path = root / "h1-observer.json"
            path.write_bytes(encoded(receipt))
            with mock.patch.object(PROOF.PREPARED, "validate_observer_pair", return_value=admission), \
                    mock.patch.object(PROOF.evidence, "source_identities", return_value=ids):
                expected_sha256 = PROOF.PREPARED.digest(path)
                result = PROOF.validate_run(root, parent=root, framework=framework, run_id=run,
                                            expected_receipt_sha256=expected_sha256)
                self.assertEqual(len(result["results"]), len(PROOF.CASES))
                wire = root / "phase4_safe/response-0.bin"
                original_wire = wire.read_bytes()
                wire.write_bytes(original_wire[:-1])
                receipt["cases"]["phase4_safe"]["response-0.bin"] = PROOF.PREPARED.digest(wire)
                path.write_bytes(encoded(receipt))
                expected_sha256 = PROOF.PREPARED.digest(path)
                with self.assertRaisesRegex(ValueError, "H1 body incomplete"):
                    PROOF.validate_run(root, parent=root, framework=framework, run_id=run,
                                       expected_receipt_sha256=expected_sha256)
                wire.write_bytes(original_wire)
                receipt["cases"]["phase4_safe"]["response-0.bin"] = PROOF.PREPARED.digest(wire)
                native = root / "phase4_safe/native.log"
                native.write_bytes(native.read_bytes() + b"modsecurity-htx-test: claim transaction_id=haproxy-htx-1 handle_sha256=" + b"3" * 64 + b"\n")
                receipt["cases"]["phase4_safe"]["native.log"] = PROOF.PREPARED.digest(native)
                path.write_bytes(encoded(receipt))
                expected_sha256 = PROOF.PREPARED.digest(path)
                with self.assertRaisesRegex(ValueError, "native HTX claim"):
                    PROOF.validate_run(root, parent=root, framework=framework, run_id=run,
                                       expected_receipt_sha256=expected_sha256)

    def test_fully_resealed_foreign_operation_port_and_technical_event_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            framework = test_root()
            ids = {"parent_sha": "a" * 40, "framework_sha": "b" * 40}
            admission = {"source_identities": ids, "build_manifests": {
                name: {"path": str(root / (name + ".json")), "sha256": "0" * 64}
                for name in ("haproxy", "spoa")}}
            receipt = {"schema_version": 1, "profile": PROOF.PROFILE, "run_id": "unit-h1-observer",
                       "admission": admission, "source_sha256": PROOF.source_hashes(test_root()), "cases": {}}
            originals = {}
            for case in PROOF.CASES:
                case_root = root / case
                case_root.mkdir(mode=0o700)
                run, raw = self.fixture(case, case_root)
                originals[case] = raw
                for name, value in raw.items():
                    path = case_root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(value)
                receipt["cases"][case] = {name: PROOF.digest(value) for name, value in raw.items()}
            raw = originals["phase4_safe"]
            upstream = json.loads(raw["upstream.json"])
            upstream["requests"]["/foreign"] = {"count": 1, "method": "POST", "body_sha256": PROOF.digest(PROOF.BODY), "status": 200}
            access = [json.loads(line) for line in raw["access.log"].splitlines()]
            client = json.loads(raw["client.json"])
            access[1]["client_port"] = client["requests"][0]["client_port"] = 65536
            decisions = [json.loads(line) for line in raw["decision.jsonl"].splitlines()]
            decisions.append({"transaction_id": decisions[0]["transaction_id"], "rule_id": 0,
                              "status": "error", "event": "adapter_error", "error": "invalid_transaction_state"})
            controls = [{"upstream.json": encoded(upstream)},
                        {"access.log": jsonl(access), "client.json": encoded(client)},
                        {"decision.jsonl": jsonl(decisions)},
                        {"agent.log": raw["agent.log"].replace(b"lease=11", b"lease=0")},
                        {"agent.log": raw["agent.log"].replace(b"lease=11", b"lease=18446744073709551616")}]
            original_access = [json.loads(line) for line in raw["access.log"].splitlines()]
            for key, value in (("uri", "/foreign"), ("spop_transaction_id", "foreign"), ("client_port", 31002)):
                rows = [dict(row) for row in original_access]
                rows[0][key] = value
                controls.append({"access.log": jsonl(rows)})
            controls.append({"access.log": jsonl(original_access + [original_access[0]])})
            readiness_client = json.loads(raw["client.json"])
            readiness_client["readiness"]["bytes_sent"] = 1
            controls.append({"client.json": encoded(readiness_client)})
            for index, changes in enumerate(controls):
                changed = {**raw, **changes}
                for name, value in changed.items():
                    (root / "phase4_safe" / name).write_bytes(value)
                receipt["cases"]["phase4_safe"] = {name: PROOF.digest(value) for name, value in changed.items()}
                path = root / "h1-observer.json"
                path.write_bytes(encoded(receipt))
                expected_sha256 = PROOF.PREPARED.digest(path)
                with self.subTest(control=index), \
                        mock.patch.object(PROOF.PREPARED, "validate_observer_pair", return_value=admission), \
                        mock.patch.object(PROOF.evidence, "source_identities", return_value=ids), \
                        self.assertRaises(ValueError):
                    PROOF.validate_run(root, parent=root, framework=framework, run_id=run,
                                       expected_receipt_sha256=expected_sha256)

    def test_ambiguous_h1_lengths_and_extra_bytes_fail(self):
        valid = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"
        self.assertEqual(PROOF.parse_message(valid)["body"], b"x")
        controls = [valid + b"y", valid[:-1],
                    valid.replace(b"Content-Length: 1", b"Content-Length: 1\r\nContent-Length: 1"),
                    valid.replace(b"Content-Length: 1", b"Content-Length: 1\r\nTransfer-Encoding: chunked")]
        for raw in controls:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                PROOF.parse_message(raw)

    def test_observer_admission_preserves_original_manifests_and_current_revisions(self):
        prepared = PROOF.PREPARED
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifests = [root / name for name in ("htx.json", "spop.json")]
            for path in manifests:
                path.write_bytes(b"{}")
            ids = {"parent_sha": "a" * 40, "framework_sha": "b" * 40}
            admitted = {name: {"binary": str(root / name), "modsecurity_library": "/native/lib.so",
                               "modsecurity_library_sha256": "c" * 64} for name in ("haproxy", "spoa")}
            with mock.patch.object(prepared, "SOURCE_ROOT", root), \
                    mock.patch.object(prepared, "test_root", return_value=root), \
                    mock.patch.object(PROOF.evidence, "source_identities", return_value=ids), \
                    mock.patch.object(PROOF.evidence, "_admit_artifacts", return_value=admitted) as admit:
                result = prepared.validate_observer_pair(root, root, *manifests)
            self.assertEqual(result["producer_identity"], "test_only_observer")
            self.assertEqual(result["source_identities"], ids)
            self.assertEqual(result["build_manifests"]["spoa"]["path"], str(manifests[1]))
            self.assertEqual(admit.call_args.args[3], ids)


if __name__ == "__main__":
    unittest.main()


class H1IncompleteResponseTests(unittest.TestCase):
    def test_terminal_parser_keeps_eof_and_reset_distinct_without_intervention_claim(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\nfirst bytes"
        for terminal in ("peer_eof", "connection_reset"):
            with self.subTest(terminal=terminal):
                result = PROOF.parse_incomplete_response(raw, terminal=terminal)
                self.assertEqual(result["terminal"], terminal)
                self.assertEqual(result["received_body_bytes"], 11)
                self.assertEqual(result["declared_body_bytes"], 45)
                self.assertFalse(result["complete"])
                self.assertFalse(result["intervention_verified"])
                with self.assertRaises(ValueError):
                    PROOF.parse_message(raw)

    def test_chunked_terminal_requires_missing_final_chunk_and_valid_original_framing(self):
        header = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        raw = header + b"3\r\nabc\r\n"
        result = PROOF.parse_incomplete_response(raw, terminal="peer_eof")
        self.assertEqual(result["body"], b"abc")
        self.assertEqual(result["framing"], "chunked")
        self.assertIsNone(result["declared_body_bytes"])
        for changed in (raw+b"0\r\n\r\n", raw+b"0\r\n\r\ntrailing", header+b"z\r\nabc",
                        header+b"3;extension\r\nabc\r\n", header+b"3\r\nabcxx",
                        header.replace(b"Transfer-Encoding: chunked", b"Transfer-Encoding: chunked\r\nContent-Length: 3") + b"3\r\nabc\r\n"):
            with self.subTest(raw=changed), self.assertRaises(ValueError):
                PROOF.parse_incomplete_response(changed, terminal="peer_eof")

    def test_terminal_parser_rejects_ambiguous_malformed_or_complete_entities(self):
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
        corruptions = [header+b"\r\n", header+b"\r\n12345", header+b"\r\n123456",
            header+b"content-length: 5\r\n\r\nx", header+b"Transfer-Encoding: chunked\r\n\r\nx",
            header+b" folded: value\r\n\r\nx", header+b"Bad Name: value\r\n\r\nx",
            header+b"Bad: nul\x00\r\n\r\nx", header.replace(b": 5", b": +5")+b"\r\nx",
            header.replace(b": 5", b": 05")+b"\r\nx", header.replace(b": 5", b": 1048577")+b"\r\nx",
            header.replace(b"200", b"403")+b"\r\nx", b"HTTP/1.1 200 OK\r\n", b"x"*1048577]
        for raw in corruptions:
            with self.subTest(raw=raw[:90]):
                with self.assertRaises(ValueError):
                    PROOF.parse_incomplete_response(raw, terminal="peer_eof")
        for terminal in ("timeout", "local_cancel", "", None):
            with self.subTest(terminal=terminal):
                with self.assertRaises(ValueError):
                    PROOF.parse_incomplete_response(header+b"\r\nx", terminal=terminal)


class H1TerminalClientTests(unittest.TestCase):
    class Socket:
        def __init__(self, chunks, port=32001, send_error=None):
            self.chunks, self.port, self.send_error = list(chunks), port, send_error
            self.closed, self.sent, self.timeouts = False, [], []

        def settimeout(self, value):
            self.timeouts.append(value)

        def getsockname(self):
            return ("127.0.0.1", self.port)

        def sendall(self, value):
            if self.send_error:
                raise self.send_error
            self.sent.append(value)

        def recv(self, size):
            value = self.chunks.pop(0)
            if isinstance(value, Exception):
                raise value
            if len(value) > size:
                self.chunks.insert(0, value[size:])
                value = value[:size]
            return value

        def close(self):
            self.closed = True

    def collect(self, sock, **kwargs):
        with mock.patch.object(PROOF.socket, "create_connection", return_value=sock):
            client = PROOF.H1Client(21001)
        return client.request_incomplete("/h1-observer/unit-phase4_strict/target",
            case="phase4_strict", role="target", **kwargs)

    def test_fragmented_peer_eof_and_reset_bind_original_target_and_retire_connection(self):
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\n"
        for terminal, tail in (("peer_eof", b""), ("connection_reset", ConnectionResetError())):
            with self.subTest(terminal=terminal):
                sock = self.Socket([header[:8], header[8:]+b"combined-", b"body", tail])
                seen = []
                request, response, result = self.collect(sock, observe_first_byte=seen.append)
                self.assertEqual(result["terminal"], terminal)
                self.assertEqual(result["client_port"], 32001)
                self.assertEqual(result["run_id"], "unit")
                self.assertEqual(result["case"], "phase4_strict")
                self.assertEqual(result["role"], "target")
                self.assertEqual(result["path"], "/h1-observer/unit-phase4_strict/target")
                self.assertEqual(result["request_sha256"], PROOF.digest(request))
                self.assertEqual(result["response_sha256"], PROOF.digest(response))
                self.assertEqual(result["received_body_bytes"], 13)
                self.assertFalse(result["intervention_verified"])
                self.assertFalse(result["complete"])
                self.assertNotIn("body", result)
                self.assertEqual(len(seen), 1)
                self.assertEqual(seen[0]["body_bytes"], len(b"combined-"))
                self.assertEqual(seen[0]["path"], result["path"])
                self.assertEqual(seen[0]["client_port"], result["client_port"])
                self.assertTrue(sock.closed)

    def test_chunked_client_observes_decoded_prefix_and_retains_missing_eos(self):
        header = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        tail = PROOF.RESPONSE[len(PROOF.FIRST_PREFIX):]
        sock = self.Socket([header, b"9\r", b"\n" + PROOF.FIRST_PREFIX, b"\r", b"\n",
            f"{len(tail):x}\r\n".encode() + tail + b"\r\n", b""])
        seen = []
        _, response, result = self.collect(sock, observe_first_byte=seen.append)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["body_bytes"], len(PROOF.FIRST_PREFIX))
        self.assertEqual(seen[0]["body_sha256"], PROOF.digest(PROOF.FIRST_PREFIX))
        self.assertEqual(result["framing"], "chunked")
        self.assertEqual(result["received_body_bytes"], len(PROOF.RESPONSE))
        self.assertEqual(result["body_sha256"], PROOF.digest(PROOF.RESPONSE))
        self.assertEqual(result["response_sha256"], PROOF.digest(response))
        self.assertFalse(result["complete"])
        self.assertTrue(sock.closed)

    def test_send_reset_timeout_and_unrelated_receive_errors_are_not_peer_terminal(self):
        for sock, error in ((self.Socket([], send_error=ConnectionResetError()), ConnectionResetError),
                            (self.Socket([TimeoutError()]), TimeoutError),
                            (self.Socket([OSError("read failure")]), OSError)):
            with self.subTest(error=error):
                with self.assertRaises(error):
                    self.collect(sock)
                self.assertTrue(sock.closed)

    def test_local_deadline_and_callback_failure_close_without_terminal_result(self):
        sock = self.Socket([])
        with mock.patch.object(PROOF.time, "monotonic", side_effect=[10, 16]):
            with self.assertRaisesRegex(ValueError, "deadline"):
                self.collect(sock)
        self.assertTrue(sock.closed)
        sock = self.Socket([b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\ncombined-"])
        observe_first_byte = mock.Mock(side_effect=ValueError("callback"))
        with self.assertRaisesRegex(ValueError, "callback"):
            self.collect(sock, observe_first_byte=observe_first_byte)
        self.assertTrue(sock.closed)

    def test_missing_empty_complete_ambiguous_and_oversize_responses_are_rejected(self):
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
        for raw in (b"", b"HTTP/1.1 200", header+b"\r\n", header+b"\r\n12345",
                    header+b"Content-Length: 5\r\n\r\nx", header+b"\r\n"+b"x"*1048577):
            with self.subTest(size=len(raw)):
                sock = self.Socket([raw, b""])
                with self.assertRaises(ValueError):
                    self.collect(sock)
                self.assertTrue(sock.closed)

    def test_legitimate_followup_is_a_separate_complete_client_operation(self):
        target = self.Socket([b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\ncombined-", b""])
        _, _, result = self.collect(target)
        self.assertTrue(target.closed)
        followup = self.Socket([b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"], port=32002)
        with mock.patch.object(PROOF.socket, "create_connection", return_value=followup):
            client = PROOF.H1Client(21001)
        try:
            request, response = client.request("/h1-observer/unit-phase4_strict/followup")
            self.assertEqual(PROOF.parse_message(response)["body"], b"abc")
            self.assertNotEqual(client.port, result["client_port"])
            self.assertIn(b"/followup HTTP/1.1", request)
        finally:
            client.close()
        self.assertTrue(followup.closed)

    def test_terminal_operation_rejects_foreign_or_followup_identity_before_send(self):
        for path, case, role in (("/h1-observer/unit-phase4_strict/followup", "phase4_strict", "target"),
                                 ("/h1-observer/unit-phase4_strict/target", "phase4_reject", "target"),
                                 ("/h1-observer/unit-phase4_strict/target", "phase4_strict", "followup"),
                                 ("/h1-observer/unit-phase4_safe/target", "phase4_safe", "target")):
            sock = self.Socket([])
            with mock.patch.object(PROOF.socket, "create_connection", return_value=sock):
                client = PROOF.H1Client(21001)
            with self.assertRaises(ValueError):
                client.request_incomplete(path, case=case, role=role)
            self.assertEqual(sock.sent, [])
            self.assertTrue(sock.closed)

    def test_explicit_reject_target_uses_the_same_observation_only_boundary(self):
        sock = self.Socket([b"HTTP/1.1 200 OK\r\nContent-Length: 45\r\n\r\ncombined-", ConnectionResetError()])
        with mock.patch.object(PROOF.socket, "create_connection", return_value=sock):
            client = PROOF.H1Client(21001)
        _, _, result = client.request_incomplete("/h1-observer/unit-phase4_reject/target",
            case="phase4_reject", role="target")
        self.assertEqual(result["case"], "phase4_reject")
        self.assertEqual(result["terminal"], "connection_reset")
        self.assertFalse(result["intervention_verified"])
        self.assertTrue(sock.closed)
