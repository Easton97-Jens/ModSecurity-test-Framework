"""Fail-closed contracts for the opt-in native HTX H2 observer and reader."""
import io
import hashlib
import copy
from pathlib import Path
import tarfile
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root, test_root, load_source

BUILDER = load_source(test_root() / "ci/provisioning/prepare-haproxy-h2-test-build.py")
from connector_suite.adapters.haproxy.harness import haproxy_h2_acceptance as reader


def complete_wire_fixture(wire, case="allow", *, companion=False):
    """Independent fixed synthetic entities and original terminal frame rows."""
    normal = b"acceptance-prefix-complete"
    denied = b"<html><body><h1>403 Forbidden</h1>\nRequest forbidden by administrative rules.\n</body></html>\n"
    target = {"allow": normal, "phase1": b"" if companion else denied,
              "phase2": b"" if companion else denied, "phase3": denied,
              "phase4_safe": b"acceptance-prefix-no-crs-response-body-marker",
              "phase4_off": b"acceptance-prefix-no-crs-response-body-marker",
              "limit_reject": b"acceptance-prefix-",
              "limit_high_control": b"acceptance-prefix-bounded-response-tail-00000",
              "limit_mime_control": b"acceptance-prefix-bounded-response-tail-00000",
              "phase4_strict": b"acceptance-prefix-", "client_cancel": b"acceptance-prefix-",
              "upstream_reset": b"acceptance-prefix-"}[case]
    entities = {1: normal, 3: target, 5: normal}
    wire["body_bytes"] = {str(stream): len(body) for stream, body in entities.items()}
    wire["body_sha256"] = {str(stream): hashlib.sha256(body).hexdigest() for stream, body in entities.items()}
    frames, terminals = [], {}
    if target:
        prefix_size = 18 if case not in ("phase1", "phase2", "phase3") else len(target)
        first = {"type": 0, "stream_id": 3, "flags": 0, "size": prefix_size, "monotonic_ns": 20}
        frames.append(first)
        if case in ("phase4_strict", "upstream_reset", "limit_reject"):
            end = {"type": 3, "stream_id": 3, "flags": 0, "size": 4, "reset_code": 8, "monotonic_ns": 40}
            frames.append(end);terminals["3"] = end
        elif case == "client_cancel":
            frames.append({"type": "client_rst_stream", "stream_id": 3, "reset_code": 8, "monotonic_ns": 30})
        elif len(target) == prefix_size:
            first["flags"] = 1;terminals["3"] = first
        else:
            end = {"type": 0, "stream_id": 3, "flags": 1, "size": len(target)-prefix_size, "monotonic_ns": 40}
            frames.append(end);terminals["3"] = end
    else:
        end = {"type": 1, "stream_id": 3, "flags": 5, "size": 8, "monotonic_ns": 20}
        frames.append(end);terminals["3"] = end
    for stream, timestamp in ((1, 50), (5, 60)):
        end = {"type": 0, "stream_id": stream, "flags": 1, "size": len(normal), "monotonic_ns": timestamp}
        frames.append(end);terminals[str(stream)] = end
    wire["frames"], wire["terminal"] = frames, terminals
    return wire


def native_observation_fixture(case, transactions, *, request_mode="native-htx", response_mode="native-htx"):
    """Synthetic rows exercise reader contracts; they are never host evidence."""
    result = []
    if request_mode == "native-htx":
        for role, transaction in transactions.items():
            if role == "target" and case in ("phase1", "phase2"):
                continue
            size = len(reader.BENIGN_REQUEST_BODY) if case == "phase2" and role == "followup" else 0
            result.append({"transaction_id": transaction, "connector": "haproxy", "integration_mode": request_mode,
                "message_id": "MSCONN_EVENT_TRANSACTION_PHASE", "event": "phase_complete",
                "phase": "request_body", "status": "ok", "requested_action": "allow",
                "reason": "native_request_body_complete", "eos_seen": True, "body_truncated": False,
                "body_bytes_seen": size, "body_bytes_inspected": size})
    for role, transaction in transactions.items():
        if role not in reader._healthy_p4_roles(case):
            continue
        size = len(reader.expected_response_entity(case)) if role == "target" else len(b"acceptance-prefix-complete")
        inspected = 0 if case == "limit_mime_control" else size
        row = {"transaction_id": transaction, "connector": "haproxy", "integration_mode": response_mode,
            "phase": "response_body", "status": "ok", "action": "allow", "requested_action": "allow", "actual_action": "",
            "transport_result": "not_observable", "eos_seen": True, "response_committed": True,
            "body_bytes_seen": size, "body_bytes_inspected": inspected, "body_truncated": inspected < size,
            "connection_aborted": False}
        if case != "limit_mime_control":
            result.append({**row, "message_id": "MSCONN_EVENT_RULE_MATCHED", "event": "rule_match",
                           "reason": "native_phase4_rule_match", "rule_id": reader.BENIGN_RESPONSE_RULE})
        result.append({**row, "message_id": "MSCONN_EVENT_TRANSACTION_PHASE", "event": "phase_complete",
                       "reason": "native_phase4_matches_complete", "rule_id": ""})
    return result


def cleanup_fixture(*, companion=False):
    value = {"verified": True, "tls_removed": True, "upstream_stopped": True,
             "listeners_closed": True, "forced_kill": False, "process_returncodes": {"haproxy": -15}}
    if companion:
        value.update(socket_removed=True);value["process_returncodes"]["agent"] = 0
    else:
        value.update(master_stopped=True, bound_workers_running=False)
    return value


class ObserverContractTests(unittest.TestCase):
    def test_observer_preserves_cleanup_and_scopes_claim_to_success(self):
        source = (connector_root() / "connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c").read_text()
        observed = BUILDER.observe_filter(source)
        self.assertEqual(observed.count("haproxy_modsecurity_htx_abort_context(ctx);"),
                         source.count("haproxy_modsecurity_htx_abort_context(ctx);"))
        self.assertEqual(observed.count("modsecurity-htx-test: claim transaction_id="), 1)
        start = observed.index("static int haproxy_modsecurity_htx_companion_open_and_claim(")
        end = observed.index("\nstatic int haproxy_modsecurity_htx_companion_commit(", start)
        self.assertIn("modsecurity-htx-test: claim transaction_id=", observed[start:end])
        self.assertIn("context_detached host_stream_id=%u handle_present=%d", observed)
        self.assertLess(observed.index("haproxy_modsecurity_htx_abort_context(ctx);\n    ha_warning"),
                        observed.index("context_detached host_stream_id="))

    def test_changed_anchor_rejected(self):
        source = (connector_root() / "connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c").read_text()
        changed = source.replace('"haproxy-htx-%u", s->uniq_id);', '"changed", s->uniq_id);')
        with self.assertRaises(ValueError):
            BUILDER.observe_filter(changed)

    def test_closed_inputs_include_build_and_registry(self):
        hashes = BUILDER.parent_source_hashes(connector_root())
        for name in ("connectors/haproxy/Makefile", "connectors/profile_registry.c",
                     "connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c"):
            self.assertIn(name, hashes)


class ArchiveAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "a.c").write_bytes(b"actual source\n")
        (self.source / ".haproxy-source-provenance").write_text("fixture")

    def archive(self, names=("upstream/a.c",), link=None):
        path = self.root / "archive.tar.gz"
        with tarfile.open(path, "w:gz") as bundle:
            for name in names:
                member = tarfile.TarInfo(name)
                payload = b"actual source\n"
                member.size = len(payload)
                bundle.addfile(member, io.BytesIO(payload))
            if link:
                member = tarfile.TarInfo("upstream/link")
                member.type = tarfile.SYMTYPE
                member.linkname = link
                bundle.addfile(member)
        return path

    def test_exact_bytes_and_safe_symlink(self):
        (self.source / "link").symlink_to("a.c")
        self.assertEqual(set(BUILDER.verify_source_archive(self.archive(link="a.c"), self.source)), {"a.c", "link"})

    def test_changed_byte(self):
        archive = self.archive()
        (self.source / "a.c").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            BUILDER.verify_source_archive(archive, self.source)

    def test_extra_file(self):
        (self.source / "foreign").write_bytes(b"x")
        archive = self.archive()
        with self.assertRaises(ValueError):
            BUILDER.verify_source_archive(archive, self.source)

    def test_duplicate_archive_member(self):
        archive = self.archive(("upstream/a.c", "upstream/a.c"))
        with self.assertRaises(ValueError):
            BUILDER.verify_source_archive(archive, self.source)

    def test_traversal_archive_member(self):
        archive = self.archive(("upstream/../outside",))
        with self.assertRaises(ValueError):
            BUILDER.verify_source_archive(archive, self.source)

    def test_escaping_symlink(self):
        (self.root / "outside").write_bytes(b"x")
        (self.source / "link").symlink_to("../outside")
        archive = self.archive(link="../outside")
        with self.assertRaises(ValueError):
            BUILDER.verify_source_archive(archive, self.source)


class ReaderContractTests(unittest.TestCase):
    def fixture(self):
        access = [{"uri": "/acceptance/unit-allow/" + role, "alpn": "h2", "http_major": 2,
                   "transaction_id": "haproxy-htx-" + str(index), "client_port": 12345, "status": 200}
                  for index, role in enumerate(("peer", "target", "followup"))]
        native = "".join("modsecurity-htx-test: admitted transaction_id=" + row["transaction_id"] + "\n"
                         + "modsecurity-htx-test: cleanup transaction_id=" + row["transaction_id"]
                         + " native_released=1 companion_closed=1\n" for row in access)
        witness = "modsecurity-htx-test: cleanup transaction_id=haproxy-htx-1 native_released=1 companion_closed=1"
        upstream = {"driver_error": None, "peer_held_until_target_observed": True,
                    "first_byte_before_eos": True,
                    "target_cleanup_while_peer_held": {"transaction_id": "haproxy-htx-1", "witness": witness,
                                                       "peer_terminal": False, "peer_eos_sent": False},
                    "paths": {row["uri"]: {"arrivals": 1, "eos_sent": True, "response_finished": True}
                              for row in access}}
        wire = {"alpn": "h2", "tls_verified": True,
                "body_bytes": {str(n): 26 for n in (1, 3, 5)},
                "requests": [{"stream_id": stream, "method": "GET", "path": row["uri"],
                              "body_bytes": 0, "body_sha256": hashlib.sha256(b"").hexdigest()}
                             for stream, row in zip((1, 3, 5), access)],
                "status": {str(n): 200 for n in (1, 3, 5)},
                "terminal": {str(n): {"type": 0} for n in (1, 3, 5)}}
        complete_wire_fixture(wire)
        common = native_observation_fixture("allow", {role: row["transaction_id"]
                    for role, row in zip(("peer", "target", "followup"), access)})
        return ["allow", wire, access, native, common, upstream, cleanup_fixture(), "unit"]

    def test_complete_contract(self):
        self.assertEqual(reader.validate_case(*self.fixture())["status"], "PASS")

    def test_independent_missing_or_crossed_witnesses_reject(self):
        mutations = {
            "wire_protocol": lambda x: x[1].update(alpn="http/1.1"),
            "wire_status": lambda x: x[1]["status"].update({"3": 403}),
            "target_payload_missing": lambda x: x[1]["body_bytes"].update({"3": 0}),
            "peer_payload_missing": lambda x: x[1]["body_bytes"].update({"1": 0}),
            "crossed_stream": lambda x: x[1]["requests"][1].update(path=x[2][0]["uri"]),
            "cleanup_after_close": lambda x: x[5]["target_cleanup_while_peer_held"].update(peer_terminal=True),
            "writer_error": lambda x: x[5]["paths"][x[2][0]["uri"]].update(write_error="actual failure"),
            "upstream_duplicate": lambda x: x[5]["paths"][x[2][0]["uri"]].update(arrivals=2),
            "upstream_missing": lambda x: x[5]["paths"].pop(x[2][0]["uri"]),
            "cleanup_failed": lambda x: x[6].update(verified=False),
            "missing_native": lambda x: x.__setitem__(3, ""),
            "foreign_native": lambda x: x.__setitem__(3, x[3] + "modsecurity-htx-test: admitted transaction_id=haproxy-htx-99\n"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                fixture = self.fixture()
                mutate(fixture)
                with self.assertRaises(ValueError):
                    reader.validate_case(*fixture)

    def phase2_fixture(self):
        values = self.fixture()
        values[0] = "phase2"
        wire, access, upstream = values[1], values[2], values[5]
        for row in access:
            row["uri"] = row["uri"].replace("unit-allow", "unit-phase2")
        for row in wire["requests"]:
            row["path"] = row["path"].replace("unit-allow", "unit-phase2")
            body = {3: reader.BLOCKED_REQUEST_BODY, 5: reader.BENIGN_REQUEST_BODY}.get(row["stream_id"], b"")
            row.update(method="POST" if body else "GET", body_bytes=len(body), body_sha256=hashlib.sha256(body).hexdigest())
        upstream["paths"] = {path.replace("unit-allow", "unit-phase2"): metadata
                             for path, metadata in upstream["paths"].items() if not path.endswith("/target")}
        upstream["paths"][access[2]["uri"]].update(method="POST", body_bytes=len(reader.BENIGN_REQUEST_BODY),
            body_sha256=hashlib.sha256(reader.BENIGN_REQUEST_BODY).hexdigest())
        access[1]["status"] = wire["status"]["3"] = 403
        complete_wire_fixture(wire, "phase2")
        transactions = {role: row["transaction_id"] for role, row in zip(("peer", "target", "followup"), access)}
        values[4] = native_observation_fixture("phase2", transactions)
        values[4].append({"transaction_id": transactions["target"], "connector": "haproxy", "integration_mode": "native-htx",
                          "phase": "request_body", "rule_id": "1100101", "status": "blocked", "http_status": 403,
                          "requested_action": "deny", "eos_seen": True})
        return values

    def test_denied_p2_and_benign_post_followup_require_independent_native_proof(self):
        self.assertEqual(reader.validate_case(*self.phase2_fixture())["status"], "PASS")
        for mutation in (
                lambda values: values[1]["requests"][2].update(method="GET"),
                lambda values: values[1]["requests"][1].update(body_sha256="0" * 64),
                lambda values: values[4][1].update(body_bytes_inspected=0),
                lambda values: values[4][-1].update(eos_seen=False),
                lambda values: values[4][-1].update(status="ok"),
                lambda values: values[5]["paths"][values[2][2]["uri"]].update(body_sha256="0" * 64),
                lambda values: values[5]["paths"][values[2][2]["uri"]].update(method="GET")):
            values = self.phase2_fixture()
            mutation(values)
            with self.assertRaises(ValueError):
                reader.validate_case(*values)

    def test_legacy_spop_denied_p2_does_not_invent_healthy_native_eos(self):
        values = self.phase2_fixture()
        transactions = {role: row["transaction_id"] for role, row in zip(("peer", "target", "followup"), values[2])}
        requests = values[1]["requests"]
        rows = []
        for role, request in zip(("peer", "target", "followup"), requests):
            row = {"transaction_id": transactions[role], "connector": "haproxy",
                   "integration_mode": "spoe-spop-agent", "modsecurity_processed": True}
            if role == "target":
                row.update(phase=2, rule_id=1100101)
            else:
                row.update(phase=2, status="ok", eos_seen=True, body_truncated=False,
                           body_bytes_seen=request["body_bytes"], body_bytes_inspected=request["body_bytes"])
            rows.append(row)
        reader.validate_native_request_body("phase2", rows, transactions, requests,
                                             integration_mode="spoe-spop-agent")
        mutations = (
            lambda changed: changed[1].update(modsecurity_processed=False),
            lambda changed: changed[1].update(integration_mode="native-htx"),
            lambda changed: changed[2].update(phase=1),
            lambda changed: changed[2].pop("eos_seen"),
            lambda changed: changed[2].pop("body_bytes_inspected"),
            lambda changed: changed[2].update(body_bytes_inspected=0),
        )
        for mutate in mutations:
            changed = copy.deepcopy(rows)
            mutate(changed)
            with self.assertRaises(ValueError):
                reader.validate_native_request_body("phase2", changed, transactions, requests,
                                                     integration_mode="spoe-spop-agent")

    def test_native_p4_missing_incomplete_crossed_or_contradictory_observations_reject(self):
        mutations = {
            "missing_complete": lambda rows: rows.pop(),
            "duplicate_complete": lambda rows: rows.append(dict(rows[-1])),
            "missing_match": lambda rows: rows.__delitem__(3),
            "foreign_rule": lambda rows: rows[3].update(rule_id="999999"),
            "wrong_phase": lambda rows: rows[-1].update(phase="request_body"),
            "incomplete": lambda rows: rows[-1].update(event="observation_incomplete", status="unsupported"),
            "technical_error": lambda rows: rows[-1].update(status="error"),
            "invented_action": lambda rows: rows[-1].update(actual_action="allow"),
            "contradictory_action": lambda rows: rows[-1].update(action="deny"),
            "invented_visible_status": lambda rows: rows[-1].update(visible_http_status=200),
            "abort": lambda rows: rows[-1].update(connection_aborted=True),
            "wrong_counters": lambda rows: rows[-1].update(body_bytes_inspected=999999),
            "self_consistent_wrong_counters": lambda rows: rows[-1].update(body_bytes_seen=1, body_bytes_inspected=1),
            "extra_crossed_phase": lambda rows: rows.append({**rows[-1], "phase": "request_body"}),
        }
        for name, mutate in mutations.items():
            values = self.fixture()
            mutate(values[4])
            with self.subTest(mutation=name), self.assertRaises(ValueError):
                reader.validate_case(*values)

    def test_later_companion_outcome_cannot_contradict_healthy_native_snapshot(self):
        transactions = {"peer": "owner-peer", "target": "owner-target", "followup": "owner-followup"}
        rows = native_observation_fixture("allow", transactions, request_mode="spoe-spop-agent",
                                           response_mode="spop-htx-response-companion")
        outcome = {**rows[-1], "event": "host_outcome", "reason": "native_phase4_host_outcome",
                   "actual_action": "allow", "transport_result": "http_status", "original_http_status": 200,
                   "visible_http_status": 200}
        rows.append(outcome)
        reader.validate_native_phase4_observations("allow", rows, transactions,
                                                   integration_mode="spop-htx-response-companion")
        mutations = (
            lambda values: values[-1].update(actual_action="abort_connection", connection_aborted=True),
            lambda values: values[-1].update(status="unsupported"),
            lambda values: values[-1].update(visible_http_status=403),
            lambda values: values[-1].update(body_bytes_inspected=1),
            lambda values: values[-1].update(integration_mode="native-htx"),
            lambda values: values.insert(0, values.pop()),
            lambda values: values.append(dict(values[-1])),
        )
        for mutate in mutations:
            changed = copy.deepcopy(rows)
            mutate(changed)
            with self.assertRaises(ValueError):
                reader.validate_native_phase4_observations("allow", changed, transactions,
                                                           integration_mode="spop-htx-response-companion")

    def test_healthy_p2_requires_native_counters_for_exact_wire_body(self):
        for key, value in (("eos_seen", False), ("status", "error"), ("body_bytes_seen", True),
                           ("body_bytes_inspected", 1), ("body_truncated", True)):
            values = self.fixture()
            values[4][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.validate_case(*values)

    def test_duplicate_json_rejected(self):
        with self.assertRaises(ValueError):
            reader.load_json('{"status":200,"status":403}')


class ArtifactAdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / "overlay/worktree/haproxy"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"unit artifact; never executed")
        library = self.root / "libmodsecurity.so"
        library.write_bytes(b"unit library; never loaded")
        product = connector_root() / "connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c"
        observed = self.binary.parent / "src/haproxy_modsecurity_htx_filter.c"
        observed.parent.mkdir()
        observed.write_text(BUILDER.observe_filter(product.read_text()))
        self.manifest = {"schema_version": 1, "test_only_observer": True,
                         "parent_source_sha256": BUILDER.parent_source_hashes(connector_root()),
                         "observer_source_sha256": BUILDER.digest(test_root() / "ci/provisioning/prepare-haproxy-h2-test-build.py"),
                         "binary": str(self.binary), "binary_sha256": BUILDER.digest(self.binary),
                         "modsecurity_library": str(library), "modsecurity_library_sha256": BUILDER.digest(library),
                         "production_filter_sha256": BUILDER.digest(product),
                         "observed_filter_sha256": BUILDER.digest(observed)}

    def admit(self, manifest):
        return reader.admit_manifest(manifest, connector_root(), test_root(), self.root / "h2-test-build.json")

    def test_exact_artifact_identity(self):
        self.assertEqual(self.admit(self.manifest), self.binary)

    def test_wrong_hashes_source_and_location_fail(self):
        for key, value in (("parent_source_sha256", {}), ("binary", "/usr/bin/false"),
                           ("binary_sha256", "0" * 64), ("modsecurity_library_sha256", "0" * 64),
                           ("observer_source_sha256", "0" * 64), ("observed_filter_sha256", "0" * 64)):
            with self.subTest(key=key):
                manifest = copy.deepcopy(self.manifest)
                manifest[key] = value
                with self.assertRaises(ValueError):
                    self.admit(manifest)

    def test_symlink_binary_fails_even_with_matching_bytes(self):
        real = self.binary.with_name("real")
        self.binary.rename(real)
        self.binary.symlink_to(real.name)
        with self.assertRaises(ValueError):
            self.admit(self.manifest)


if __name__ == "__main__":
    unittest.main()
