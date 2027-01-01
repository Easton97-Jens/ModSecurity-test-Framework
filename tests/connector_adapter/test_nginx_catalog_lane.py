"""Source-only original NGINX catalogue units; synthetic evidence is not runtime proof."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import http.client
import json
import signal
import subprocess
import tempfile
import io
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from connector_native_tests import nginx_catalog as catalog
from connector_native_tests.native_common import NativeLaneError
from modsecurity_test_framework.event_integrity import event_integrity_hash
from modsecurity_test_framework.runners import runner_core as core

FRAMEWORK = Path(__file__).resolve().parents[2]
CASES = tuple(Path("tests/cases/no-crs-baseline") / (name + ".yaml") for name in (
    "deny_header_marker_403", "deny_with_alternative_status"))
P2 = Path("tests/cases/no-crs-baseline/deny_request_body_marker_403.yaml")


def arguments(paths=CASES):
    result = ["--build-review", "/not-opened", "--build-review-sha256", "0" * 64,
              "--nginx-version", "1.31.11", "--rust-version", "1.100.1", "--worker-parent", "/not-allocated"]
    for path in paths:
        result.extend(("--case", str(path)))
    return result


class NginxCatalogueAdmissionTests(unittest.TestCase):
    def test_public_entrypoint_passes_both_unchanged_original_cases(self):
        with mock.patch.dict(os.environ, ON_DEMAND_TESTS="1"), \
                mock.patch.object(catalog.ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK, profile=catalog.PROFILE)), \
                mock.patch.object(catalog, "run_lane", return_value=0) as runner:
            self.assertEqual(catalog.main(arguments()), 0)
        self.assertEqual([case.document for case in runner.call_args.kwargs.get("selected", [])],
                         [core.load_case(FRAMEWORK / path) for path in CASES])

    def test_exact_buffered_p2_uses_original_public_lane_selection(self):
        with mock.patch.dict(os.environ, ON_DEMAND_TESTS="1"), \
                mock.patch.object(catalog.ConnectorContext, "from_environment", return_value=SimpleNamespace(tests=FRAMEWORK, profile=catalog.PROFILE)), \
                mock.patch.object(catalog, "run_lane", return_value=0) as runner, \
                mock.patch.object(catalog, "select_artifacts") as selector:
            self.assertEqual(catalog.main(arguments((P2,))), 0)
        selected = runner.call_args.kwargs["selected"]
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].document, core.load_case(FRAMEWORK / P2))
        self.assertEqual(selected[0].phase, "phase2")
        selector.assert_not_called()

    def test_h1_consumer_rejects_build_from_different_rust_sources(self):
        args = SimpleNamespace(build_review=Path("/not-opened"), build_review_sha256="0" * 64,
                               nginx_version="1.31.11", rust_version="1.100.1")
        context = SimpleNamespace(profile=catalog.PROFILE, connector=FRAMEWORK.parent.parent)
        document = {"status": "PASS_NGINX_H3_BUILD_REVIEW", "nginx_version": "1.31.11", "rust_version": "1.100.1",
                    "connector_rust_source_sha256": "a" * 64}
        with mock.patch.object(catalog, "private_review", return_value=document):
            with self.assertRaisesRegex(NativeLaneError, "source"):
                catalog.select_artifacts(args, context)


class Wire:
    def __init__(self, response):
        self.response, self.sent = response, bytearray()

    def sendall(self, value):
        self.sent.extend(value)

    def getsockname(self):
        return ("127.0.0.1", 43210)

    def makefile(self, _mode):
        return io.BytesIO(self.response)

    def close(self):
        pass


def rehash(rows):
    previous = {}
    for row in rows:
        pid = row["transaction_id"].split("-")[1]
        row["previous_event_hash"] = previous.get(pid, 0)
        row["event_hash"] = previous[pid] = event_integrity_hash(row, row["previous_event_hash"])
    return rows


def original_rows(selected, pid=123):
    """Explicit synthetic fixture; per-worker chain continues across original TXs."""
    template = json.loads((FRAMEWORK / "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json").read_text())["common"][0]
    result = []
    for index, case in enumerate(selected, 1):
        # NG Common events retain the original Deny kind, including HTTP429.
        # Host-dispatch status classification is a separate contract layer.
        action = case.expect["intervention"]
        for sequence, event in enumerate(("engine_decision", "phase1_intervention", "transaction_cleanup"), 1):
            cleanup, outcome = event == "transaction_cleanup", event == "phase1_intervention"
            result.append(dict(template, connector="nginx", integration_mode="native-nginx-http-module",
                run_id="original-unit", transaction_id=f"ngx-{pid}-{index}", event=event, sequence=sequence,
                phase="logging" if cleanup else "request_headers", status="ok" if cleanup else "blocked",
                uri="" if cleanup else case.document["request"]["path"], method="" if cleanup else "GET",
                requested_action="none" if cleanup else action, actual_action="deny" if outcome else "",
                rule_id=str(case.expect["rule_id"]), http_status=0 if cleanup else case.expect["status"],
                visible_http_status=case.expect["status"] if outcome else 0,
                transport_result="http_status" if outcome else "", cleanup_reason="normal" if cleanup else None,
                response_committed=False, connection_aborted=False, client_disconnected=False, upstream_disconnected=False))
    return rehash(result)


def access_rows(selected, pid=123):
    return [dict(method="GET", uri=case.document["request"]["path"], status=case.expect["status"],
                 pid=pid, protocol="HTTP/1.1", connection=index, requests=1,
                 client_port=43210, body_bytes_sent=8) for index, case in enumerate(selected, 1)]


class NginxOriginalInputTests(unittest.TestCase):
    def setUp(self):
        self.selected = catalog.selection(list(CASES), FRAMEWORK)

    def test_exact_preamble_original_rules_private_audit_materialization(self):
        for selected in self.selected:
            with self.subTest(case=selected.case_id), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                rules, audit = catalog.materialize_rules(selected, FRAMEWORK, root)
                local = selected.document["rules"].replace("@@AUDIT_LOG@@", str(audit))
                local = local.replace("@@AUDIT_LOG_DIR@@", str(root / "audit"))
                self.assertEqual(rules.read_text(), (FRAMEWORK / "tests/rules/no-crs-baseline.conf").read_text() + local)
                self.assertEqual(rules.stat().st_mode & 0o777, 0o600)
                self.assertEqual(audit.stat().st_mode & 0o777, 0o600)
                self.assertEqual((root / "audit").stat().st_mode & 0o777, 0o700)
                self.assertEqual(audit.read_bytes(), b"")

    def test_original_method_target_headers_and_body_without_added_correlation(self):
        factory = http.client.HTTPConnection
        for selected in self.selected:
            with self.subTest(case=selected.case_id):
                wire = Wire(f"HTTP/1.1 {selected.expect['status']} Decision\r\nContent-Length: 0\r\n\r\n".encode())
                client = factory("127.0.0.1", 1)
                client.sock = wire
                with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
                    result = catalog.request(1, selected)
                head, body = bytes(wire.sent).split(b"\r\n\r\n", 1)
                lines = io.BytesIO(head + b"\r\n\r\n")
                self.assertEqual(lines.readline().decode().strip(), f"GET {selected.document['request']['path']} HTTP/1.1")
                self.assertEqual(list(http.client.parse_headers(lines).items()),
                    [*core.request_header_entries(selected.document), ("Host", "example.test")])
                self.assertEqual(body, core.request_body_bytes(selected.document))
                self.assertEqual(result["status"], selected.expect["status"])
                self.assertFalse(result["truncated"])

    def test_declared_framing_truncation_survives_bounded_reader(self):
        wire = Wire(b"HTTP/1.1 403 Decision\r\nContent-Length: 9\r\n\r\nshort")
        client = http.client.HTTPConnection("127.0.0.1", 1)
        client.sock = wire
        with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
            result = catalog.request(1, self.selected[0])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["body"], b"short")

    def test_original_shared_assertions_reject_missing_audit_rule_and_body_drift(self):
        selected = self.selected[1]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body, audit = root / "body", root / "audit"
            body.write_bytes(b"complete")
            audit.write_text('[id "1100002"] [msg "no-crs phase-1 alternative status"]')
            response = dict(status=429, body=b"complete", truncated=False, transport="http_status")
            rows = original_rows(self.selected)[3:]
            self.assertEqual(catalog.catalog_cases.assert_observation(selected, response, body_file=body, audit_file=audit, rows=rows), [])
            audit.write_text('[id "1100001"] [msg "no-crs phase-1 deny"]')
            self.assertTrue(catalog.catalog_cases.assert_observation(selected, response, body_file=body, audit_file=audit, rows=rows))
            audit.write_text('[id "1100002"] [msg "no-crs phase-1 alternative status"]')
            body.write_bytes(b"drift")
            self.assertTrue(catalog.catalog_cases.assert_observation(selected, response, body_file=body, audit_file=audit, rows=rows))

    def test_arbitrary_case_or_duplicate_original_fails_selection(self):
        for paths in ((CASES[0],), (CASES[0], CASES[0]), (Path("tests/cases/no-crs-baseline/allow_no_rule_match_200.yaml"),)):
            with self.subTest(paths=paths), self.assertRaises((ValueError, OSError)):
                catalog.selection(list(paths), FRAMEWORK)


class NginxOriginalEventTests(unittest.TestCase):
    def setUp(self):
        self.selected = catalog.selection(list(CASES), FRAMEWORK)
        self.rows, self.access = original_rows(self.selected), access_rows(self.selected)

    def verify(self, rows=None, access=None, **extra):
        return catalog.original_events(self.selected, self.rows if rows is None else rows,
            self.access if access is None else access, run_id=extra.get("run_id", "original-unit"), workers=extra.get("workers", {123}))

    def test_continuing_worker_hash_chain_and_separate_tx_sequences_join_original_access(self):
        original, readiness = self.verify()
        self.assertEqual([row["transaction_id"] for row in original], ["ngx-123-1", "ngx-123-2"])
        self.assertEqual(readiness, 0)
        self.assertEqual(self.rows[3]["previous_event_hash"], self.rows[2]["event_hash"])
        self.assertEqual(self.rows[3]["sequence"], 1)
        self.assertEqual(original[1]["events"][1]["requested_action"], "deny")
        self.assertEqual(original[1]["events"][1]["actual_action"], "deny")

    def test_unknown_owner_run_or_access_pid_cannot_bind_original(self):
        for kwargs in ({"workers": {999}}, {"run_id": "other"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(NativeLaneError):
                self.verify(**kwargs)
        access = deepcopy(self.access)
        access[1]["pid"] = 999
        with self.assertRaises(NativeLaneError):
            self.verify(access=access)

    def test_method_uri_rule_or_actual_429_action_drift_fails_even_with_recomputed_hash(self):
        for index, field, value in ((0, "uri", "/changed"), (0, "method", "POST"), (0, "rule_id", "999"),
                                    (4, "actual_action", "rate_limit"), (4, "visible_http_status", 403),
                                    (3, "requested_action", "rate_limit")):
            with self.subTest(field=field, value=value):
                rows = deepcopy(self.rows)
                rows[index][field] = value
                with self.assertRaises(NativeLaneError):
                    self.verify(rows=rehash(rows))

    def test_missing_duplicate_abnormal_cleanup_and_payload_hash_tamper_fail(self):
        cases = [deepcopy(self.rows[:-1]), [*deepcopy(self.rows), deepcopy(self.rows[-1])]]
        abnormal = deepcopy(self.rows)
        abnormal[-1]["cleanup_reason"] = "cancelled"
        cases.append(rehash(abnormal))
        corrupt = deepcopy(self.rows)
        corrupt[0]["http_status"] = 451
        cases.append(corrupt)
        for rows in cases:
            with self.subTest(rows=len(rows)), self.assertRaises(NativeLaneError):
                self.verify(rows=rows)

    def test_unexpected_native_readiness_tx_and_extra_http_record_fail(self):
        extra = deepcopy(self.rows[:3])
        for row in extra:
            row["transaction_id"] = "ngx-123-3"
        with self.assertRaisesRegex(NativeLaneError, "extra"):
            self.verify(rows=rehash([*self.rows, *extra]))
        with self.assertRaisesRegex(NativeLaneError, "extra"):
            self.verify(access=[*self.access, dict(self.access[0], uri="/allow")])

    def test_empty_tcp_readiness_access_is_explicit_and_never_a_native_transaction(self):
        readiness = dict(method="-", uri="-", status=400, pid=123, protocol="-", connection=3, requests=0)
        originals, count = self.verify(access=[readiness, *self.access])
        self.assertEqual((len(originals), count), (2, 1))
        with self.assertRaises(NativeLaneError):
            self.verify(access=[readiness, readiness, *self.access])
        with self.assertRaises(NativeLaneError):
            self.verify(access=[dict(readiness, status=200), *self.access])


class BuildFixture:
    """Small synthetic on-disk producer fixture; no real ELF execution or build."""
    def __init__(self, root):
        self.root = root
        self.context = SimpleNamespace(profile=catalog.PROFILE, connector=FRAMEWORK.parent.parent, tests=FRAMEWORK)
        self.source, self.build = root / "source", root / "build"
        files = {self.source / "src/core/nginx.h": b'#define NGINX_VERSION "1.31.11"\n',
                 self.build / "Makefile": b"unit ABI\n", self.build / "ngx_auto_config.h": b"#define NGX_HTTP_V3 1\n"}
        artifacts = {}
        for name, path in {"nginx": self.build / "nginx", "module": root / "target/debug/libmodsecurity_connector_nginx.so",
                           "libmodsecurity": root / "sdk/libmodsecurity.so.3.0.19"}.items():
            self.write(path, b"\x7fELF synthetic " + name.encode())
            artifacts[name] = self.record(path)
        for path, raw in files.items():
            self.write(path, raw)
        compiler = root / "compiler/rustc"
        self.write(compiler, b"synthetic physical compiler")
        provenance = root / "stock.json"
        self.write(provenance, b'{"synthetic":true}\n')
        self.fingerprint = "a" * 64
        historical = dict(connector_revision="b" * 40, framework_revision="c" * 40,
                          connector_rust_source_sha256=self.fingerprint, framework_source_sha256="d" * 64)
        text = {"stdout:host-version": "", "stderr:host-version": "nginx/1.31.11\n",
                "stdout:compiler": "rustc 1.100.1 (synthetic)\nrelease: 1.100.1\n", "stderr:compiler": "",
                "stdout:producer": "rustc version 1.100.1 (synthetic)\n", "stderr:producer": "",
                "stdout:loader": "libmodsecurity.so.3 => " + artifacts["libmodsecurity"]["path"] + " (synthetic)\n", "stderr:loader": "",
                "stdout:cargo": json.dumps(dict(reason="compiler-artifact", package_id="synthetic-nginx",
                    filenames=[artifacts["module"]["path"]], fresh=False)) + "\n", "stderr:cargo": ""}
        steps, digests = [], {}
        for name in ("host-version", "compiler", "cargo", "loader", "producer"):
            step = dict(name=name, exit=0, argv=["synthetic"])
            for stream in ("stdout", "stderr"):
                path = root / "logs" / (name + "." + stream)
                self.write(path, text[stream + ":" + name].encode())
                step[stream] = self.record(path)
                digests[stream + ":" + name] = step[stream]["sha256"]
            steps.append(step)
        self.original = dict(state="BUILD_PASS_WAIT_ROOT_REVIEW", source_read_only=True, parent="b" * 40, framework="c" * 40,
            nginx_version="1.31.11", rust_version="1.100.1", target=str(root / "target"), steps=steps, artifacts=artifacts,
            actual_cargo_productions=[dict(package_id="synthetic-nginx", fresh=False, filenames=[artifacts["module"]["path"]])])
        self.receipt = root / "build-receipt.json"
        self.write(self.receipt, json.dumps(self.original).encode())
        self.document = dict(status="PASS_NGINX_H3_BUILD_REVIEW", runtime_status="NOT_RUN",
            nginx_version="1.31.11", rust_version="1.100.1", parent_head="b" * 40, framework_head="c" * 40,
            connector_rust_source_sha256=self.fingerprint, framework_runtime_source_sha256="d" * 64,
            nginx_source=str(self.source), nginx_build=str(self.build), cargo_target=str(root / "target"), artifacts=artifacts,
            runtime_inputs={str(path): self.record(path)["sha256"] for path in [*files, provenance]},
            actual_elf_producer=text["stdout:producer"], actual_compiler=text["stdout:compiler"],
            compiler_path=str(compiler), compiler_sha256=self.record(compiler)["sha256"],
            stock_host_build_provenance=self.record(provenance), stock_host_readonly_reuse=True,
            stock_original_source_members_verified=519, observed_steps=dict.fromkeys((step["name"] for step in steps), 0), build_logs=digests,
            root_review=dict(source_binding=historical, build_receipt=str(self.receipt), build_receipt_sha256=self.record(self.receipt)["sha256"],
                actual_module_compiler_artifact_fresh=False, host_qualification_claimed=False))
        self.review = root / "review.json"
        self.args = SimpleNamespace(build_review=self.review, build_review_sha256="", nginx_version="1.31.11", rust_version="1.100.1")
        self.save()

    @staticmethod
    def write(path, raw):
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o600)

    @staticmethod
    def record(path):
        return dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())

    def save(self):
        self.write(self.review, json.dumps(self.document).encode())
        self.args.build_review_sha256 = self.record(self.review)["sha256"]

    def select(self):
        with mock.patch.object(catalog.rust_invoke, "_rust_sources", return_value=self.fingerprint):
            return catalog.select_artifacts(self.args, self.context)


class NginxBuildProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture = BuildFixture(Path(self.temporary.name))

    def test_h1_consumer_retains_h3_origin_and_separate_historical_framework_closure(self):
        result = self.fixture.select()
        self.assertEqual(result["provenance"]["source_profile"], "nginx-rust-native-h3")
        self.assertEqual(result["provenance"]["status"], "PASS_NGINX_H3_BUILD_REVIEW")
        self.assertFalse(result["provenance"]["h1_host_qualification_from_build_review"])
        self.assertFalse(result["provenance"]["rebuild_performed"])
        self.assertEqual(result["document"], self.fixture.document)
        self.assertIn(self.fixture.review, result["inputs"])
        self.assertIn(self.fixture.receipt, result["inputs"])
        self.assertEqual(result["provenance"]["source_binding"]["framework_source_sha256"], "d" * 64)

    def test_original_review_without_receipt_path_requires_explicit_hashed_operator_input(self):
        self.fixture.document["root_review"].pop("build_receipt")
        self.fixture.save()
        with self.assertRaises(NativeLaneError):
            self.fixture.select()
        self.fixture.args.original_build_receipt = self.fixture.receipt
        result = self.fixture.select()
        self.assertEqual(result["provenance"]["original_build_receipt"], self.fixture.record(self.fixture.receipt))
        self.fixture.args.original_build_receipt = self.fixture.review
        with self.assertRaises(NativeLaneError):
            self.fixture.select()

    def test_embedded_original_path_cannot_be_overridden_even_by_identical_receipt_bytes(self):
        alternate = self.fixture.root / "alternate-original.json"
        self.fixture.write(alternate, self.fixture.receipt.read_bytes())
        self.fixture.args.original_build_receipt = alternate
        with mock.patch.object(catalog.subprocess, "Popen") as host:
            with self.assertRaisesRegex(NativeLaneError, "path differs"):
                self.fixture.select()
            host.assert_not_called()

    def test_changed_original_receipt_bytes_fail_its_authentic_review_hash_before_host(self):
        self.fixture.receipt.write_bytes(self.fixture.receipt.read_bytes() + b" ")
        with mock.patch.object(catalog.subprocess, "Popen") as host:
            with self.assertRaisesRegex(NativeLaneError, "digest"):
                self.fixture.select()
            host.assert_not_called()

    def test_source_change_between_artifact_selection_and_current_caller_capture_refuses(self):
        args = self.fixture.args
        args.worker_parent = self.fixture.root
        selected = catalog.selection(list(CASES), FRAMEWORK)
        proof = self.fixture.select()
        def capture(lane, args, **kwargs):
            lane.context, lane.directory = self.fixture.context, self.fixture.root
            lane.binding = dict(connector_rust_source_sha256="e" * 64, framework_source_sha256="f" * 64)
            lane.receipt = {"status": "NOT_RUN"}
        with mock.patch.object(catalog.ConnectorContext, "from_environment", return_value=self.fixture.context), \
                mock.patch.object(catalog, "select_artifacts", return_value=proof), \
                mock.patch.object(catalog.NativeLane, "__init__", capture), \
                mock.patch.object(catalog.subprocess, "Popen") as host:
            with self.assertRaisesRegex(NativeLaneError, "source"):
                catalog.Lane(args, selected=selected)
            host.assert_not_called()

    def test_exact_private_review_hash_and_mode_required(self):
        self.fixture.args.build_review_sha256 = "f" * 64
        with self.assertRaises(NativeLaneError):
            self.fixture.select()
        self.fixture.save()
        self.fixture.review.chmod(0o644)
        with self.assertRaises(NativeLaneError):
            self.fixture.select()

    def test_profile_release_source_and_historical_provenance_drift_refuse(self):
        for edit in (lambda d: d.update(status="PASS_H1_RELABEL"), lambda d: d.update(rust_version="1.90.0"),
                     lambda d: d.update(connector_rust_source_sha256="e" * 64),
                     lambda d: d["root_review"]["source_binding"].update(framework_source_sha256="e" * 64),
                     lambda d: d["root_review"].update(host_qualification_claimed=True),
                     lambda d: d["root_review"].update(actual_module_compiler_artifact_fresh=True)):
            with self.subTest(edit=edit):
                old = deepcopy(self.fixture.document)
                edit(self.fixture.document)
                self.fixture.save()
                with self.assertRaises(NativeLaneError):
                    self.fixture.select()
                self.fixture.document = old
        self.fixture.context.profile = "nginx-rust-native-h3"
        with self.assertRaises(NativeLaneError):
            self.fixture.select()

    def test_closed_elf_tuple_hash_compiler_and_abi_inputs_are_required(self):
        for edit in (lambda d: d["artifacts"].pop("module"), lambda d: d.update(compiler_sha256="f" * 64),
                     lambda d: d["runtime_inputs"].pop(str(self.fixture.build / "ngx_auto_config.h")),
                     lambda d: d["artifacts"]["module"].update(sha256="f" * 64),
                     lambda d: d.update(actual_elf_producer="rustc version 1.90.0 synthetic")):
            with self.subTest(edit=edit):
                old = deepcopy(self.fixture.document)
                edit(self.fixture.document)
                self.fixture.save()
                with self.assertRaises(NativeLaneError):
                    self.fixture.select()
                self.fixture.document = old

    def test_physical_elf_abi_or_original_build_log_drift_cannot_be_hidden_by_new_review_hash(self):
        for path in (Path(self.fixture.document["artifacts"]["module"]["path"]),
                     self.fixture.build / "ngx_auto_config.h", self.fixture.root / "logs/producer.stdout"):
            with self.subTest(path=path):
                old = path.read_bytes()
                path.write_bytes(old + b"drift")
                self.fixture.save()
                with self.assertRaises(NativeLaneError):
                    self.fixture.select()
                path.write_bytes(old)

    def test_missing_schema_fields_refuse_without_allocating_or_building(self):
        for key in ("runtime_inputs", "artifacts", "root_review", "build_logs", "compiler_path"):
            with self.subTest(key=key):
                old = deepcopy(self.fixture.document)
                self.fixture.document.pop(key)
                self.fixture.save()
                with self.assertRaises(NativeLaneError):
                    self.fixture.select()
                self.fixture.document = old


class NginxCatalogueControllerTests(unittest.TestCase):
    def test_any_execution_or_cleanup_failure_returns_one_and_retains_fail_receipt(self):
        for where in ("execute", "cleanup", "verify_final"):
            with self.subTest(where=where), tempfile.TemporaryDirectory() as temporary:
                calls = []
                class Fake:
                    directory = Path(temporary)
                    receipt = {"status": "NOT_RUN", "cleanup": {}}
                    def __init__(self, args, *, selected):
                        pass
                    def execute(self):
                        calls.append("execute")
                        if where == "execute":
                            raise NativeLaneError("synthetic execution failure")
                        return 0
                    def cleanup(self):
                        calls.append("cleanup")
                        if where == "cleanup":
                            raise NativeLaneError("synthetic cleanup failure")
                    def verify_final(self):
                        calls.append("verify_final")
                        if where == "verify_final":
                            raise NativeLaneError("synthetic observation failure")
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(catalog.run_lane(SimpleNamespace(), selected=(), lane_factory=Fake), 1)
                self.assertIn("cleanup", calls)
                self.assertEqual(Fake.receipt["status"], "FAIL")
                self.assertEqual(json.loads((Path(temporary) / "summary.json").read_text())["exit_code"], 1)
                self.assertEqual((Path(temporary) / "summary.json").stat().st_mode & 0o777, 0o600)

    def test_controller_restores_signals_and_umask_after_failure(self):
        before = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGALRM))
        original = os.umask(0o022)
        try:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(catalog.run_lane(SimpleNamespace(), selected=(), lane_factory=mock.Mock(side_effect=OSError("synthetic admission"))), 1)
            observed = os.umask(0o022)
            self.assertEqual(observed, 0o022)
            self.assertEqual((signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGALRM)), before)
        finally:
            os.umask(original)

    def test_tcp_readiness_never_invokes_an_http_request_or_consumes_original_case(self):
        lane = object.__new__(catalog.Lane)
        lane.process = SimpleNamespace(poll=lambda: None)
        lane.port, lane.deadline, lane.receipt = 54321, catalog.time.monotonic() + 10, {}
        with mock.patch.object(catalog.socket, "create_connection") as tcp, mock.patch.object(catalog, "request") as http:
            lane.ready()
            tcp.assert_called_once()
            http.assert_not_called()
        self.assertEqual(lane.receipt["readiness"], {"tcp_connections": 1, "http_requests_sent": 0})

    def test_nonroot_worker_identity_is_checked_against_observed_kernel_children(self):
        lane = object.__new__(catalog.Lane)
        lane.process = SimpleNamespace(pid=321, poll=lambda: None)
        lane.deadline = catalog.time.monotonic() + 10
        valid = [dict(pid=123, Uid=[65534] * 4, Gid=[65534] * 4), dict(pid=124, Uid=[65534] * 4, Gid=[65534] * 4)]
        with mock.patch.object(catalog.native_common, "_workers", return_value=valid):
            self.assertEqual(lane.workers(), valid)
        with mock.patch.object(catalog.native_common, "_workers", return_value=[dict(row, Uid=[0] * 4) for row in valid]):
            with self.assertRaises(NativeLaneError):
                lane.workers()

    def test_forced_teardown_is_failure_even_if_process_group_is_gone(self):
        lane = object.__new__(catalog.Lane)
        process = mock.Mock(pid=999999999, returncode=0)
        process.poll.return_value = None
        process.wait.side_effect = subprocess.TimeoutExpired("synthetic host", 5)
        lane.process, lane.origin, lane.origin_thread, lane.worker_root = process, None, None, None
        lane.receipt = {"cleanup": {}, "workers": []}
        with mock.patch.object(catalog.os, "killpg") as stop, \
                mock.patch.object(catalog.active, "_terminate_process_group") as force, \
                mock.patch.object(catalog.active, "_process_group_exists", return_value=False):
            with self.assertRaises(NativeLaneError):
                lane.cleanup()
            stop.assert_called_once_with(process.pid, signal.SIGQUIT)
            force.assert_called_once_with(process)
        self.assertTrue(lane.receipt["cleanup"]["forced_shutdown"])
        self.assertTrue(lane.receipt["cleanup"]["process_group_gone"])

    def test_current_caller_source_or_immutable_input_drift_is_rechecked(self):
        lane = object.__new__(catalog.Lane)
        lane.context, lane.binding, lane.selected = SimpleNamespace(), {"current": "caller"}, ()
        lane.inputs, lane.receipt = {}, {"artifacts": {}}
        with mock.patch.object(catalog.native_common, "_binding", return_value={"current": "changed"}):
            with self.assertRaisesRegex(NativeLaneError, "sources"):
                lane.bindings()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ABI"
            path.write_bytes(b"new")
            path.chmod(0o600)
            lane.inputs = {path: hashlib.sha256(b"old").hexdigest()}
            with mock.patch.object(catalog.native_common, "_binding", return_value=lane.binding):
                with self.assertRaisesRegex(NativeLaneError, "input"):
                    lane.bindings()

    def test_origin_shutdown_failure_still_closes_server_and_removes_owned_projection(self):
        with tempfile.TemporaryDirectory() as temporary:
            projection = Path(temporary) / "projection"
            projection.mkdir()
            lane = object.__new__(catalog.Lane)
            lane.process, lane.worker_root, lane.receipt = None, projection, {"cleanup": {}}
            origin = mock.Mock()
            origin.shutdown.side_effect = OSError("synthetic origin failure")
            thread = mock.Mock(ident=123)
            thread.is_alive.side_effect = [True, False, False]
            lane.origin, lane.origin_thread = origin, thread
            with self.assertRaises(NativeLaneError):
                lane.cleanup()
            origin.server_close.assert_called_once()
            thread.join.assert_called_once_with(timeout=3)
            self.assertFalse(projection.exists())


class NginxCatalogueFinalObservationTests(unittest.TestCase):
    def test_complete_private_original_evidence_passes_only_after_actual_audit_and_body_assertions(self):
        selected = catalog.selection(list(CASES), FRAMEWORK)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lane = object.__new__(catalog.Lane)
            lane.directory, lane.selected = root, selected
            lane.events, lane.audit = root / "events.jsonl", root / "audit.log"
            lane.origin = SimpleNamespace(observed=[], errors=[])
            lane.bindings = mock.Mock()
            lane.receipt = dict(workers=[dict(pid=123)], client_observations=[], readiness=dict(http_requests_sent=0))
            rows = rehash([dict(row, run_id=root.name) for row in original_rows(selected)])
            for path, raw in [(lane.events, b"".join(json.dumps(row).encode() + b"\n" for row in rows)),
                              (root / "access.jsonl", b"".join(json.dumps(row).encode() + b"\n" for row in access_rows(selected))),
                              (lane.audit, b'[id "1100001"] [msg "no-crs phase-1 deny"]\n[id "1100002"] [msg "no-crs phase-1 alternative status"]\n')]:
                BuildFixture.write(path, raw)
            for case in selected:
                body = root / (case.case_id + ".body")
                BuildFixture.write(body, b"complete")
                lane.receipt["client_observations"].append(dict(case_id=case.case_id, body_artifact=BuildFixture.record(body),
                    observed=dict(status=case.expect["status"], truncated=False, transport="http_status", body_length=8,
                                  body_sha256=hashlib.sha256(b"complete").hexdigest(),
                                  request=dict(method=case.document["request"]["method"], path=case.document["request"]["path"],
                                               client_port=43210, body_length=len(core.request_body_bytes(case.document)),
                                               body_sha256=hashlib.sha256(core.request_body_bytes(case.document)).hexdigest()))))
            lane.inputs = {}
            lane.verify_final()
            self.assertEqual(lane.receipt["status"], "PASS")
            self.assertEqual((lane.receipt["http_requests"], lane.receipt["original_transactions"], lane.receipt["events"],
                              lane.receipt["normal_cleanups"], lane.receipt["backend_requests"]), (2, 2, 6, 2, 0))
            self.assertEqual(lane.receipt["readiness"]["native_transactions"], 0)
            self.assertFalse(lane.receipt["full_profile_qualification"])
            lane.audit.write_text('[id "1100001"] [msg "no-crs phase-1 deny"]\n')
            with self.assertRaises(NativeLaneError):
                lane.verify_final()
            lane.origin.observed.append(dict(method="GET", path="/no-crs/deny"))
            with self.assertRaisesRegex(NativeLaneError, "origin"):
                lane.verify_final()


class NginxCatalogueProjectionPreparationTests(unittest.TestCase):
    def test_real_execute_projection_retains_worker_read_mode_and_private_paths_under_umask(self):
        class PreflightBoundary(Exception):
            pass
        for requested_umask in (0o077, 0o022):
            with self.subTest(umask=oct(requested_umask)), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                runtime, workers = root / "runtime", root / "workers"
                runtime.mkdir(mode=0o700)
                workers.mkdir(mode=0o700)
                sdk = root / "metadata-only-sdk"
                sdk.write_bytes(b"synthetic metadata fixture; never loaded")
                sdk.chmod(0o600)
                lane = object.__new__(catalog.Lane)
                lane.directory, lane.context = runtime, SimpleNamespace(tests=FRAMEWORK)
                lane.args = SimpleNamespace(nginx_version="1.31.11", rust_version="1.100.1", worker_parent=workers)
                lane.selected = catalog.selection(list(CASES), FRAMEWORK)
                lane.inputs, lane.receipt = {}, {"artifacts": {
                    "nginx": {"path": str(root / "never-executed-nginx")},
                    "module": {"path": str(root / "never-loaded-module")},
                    "libmodsecurity": {"path": str(sdk)}}}
                observed = {"stages": []}
                def stage(name, command, timeout=60):
                    observed["stages"].append(name)
                    if name == "preflight":
                        observed["preflight"] = command
                        raise PreflightBoundary()
                    outputs = {"host-version": "nginx/1.31.11\n",
                        "module-producer": "rustc version 1.100.1 (synthetic metadata)\n",
                        "module-loader": "libmodsecurity.so.3 => " + str(sdk) + " (synthetic metadata)\n"}
                    if name not in outputs:
                        raise AssertionError("host execution reached beyond preflight boundary")
                    catalog.native_common._private_file(runtime / (name + ".stdout"), outputs[name])
                    catalog.native_common._private_file(runtime / (name + ".stderr"), "")
                lane.stage = stage
                origin = SimpleNamespace(server_port=54322)
                reservation = mock.MagicMock()
                reservation.__enter__.return_value = reservation
                reservation.getsockname.return_value = ("127.0.0.1", 54321)
                previous_umask = os.umask(requested_umask)
                try:
                    with (
                        mock.patch.object(catalog, "Origin", return_value=origin),
                        mock.patch.object(catalog.threading, "Thread"),
                        mock.patch.object(catalog.socket, "socket", return_value=reservation),
                        mock.patch.object(catalog.subprocess, "Popen") as host,
                    ):
                        with self.assertRaises(PreflightBoundary):
                            lane.execute()
                        host.assert_not_called()
                    actual_umask = os.umask(requested_umask)
                    self.assertEqual(actual_umask, requested_umask)
                    docroot, state = lane.worker_root / "www", lane.worker_root / "state"
                    self.assertEqual(oct(docroot.stat().st_mode & 0o777), "0o755")
                    self.assertEqual(lane.worker_root.stat().st_mode & 0o777, 0o755)
                    self.assertEqual((docroot / "allow").read_bytes(), b"ordinary-response\n")
                    self.assertEqual((docroot / "allow").stat().st_mode & 0o777, 0o444)
                    self.assertEqual(state.stat().st_mode & 0o777, 0o700)
                    self.assertEqual((state.stat().st_uid, state.stat().st_gid), (65534, 65534))
                    self.assertEqual(runtime.stat().st_mode & 0o777, 0o700)
                    self.assertEqual((runtime / "audit").stat().st_mode & 0o777, 0o700)
                    for name in ("rules.conf", "nginx.conf", "audit.log", "events.jsonl"):
                        self.assertEqual((runtime / name).stat().st_mode & 0o777, 0o600)
                        self.assertIn(str(runtime / name), observed["preflight"])
                    self.assertIn(str(docroot / "allow"), observed["preflight"])
                    self.assertIn(str(state), observed["preflight"])
                    self.assertIn("--require-root-master", observed["preflight"])
                    self.assertIn("--require-chown", observed["preflight"])
                    self.assertEqual(observed["preflight"].count("--worker-deny"), 4)
                    self.assertEqual(observed["stages"], ["host-version", "module-producer", "module-loader", "preflight"])
                finally:
                    os.umask(previous_umask)


class NginxRequestedDenyContractTests(unittest.TestCase):
    def test_original_429_deny_request_is_preserved_in_engine_and_host_events(self):
        selected = catalog.selection(list(CASES), FRAMEWORK)
        self.assertEqual(selected[1].expect["intervention"], "deny")
        self.assertEqual(selected[1].expect["status"], 429)
        rows = original_rows(selected)
        self.assertEqual([row["requested_action"] for row in rows[3:5]], ["deny", "deny"])
        try:
            originals, readiness = catalog.original_events(selected, rows, access_rows(selected),
                run_id="original-unit", workers={123})
        except NativeLaneError as error:
            self.fail("original NG Deny events at429 must be accepted: " + str(error))
        self.assertEqual((len(originals), readiness), (2, 0))
        self.assertEqual([row["rule_id"] for row in originals[1]["events"][:2]], ["1100002", "1100002"])
        self.assertEqual([row["http_status"] for row in originals[1]["events"][:2]], [429, 429])
        self.assertEqual(originals[1]["events"][1]["actual_action"], "deny")

    def test_rehashed_429_rate_limit_request_is_rejected_at_each_original_event(self):
        selected = catalog.selection(list(CASES), FRAMEWORK)
        for indices in ((3,), (4,), (3, 4)):
            with self.subTest(mutated_event_indices=indices):
                rows = original_rows(selected)
                for index in indices:
                    rows[index]["requested_action"] = "rate_limit"
                rows = rehash(rows)
                groups = catalog.native_common._validate_events(rows, "original-unit", {123})
                self.assertEqual(len(groups), 2)
                with self.assertRaises(NativeLaneError):
                    catalog.original_events(selected, rows, access_rows(selected),
                        run_id="original-unit", workers={123})


def startup_workers(count=2, identity=65534):
    return [{"pid": 201 + index, "Uid": [identity] * 4, "Gid": [identity] * 4} for index in range(count)]


class NginxInitialWorkerTests(unittest.TestCase):
    @contextmanager
    def observation(self, samples, *, deadline=100, poll=None):
        clock, seen = SimpleNamespace(now=0.0, sleeps=[]), []
        lane = object.__new__(catalog.Lane)
        lane.process = SimpleNamespace(pid=123, poll=mock.Mock(return_value=None, side_effect=poll))
        lane.deadline, lane.receipt = deadline, {}
        values = iter(samples) if not callable(samples) else None
        def observe(master):
            value = samples(master) if callable(samples) else next(values)
            seen.append(deepcopy(value))
            return value
        def sleep(seconds):
            clock.now += seconds
            clock.sleeps.append(seconds)
        with mock.patch.object(catalog.native_common, "_workers", side_effect=observe) as observed, \
                mock.patch.object(catalog.time, "monotonic", side_effect=lambda: clock.now), \
                mock.patch.object(catalog.time, "sleep", side_effect=sleep):
            yield SimpleNamespace(lane=lane, clock=clock, seen=seen, observed=observed)

    def test_initial_known_root_and_count_transitions_finish_with_strict_workers(self):
        ready, mixed = startup_workers(), startup_workers()
        mixed[0].update(Uid=[0, 65534, 65534, 65534], Gid=[0] * 4)
        for samples in ([ready], [startup_workers(identity=0), ready], [mixed, ready],
                        [[], startup_workers(1, 0), ready], [startup_workers(1), ready]):
            with self.subTest(samples=samples), self.observation(samples) as run:
                try:
                    self.assertEqual(run.lane.workers(), ready)
                except NativeLaneError as error:
                    self.fail("legitimate initial worker transition rejected: " + str(error))
                self.assertEqual(run.observed.call_count, len(samples))
                self.assertEqual(len(run.clock.sleeps), len(samples) - 1)

    def test_initial_timeout_retains_latest_real_mismatch_and_shared_deadline(self):
        for count, deadline in ((2, 100), (0, 0.12)):
            serial = iter(range(1000, 10000))
            def sample(_master):
                rows = startup_workers(count, 0)
                if rows:
                    rows[0]["pid"] = next(serial)
                return rows
            with self.subTest(count=count), self.observation(sample, deadline=deadline) as run:
                with self.assertRaises(NativeLaneError):
                    run.lane.workers()
                self.assertIn("worker_observation_failure", run.lane.receipt)
                self.assertEqual(run.lane.receipt["worker_observation_failure"]["workers"], run.seen[-1])
                self.assertAlmostEqual(run.clock.now, min(8, deadline))

    def test_initial_unknown_credentials_duplicate_master_or_extra_workers_fail_immediately(self):
        invalid = [startup_workers(3), startup_workers()]
        invalid[1][1]["pid"] = invalid[1][0]["pid"]
        for field, value in (("Uid", [1234] * 4), ("Gid", [1234] * 4), ("Uid", [0] * 3), ("Gid", [True] * 4), ("pid", 123)):
            rows = startup_workers()
            rows[0][field] = value
            invalid.append(rows)
        for rows in invalid:
            with self.subTest(rows=rows), self.observation(lambda _master: rows) as run:
                with self.assertRaises(NativeLaneError):
                    run.lane.workers()
                self.assertEqual(run.observed.call_count, 1)
                self.assertEqual(run.clock.sleeps, [])

    def test_initial_observer_pgid_or_process_errors_never_retry(self):
        for error in (NativeLaneError("native host child escaped its owned process group"),
                      NativeLaneError("unrelated observer error"), ProcessLookupError("child disappeared")):
            def sample(_master):
                raise error
            with self.subTest(error=error), self.observation(sample) as run:
                with self.assertRaises(type(error)) as caught:
                    run.lane.workers()
                self.assertIs(caught.exception, error)
                self.assertEqual(run.observed.call_count, 1)
                self.assertEqual(run.clock.sleeps, [])

    def test_initial_master_exit_before_or_during_startup_is_immediate(self):
        for poll in ([17], [None, None, 17]):
            with self.subTest(poll=poll), self.observation(lambda _master: startup_workers(identity=0), poll=poll) as run:
                with self.assertRaisesRegex(NativeLaneError, "NGINX exited while waiting for workers"):
                    run.lane.workers()
                self.assertEqual(run.observed.call_count, len(poll) - 1)
