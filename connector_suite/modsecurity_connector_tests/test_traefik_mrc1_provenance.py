from __future__ import annotations

import argparse
import contextlib
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from modsecurity_test_framework.connector_context import connector_root, load_source, source_path

ROOT = connector_root()
RUNNER = load_source(source_path("connectors/traefik/scripts/runtime_smoke.py", root=ROOT))


class Mrc1CanonicalProvenanceTest(unittest.TestCase):
    def test_canonical_startup_waits_for_lazy_companion_after_route_readiness(self):
        with tempfile.TemporaryDirectory(prefix="mrc1-startup-") as temporary:
            root = Path(temporary)
            logs, configs = root / "logs", root / "configs"
            logs.mkdir()
            configs.mkdir()
            sock = root / "companion.sock"
            provenance = root / "provenance.sock"
            rules, service_config = configs / "base.conf", configs / "service.conf"
            rules.write_text("SecRuleEngine On\n")
            service_config.write_text(f"rules_file={rules}\nphase4_mode=off\n")
            binary = root / "binary"
            binary.write_bytes(b"mock executable")
            connector = mock.Mock(path=binary)
            connector.arguments.return_value = [str(binary)]
            host = mock.Mock(path=binary)
            server, process, thread = mock.Mock(), mock.Mock(), mock.Mock()
            process.poll.return_value = 0
            thread.is_alive.return_value = False
            order = []
            payloads = []

            def launch(*args, **kwargs):
                order.append("launch-service" if not order else "launch-host")
                return process

            def socket_ready(path, _process):
                if path == sock:
                    self.assertIn("route-ready", order,
                                  "companion is created only by an allowed authorization")
                    order.append("companion-ready")
                else:
                    self.assertEqual(path, provenance)
                    self.assertNotIn("launch-host", order)
                    order.append("provenance-ready")

            def route_ready(_port, *_context):
                self.assertIn("launch-host", order)
                order.append("route-ready")

            patches = {
                "diagnostic_mode": mock.Mock(return_value="safe"),
                "connector_root": mock.Mock(return_value=root),
                "prepare_smoke_inputs": mock.Mock(return_value=(root, connector, host, root, None, None, None, rules)),
                "prepare_smoke_workspace": mock.Mock(return_value=(logs, configs, sock, configs / "dynamic.yml", logs / "events.jsonl", service_config)),
                "canonical_mrc1_context": mock.Mock(return_value={"run_id": "startup-run"}),
                "resolve_mrc1_first_byte_output": mock.Mock(return_value=root / "first-byte-evidence.json"),
                "write_mrc1_first_byte_evidence": mock.Mock(),
                "mrc1_provenance_socket": mock.Mock(return_value=provenance),
                "mrc1_provenance_socket_receipt": mock.Mock(return_value={"mode": 0o600}),
                "dynamic_config": mock.Mock(return_value=""),
                "traefik_command": mock.Mock(return_value=[str(binary)]),
                "free_port": mock.Mock(side_effect=[1234, 2345]),
                "wait_for_tcp": mock.Mock(),
                "wait_for_private_socket": mock.Mock(side_effect=socket_ready),
                "wait_for_diagnostic_route": mock.Mock(side_effect=route_ready),
                "diagnostic_cases": mock.Mock(return_value=[]),
                "verify_diagnostic_evidence": mock.Mock(),
                "stop_process": mock.Mock(),
                "mrc1_socket_cleanup": mock.Mock(return_value={"socket": True, "provenance_socket": True}),
                "write_runtime_result": mock.Mock(side_effect=lambda _root, payload: payloads.append(dict(payload))),
            }
            patches["write_mrc1_first_byte_evidence"].side_effect = (
                lambda *_args: self.assertEqual(patches["stop_process"].call_count, 2))
            patches["finalize_mrc1_sentinel_observation"] = mock.Mock(
                side_effect=lambda *_args: self.assertEqual(patches["stop_process"].call_count, 2))
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.multiple(RUNNER, **patches))
                stack.enter_context(mock.patch.object(RUNNER.http.server, "ThreadingHTTPServer", return_value=server))
                stack.enter_context(mock.patch.object(RUNNER.threading, "Thread", return_value=thread))
                stack.enter_context(mock.patch.object(RUNNER.subprocess, "run", return_value=mock.Mock(returncode=0)))
                stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen", side_effect=launch))
                status = RUNNER.run_mrc1_diagnostic(argparse.Namespace())
            self.assertEqual(status, 0, payloads)
            self.assertEqual(order, ["launch-service", "provenance-ready", "launch-host",
                                     "route-ready", "companion-ready"])
            self.assertEqual(payloads[0]["status"], "PASS")
            self.assertTrue(all(payloads[0]["cleanup"].values()))

    def test_selected_configuration_has_atomic_outer_auth_inner_chain(self):
        sock = Path("/private/companion.sock")
        text = RUNNER.dynamic_config(1234, 2345, sock,
                                    provenance_socket=sock.with_name("provenance.sock"),
                                    run_id="run-20261202")
        http = yaml.safe_load(text)["http"]
        self.assertEqual(http["routers"]["smoke"]["middlewares"], [
            "modsecurity-response-observer", "modsecurity-forwardauth",
            "modsecurity-response-observer-confirm"])
        blocks = http["middlewares"]
        auth = blocks["modsecurity-forwardauth"]["forwardAuth"]
        self.assertEqual(auth["maxResponseBodySize"], 32768)
        self.assertEqual(auth["authRequestHeaders"].count(RUNNER.TRUSTED_RESERVATION_HEADER), 1)
        self.assertEqual(auth["authResponseHeaders"], ["X-Msconnector-Response-Handle"])
        outer = blocks["modsecurity-response-observer"]["plugin"]["modsecurityResponseObserver"]
        inner = blocks["modsecurity-response-observer-confirm"]["plugin"]["modsecurityResponseObserver"]
        self.assertEqual(outer["runID"], "run-20261202")
        self.assertEqual(outer["transportCaseID"], "traefik_mrc1_h1_v1")
        self.assertEqual(outer["provenanceSocketPath"], "/private/provenance.sock")
        self.assertEqual(inner, {"socketPath": str(sock), "timeoutMillis": 5000,
                                 "confirmProvenance": True})
        RUNNER.validate_forwardauth_p2_contract(text)

    def test_default_configuration_retains_ordinary_response_observer(self):
        text = RUNNER.dynamic_config(1234, 2345, Path("/private/companion.sock"))
        http = yaml.safe_load(text)["http"]
        self.assertEqual(http["routers"]["smoke"]["middlewares"], [
            "modsecurity-forwardauth", "modsecurity-response-observer"])
        for forbidden in ("provenanceSocketPath", "transportCaseID", "runID",
                          "confirmProvenance", RUNNER.TRUSTED_RESERVATION_HEADER):
            self.assertNotIn(forbidden, text)

    def test_partial_or_malformed_trusted_settings_are_rejected(self):
        sock = Path("/private/companion.sock")
        for kwargs in ({"run_id": "run"}, {"provenance_socket": sock.with_name("provenance.sock")},
                       {"run_id": "bad\nrun", "provenance_socket": sock.with_name("provenance.sock")},
                       {"run_id": "x" * 129, "provenance_socket": sock.with_name("provenance.sock")},
                       {"run_id": "run", "provenance_socket": Path("/foreign/provenance.sock")},
                       {"run_id": "run", "provenance_socket": Path("relative.sock")}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                RUNNER.dynamic_config(1234, 2345, sock, **kwargs)

    def test_service_environment_does_not_inherit_provenance_listener(self):
        sock = Path("/private/companion.sock")
        with mock.patch.dict(os.environ, {"MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET": "/foreign.sock"}):
            ordinary = RUNNER.mrc1_service_environment(sock, None)
            self.assertNotIn("MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET", ordinary)
            selected = RUNNER.mrc1_service_environment(sock, sock.with_name("provenance.sock"))
            self.assertEqual(selected["MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET"], "/private/provenance.sock")
            self.assertEqual(selected["MSCONNECTOR_TRAEFIK_FORWARDAUTH_COMPANION_SOCKET"], str(sock))

    def test_socket_requires_new_private_sibling_and_correct_listener_mode(self):
        with tempfile.TemporaryDirectory(prefix="mrc1-prov-") as temporary:
            parent = Path(temporary)
            parent.chmod(0o700)
            companion = parent / "companion.sock"
            path = RUNNER.mrc1_provenance_socket(companion)
            self.assertEqual(path.parent, companion.parent)
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(path))
                path.chmod(0o600)
                receipt = RUNNER.mrc1_provenance_socket_receipt(path)
                self.assertEqual(receipt["mode"], 0o600)
                self.assertFalse(receipt["connected"])
                with self.assertRaisesRegex(RUNNER.MissingDependency, "already exist"):
                    RUNNER.mrc1_provenance_socket(companion)
                path.chmod(0o666)
                with self.assertRaisesRegex(RuntimeError, "identity or mode"):
                    RUNNER.mrc1_provenance_socket_receipt(path)
            path.unlink()
            path.symlink_to(parent / "missing")
            with self.assertRaisesRegex(RUNNER.MissingDependency, "already exist"):
                RUNNER.mrc1_provenance_socket(companion)
            path.unlink()
            parent.chmod(0o755)
            with self.assertRaisesRegex(RUNNER.MissingDependency, "mode 0700"):
                RUNNER.mrc1_provenance_socket(companion)

    def test_socket_readiness_rejects_non_socket_without_connecting(self):
        with tempfile.TemporaryDirectory(prefix="mrc1-prov-") as temporary:
            path = Path(temporary) / "provenance.sock"
            path.write_text("not a socket")
            process = mock.Mock()
            process.poll.return_value = None
            with self.assertRaisesRegex(RuntimeError, "not a Unix socket"):
                RUNNER.wait_for_private_socket(path, process)

    def test_listener_cleanup_requires_actual_removal_and_rejects_dangling_alias(self):
        with tempfile.TemporaryDirectory(prefix="mrc1-prov-") as temporary:
            root = Path(temporary)
            companion, provenance = root / "companion.sock", root / "provenance.sock"
            self.assertEqual(RUNNER.mrc1_socket_cleanup(companion, None), {"socket": True})
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(provenance))
                self.assertEqual(RUNNER.mrc1_socket_cleanup(companion, provenance),
                                 {"socket": True, "provenance_socket": False})
            # Closing the descriptor alone leaves a filesystem entry.
            self.assertFalse(RUNNER.mrc1_socket_cleanup(companion, provenance)["provenance_socket"])
            provenance.unlink()
            self.assertTrue(all(RUNNER.mrc1_socket_cleanup(companion, provenance).values()))
            provenance.symlink_to(root / "missing")
            self.assertFalse(RUNNER.mrc1_socket_cleanup(companion, provenance)["provenance_socket"])

    def test_symlinked_parent_is_rejected_before_listener_selection(self):
        with tempfile.TemporaryDirectory(prefix="mrc1-prov-") as temporary:
            root = Path(temporary)
            real = root / "real"
            real.mkdir(mode=0o700)
            alias = root / "alias"
            alias.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(RUNNER.MissingDependency, "symlink"):
                RUNNER.mrc1_provenance_socket(alias / "companion.sock")


if __name__ == "__main__":
    unittest.main()
