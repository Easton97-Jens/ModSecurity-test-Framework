"""Security regressions for synchronized upstream network and file boundaries."""

from __future__ import annotations

import http.client
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SYNCHRONIZED_UPSTREAM = ROOT / "tests" / "runners" / "synchronized_upstream.py"


def load_synchronized_upstream():
    spec = importlib.util.spec_from_file_location(
        "synchronized_upstream_security_regression", SYNCHRONIZED_UPSTREAM
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def valid_evidence() -> dict[str, object]:
    return {
        "schema_version": 1,
        "evidence_type": "synchronized_first_byte",
        "evidence_origin": "synthetic_harness",
        "promotion_eligible": False,
        "client_first_byte_received": True,
        "first_byte_before_response_end": True,
        "first_chunk_size": 7,
        "upstream_paused": True,
        "upstream_eos_sent_at_first_byte": False,
        "upstream_response_finished_at_first_byte": False,
        "response_committed": True,
        "body_bytes_seen": 7,
        "body_bytes_inspected": 7,
        "no_full_response_buffering": True,
        "connector_owned_full_response_buffer": False,
        "transport_protocol": "http1",
        "body_payload_persisted": False,
        "outcome": "PASS",
    }


def paused_record() -> dict[str, object]:
    return {
        "schema_version": 1,
        "evidence_type": "synchronized_upstream_paused",
        "first_chunk_size": 7,
        "upstream_paused": True,
        "upstream_eos_sent": False,
        "body_payload_persisted": False,
    }


def real_host_metadata() -> dict[str, object]:
    return {
        "response_committed": True,
        "body_bytes_seen": 7,
        "body_bytes_inspected": 7,
        "no_full_response_buffering": True,
        "connector_owned_full_response_buffer": False,
    }


class SynchronizedUpstreamSecurityBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream_module = load_synchronized_upstream()

    def test_non_loopback_target_is_rejected_before_a_connection_is_opened(self) -> None:
        upstream = mock.Mock()
        with mock.patch.object(self.upstream_module.socket, "create_connection") as connect:
            with self.assertRaisesRegex(ValueError, "target_host"):
                self.upstream_module.run_client_barrier(
                    target_host="198.51.100.25",
                    target_port=443,
                    upstream=upstream,
                )
        connect.assert_not_called()

    def test_invalid_target_ports_are_rejected_before_a_connection_is_opened(self) -> None:
        for port in (False, 0, 65_536):
            with self.subTest(port=port):
                upstream = mock.Mock()
                with mock.patch.object(self.upstream_module.socket, "create_connection") as connect:
                    with self.assertRaisesRegex(ValueError, "target_port"):
                        self.upstream_module.run_client_barrier(
                            target_host="127.0.0.1",
                            target_port=port,
                            upstream=upstream,
                        )
                connect.assert_not_called()

    def test_listener_rejects_public_bind_addresses(self) -> None:
        with self.assertRaisesRegex(ValueError, "host"):
            self.upstream_module.SynchronizedStreamingUpstream(host="0.0.0.0")

    def test_control_paths_reject_outside_and_symlink_escapes_before_daemon_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="synchronized-upstream-root-") as root_name:
            with tempfile.TemporaryDirectory(prefix="synchronized-upstream-outside-") as outside_name:
                root = Path(root_name)
                outside = Path(outside_name)
                outside_output = outside / "evidence.json"
                evidence = valid_evidence()
                with self.assertRaisesRegex(ValueError, "evidence output path"):
                    self.upstream_module.write_evidence(
                        outside_output,
                        evidence,
                        control_root=root,
                    )
                self.assertFalse(outside_output.exists())

                escape = root / "escape"
                escape.symlink_to(outside, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, "evidence output path"):
                    self.upstream_module.write_evidence(
                        escape / "evidence.json",
                        evidence,
                        control_root=root,
                    )

                with mock.patch.object(
                    self.upstream_module, "SynchronizedStreamingUpstream"
                ) as daemon:
                    with self.assertRaisesRegex(ValueError, "release_file"):
                        self.upstream_module.serve_with_control_files(
                            control_root=root,
                            ready_file=root / "ready.json",
                            release_file=outside / "release",
                        )
                daemon.assert_not_called()

    def test_merge_cli_accepts_only_control_root_files_and_preserves_local_flow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="synchronized-upstream-cli-") as root_name:
            root = Path(root_name)
            paused = root / "paused.json"
            client_output = root / "client-output.bin"
            metadata = root / "metadata.json"
            output = root / "evidence.json"
            paused.write_text(json.dumps(paused_record()), encoding="utf-8")
            client_output.write_bytes(b"first-byte-only")
            metadata.write_text(json.dumps(real_host_metadata()), encoding="utf-8")

            result = self.upstream_module.main(
                [
                    "--control-root",
                    str(root),
                    "--merge-evidence",
                    "--paused-file",
                    str(paused),
                    "--client-first-byte-file",
                    str(client_output),
                    "--host-metadata-json",
                    str(metadata),
                    "--evidence-origin",
                    "real_host",
                    "--output",
                    str(output),
                ]
            )

            self.assertEqual(result, 0)
            self.assertEqual(
                self.upstream_module.first_byte_evidence_errors(
                    json.loads(output.read_text(encoding="utf-8")),
                    require_real_host=True,
                    require_complete_proof=True,
                ),
                [],
            )

    def test_merge_cli_rejects_an_output_outside_its_control_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="synchronized-upstream-cli-") as root_name:
            with tempfile.TemporaryDirectory(prefix="synchronized-upstream-outside-") as outside_name:
                root = Path(root_name)
                paused = root / "paused.json"
                client_output = root / "client-output.bin"
                paused.write_text(json.dumps(paused_record()), encoding="utf-8")
                client_output.write_bytes(b"first-byte-only")
                outside_output = Path(outside_name) / "evidence.json"
                arguments = [
                    "--control-root",
                    str(root),
                    "--merge-evidence",
                    "--paused-file",
                    str(paused),
                    "--client-first-byte-file",
                    str(client_output),
                    "--output",
                    str(outside_output),
                ]

                with self.assertRaisesRegex(ValueError, "evidence output path"):
                    self.upstream_module.main(arguments)
                self.assertFalse(outside_output.exists())

    def test_loopback_upstream_remains_a_supported_local_test_target(self) -> None:
        with self.upstream_module.SynchronizedStreamingUpstream() as upstream:
            evidence = self.upstream_module.run_client_barrier(
                target_host=upstream.address.host,
                target_port=upstream.address.port,
                upstream=upstream,
                host_metadata=real_host_metadata(),
            )
        self.assertEqual(
            self.upstream_module.first_byte_evidence_errors(
                evidence, require_complete_proof=True
            ),
            [],
        )

    def _start_control_file_daemon(self, root: Path, timeout: float):
        errors = []

        def serve():
            try:
                self.upstream_module.serve_with_control_files(
                    control_root=root,
                    ready_file=root / "ready.json",
                    paused_file=root / "paused.json",
                    release_file=root / "release",
                    server_evidence_file=root / "server.json",
                    timeout=timeout,
                )
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return thread, errors

    def _wait_for_control_file(self, path: Path, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while not path.exists():
            if time.monotonic() >= deadline:
                self.fail(f"control file was not published: {path.name}")
            time.sleep(0.01)

    def test_delayed_request_gets_a_complete_pause_release_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="synchronized-upstream-budget-") as name:
            root = Path(name)
            timeout = 4.0
            started = time.monotonic()
            thread, errors = self._start_control_file_daemon(root, timeout)
            client = None
            try:
                self._wait_for_control_file(root / "ready.json")
                address = json.loads((root / "ready.json").read_text())
                time.sleep(timeout * 0.6)
                client = http.client.HTTPConnection(
                    address["upstream_host"], address["upstream_port"], timeout=timeout
                )
                client.request("GET", "/")
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertTrue(response.chunked)
                self.assertEqual(response.read(17), b"first-byte-prefix")
                self._wait_for_control_file(root / "paused.json")
                paused = json.loads((root / "paused.json").read_text())
                self.assertIs(paused["upstream_eos_sent"], False)
                time.sleep(timeout * 0.6)
                self.assertGreater(time.monotonic() - started, timeout)
                self.assertTrue(thread.is_alive())
                (root / "release").touch()
                self.assertEqual(response.read(), b"no-crs-response-body-marker")
                thread.join(timeout=timeout)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                evidence = json.loads((root / "server.json").read_text())
                self.assertIs(evidence["upstream_paused"], True)
                self.assertIs(evidence["upstream_eos_sent"], True)
            finally:
                (root / "release").touch(exist_ok=True)
                if client is not None:
                    client.close()
                thread.join(timeout=timeout + 1.0)

    def test_missing_release_still_times_out_and_closes_listener(self) -> None:
        with tempfile.TemporaryDirectory(prefix="synchronized-upstream-no-release-") as name:
            root = Path(name)
            timeout = 1.0
            thread, errors = self._start_control_file_daemon(root, timeout)
            client = None
            try:
                self._wait_for_control_file(root / "ready.json")
                address = json.loads((root / "ready.json").read_text())
                client = http.client.HTTPConnection(
                    address["upstream_host"], address["upstream_port"], timeout=timeout
                )
                client.request("GET", "/")
                response = client.getresponse()
                self.assertEqual(response.read(17), b"first-byte-prefix")
                self._wait_for_control_file(root / "paused.json")
                thread.join(timeout=timeout + 2.0)
                self.assertFalse(thread.is_alive())
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], self.upstream_module.StreamingProbeError)
                self.assertFalse((root / "server.json").exists())
                with self.assertRaises(OSError):
                    with socket.create_connection(
                        (address["upstream_host"], address["upstream_port"]), timeout=0.2
                    ):
                        pass
            finally:
                (root / "release").touch(exist_ok=True)
                if client is not None:
                    client.close()
                thread.join(timeout=timeout + 1.0)

    def test_repeated_paused_polls_do_not_extend_the_release_deadline(self) -> None:
        upstream = mock.Mock()
        upstream.eos_sent = False
        upstream.paused = True
        paths = mock.Mock()
        paths.paused_file = None
        paths.release_file.exists.return_value = False
        clock = [9.0]

        def advance(_duration):
            clock[0] += 1.0
            if clock[0] > 12.0:
                self.fail("paused polls repeatedly extended the release deadline")

        with mock.patch.object(self.upstream_module.time, "monotonic", side_effect=lambda: clock[0]):
            with mock.patch.object(self.upstream_module.time, "sleep", side_effect=advance):
                with self.assertRaisesRegex(
                    self.upstream_module.StreamingProbeError, "release-file"
                ):
                    self.upstream_module._wait_for_release_file(
                        upstream, paths, 10.0, release_timeout=2.0
                    )
        self.assertEqual(clock[0], 11.0)
        upstream.release.assert_not_called()

    def test_real_host_evidence_cannot_target_the_synthetic_upstream(self) -> None:
        upstream = mock.Mock()
        upstream.address.host = "127.0.0.1"
        upstream.address.port = 18443
        metadata = real_host_metadata()
        with mock.patch.object(self.upstream_module.socket, "create_connection") as connect:
            with self.assertRaisesRegex(ValueError, "distinct from the synthetic upstream"):
                self.upstream_module.run_client_barrier(
                    target_host="127.0.0.1",
                    target_port=18443,
                    upstream=upstream,
                    host_metadata=metadata,
                    evidence_origin="real_host",
                )
        connect.assert_not_called()

    def test_first_chunk_filler_is_sent_before_the_barrier(self) -> None:
        # Connectors hold a response up to 64 KiB, so an early first byte needs
        # a first chunk above that bound.
        module = self.upstream_module
        fill_bytes = 70000
        with tempfile.TemporaryDirectory(prefix="synchronized-upstream-fill-") as temporary_directory:
            root = Path(temporary_directory)
            ready, paused, release = (root / name for name in ("ready", "paused", "release"))
            errors: list[BaseException] = []

            def serve() -> None:
                try:
                    module.serve_with_control_files(
                        ready_file=ready,
                        paused_file=paused,
                        release_file=release,
                        control_root=root,
                        timeout=10.0,
                        first_chunk_fill_bytes=fill_bytes,
                    )
                except (OSError, ValueError, module.StreamingProbeError) as exc:
                    errors.append(exc)

            server = threading.Thread(target=serve, daemon=True)
            server.start()
            self._wait_until(ready.exists)
            port = json.loads(ready.read_text(encoding="utf-8"))["upstream_port"]
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
            self.addCleanup(connection.close)
            connection.request("GET", "/")
            response = connection.getresponse()
            expected = module.FIRST_CHUNK_PREFIX + b"x" * fill_bytes
            self.assertEqual(response.read(len(expected)), expected)
            self._wait_until(paused.exists)
            record = json.loads(paused.read_text(encoding="utf-8"))
            self.assertEqual(record["first_chunk_size"], len(expected))
            self.assertFalse(record["upstream_eos_sent"])
            release.touch()
            self.assertEqual(response.read(), b"no-crs-response-body-marker")
            server.join(10.0)
        self.assertFalse(server.is_alive())
        self.assertEqual(errors, [])

    def _wait_until(self, condition) -> None:
        deadline = time.monotonic() + 10.0
        while not condition():
            if time.monotonic() > deadline:
                self.fail("the synchronized upstream did not reach the expected state")
            time.sleep(0.01)

    def test_first_chunk_filler_is_bounded(self) -> None:
        module = self.upstream_module
        parse = module._parse_first_chunk_fill_bytes
        self.assertEqual(parse("0"), 0)
        self.assertEqual(
            parse(str(module.MAXIMUM_FIRST_CHUNK_FILL_BYTES)),
            module.MAXIMUM_FIRST_CHUNK_FILL_BYTES,
        )
        for value in ("-1", str(module.MAXIMUM_FIRST_CHUNK_FILL_BYTES + 1), "64k", ""):
            with self.subTest(value=value):
                with self.assertRaises(module.argparse.ArgumentTypeError):
                    parse(value)


if __name__ == "__main__":
    unittest.main()
