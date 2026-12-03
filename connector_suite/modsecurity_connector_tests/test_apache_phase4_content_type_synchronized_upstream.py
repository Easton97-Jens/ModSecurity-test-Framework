#!/usr/bin/env python3
"""Test the Parent-owned Apache Phase-4 synchronized-upstream wrapper."""
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool, load_source

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest


ROOT = connector_root()
TARGET = source_path('ci/runtime/lifecycle/apache_phase4_content_type_synchronized_upstream.py', root=ROOT)

class ApachePhase4ContentTypeSynchronizedUpstreamTest(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = tempfile.TemporaryDirectory()
        temporary_root = Path(self._temporary_directory.name)
        self._control_root = temporary_root / "controls"
        self._control_root.mkdir()
        self._module = load_source(TARGET)
        self.assertIsNotNone(self._module.__spec__)
        self.assertIsNotNone(self._module.__spec__.loader)

    def tearDown(self) -> None:
        self._temporary_directory.cleanup()

    def control_args(self, **overrides: object) -> argparse.Namespace:
        values: dict[str, object] = {
            "control_root": str(self._control_root),
            "ready_file": str(self._control_root / "ready.json"),
            "release_file": str(self._control_root / "release.json"),
            "paused_file": str(self._control_root / "paused.json"),
            "server_evidence_file": str(self._control_root / "evidence.json"),
        }
        values.update(overrides)
        return argparse.Namespace(**values)

    def test_control_paths_accept_distinct_files_beneath_existing_root(self) -> None:
        control_root, ready, release, paused, evidence = self._module.resolve_control_paths(
            self.control_args()
        )

        self.assertEqual(control_root, self._control_root.resolve())
        self.assertEqual(ready, self._control_root / "ready.json")
        self.assertEqual(release, self._control_root / "release.json")
        self.assertEqual(paused, self._control_root / "paused.json")
        self.assertEqual(evidence, self._control_root / "evidence.json")

    def cli_arguments(self, marker: str | None) -> list[str]:
        args = [sys.executable, "-P", str(TARGET), "--serve",
                "--control-root", str(self._control_root),
                "--ready-file", str(self._control_root / "ready.json"),
                "--paused-file", str(self._control_root / "paused.json"),
                "--release-file", str(self._control_root / "release.json"),
                "--server-evidence-file", str(self._control_root / "evidence.json"),
                "--content-type", "application/vnd.apache-phase4+json", "--timeout", "5"]
        if marker is not None:
            args.extend(("--body-marker", marker))
        return args

    def test_cli_preserves_marker_mime_pause_and_original_wire(self) -> None:
        for marker in (None, "no-crs-response-body-marker", "no-crs-phase4-exec-sentinel"):
            with self.subTest(marker=marker):
                for path in self._control_root.iterdir():
                    path.unlink()
                process = subprocess.Popen(self.cli_arguments(marker), stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True)
                try:
                    ready = self._control_root / "ready.json"
                    deadline = time.monotonic() + 5
                    while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(.01)
                    self.assertTrue(ready.exists(), process.communicate(timeout=1) if process.poll() is not None else "ready timeout")
                    address = json.loads(ready.read_text())
                    with socket.create_connection((address["upstream_host"], address["upstream_port"]), timeout=5) as client:
                        client.sendall(b"GET /mime-control HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        wire = b""
                        first = b"first-byte-prefix"
                        while self._module.FRAMEWORK_HELPER.SynchronizedStreamingUpstream._chunk(first) not in wire:
                            chunk = client.recv(4096)
                            self.assertTrue(chunk)
                            wire += chunk
                        paused = self._control_root / "paused.json"
                        while not paused.exists() and time.monotonic() < deadline:
                            time.sleep(.01)
                        pause_record = json.loads(paused.read_text())
                        self.assertTrue(pause_record["upstream_paused"])
                        self.assertFalse(pause_record["upstream_eos_sent"])
                        self.assertNotIn((marker or "no-crs-response-body-marker").encode(), wire)
                        self.assertFalse(wire.endswith(b"0\r\n\r\n"))
                        (self._control_root / "release.json").write_text("release\n")
                        while chunk := client.recv(4096):
                            wire += chunk
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 0, stdout + stderr)
                    expected_marker = (marker or "no-crs-response-body-marker").encode()
                    expected_body = (self._module.FRAMEWORK_HELPER.SynchronizedStreamingUpstream._chunk(first)
                                     + self._module.FRAMEWORK_HELPER.SynchronizedStreamingUpstream._chunk(expected_marker)
                                     + b"0\r\n\r\n")
                    headers, body = wire.split(b"\r\n\r\n", 1)
                    self.assertIn(b"Content-Type: application/vnd.apache-phase4+json\r\n", headers + b"\r\n")
                    self.assertEqual(body, expected_body)
                    evidence = json.loads((self._control_root / "evidence.json").read_text())
                    self.assertTrue(evidence["upstream_paused"])
                    self.assertTrue(evidence["upstream_eos_sent"])
                    self.assertFalse(evidence["body_payload_persisted"])
                    with socket.socket() as probe:
                        probe.settimeout(.2)
                        self.assertNotEqual(probe.connect_ex((address["upstream_host"], address["upstream_port"])), 0)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.communicate(timeout=5)

    def test_cli_rejects_unregistered_marker_before_publishing_listener(self) -> None:
        completed = subprocess.run(self.cli_arguments("unregistered-body"), capture_output=True,
                                   text=True, timeout=5, check=False)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("invalid choice", completed.stderr)
        self.assertEqual(list(self._control_root.iterdir()), [])

    def test_control_paths_reject_a_file_outside_the_control_root(self) -> None:
        outside = Path(self._temporary_directory.name) / "outside-release.json"
        args = self.control_args(release_file=str(outside))

        with self.assertRaisesRegex(
            ValueError, "release file must resolve beneath control root"
        ):
            self._module.resolve_control_paths(args)

    def test_control_writer_rejects_an_outside_root_path_before_creation(self) -> None:
        outside = Path(self._temporary_directory.name) / "outside" / "control.json"

        with self.assertRaisesRegex(
            ValueError, "control file must resolve beneath control root"
        ):
            self._module.write_control_json(
                outside, {"schema_version": 1}, control_root=self._control_root
            )

        self.assertFalse(outside.parent.exists())

    def test_control_paths_reject_an_existing_symlink_escape(self) -> None:
        outside = Path(self._temporary_directory.name) / "outside"
        outside.mkdir()
        escape = self._control_root / "escape"
        escape.symlink_to(outside, target_is_directory=True)
        args = self.control_args(ready_file=str(escape / "ready.json"))

        with self.assertRaisesRegex(
            ValueError, "ready file must resolve beneath control root"
        ):
            self._module.resolve_control_paths(args)

    def test_missing_listener_is_recorded_as_a_server_failure(self) -> None:
        upstream = object.__new__(
            self._module.ContentTypedSynchronizedStreamingUpstream
        )
        upstream._listener = None
        upstream._connection = None
        upstream._closed = threading.Event()
        upstream._error = None

        upstream._serve_once()

        self.assertIsInstance(upstream._error, RuntimeError)
        self.assertTrue(upstream._closed.is_set())

    def test_interrupt_propagates_after_listener_cleanup(self) -> None:
        class InterruptingListener:
            def __init__(self) -> None:
                self.closed = False

            def accept(self) -> None:
                raise KeyboardInterrupt

            def close(self) -> None:
                self.closed = True

        listener = InterruptingListener()
        upstream = object.__new__(
            self._module.ContentTypedSynchronizedStreamingUpstream
        )
        upstream._listener = listener
        upstream._connection = None
        upstream._closed = threading.Event()
        upstream._error = None

        with self.assertRaises(KeyboardInterrupt):
            upstream._serve_once()

        self.assertIsNone(upstream._error)
        self.assertTrue(listener.closed)
        self.assertTrue(upstream._closed.is_set())



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
