from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

PATH = Path(__file__).resolve().parents[1] / "adapters/apache/harness/apache_engine_limit_proof.py"
SPEC = importlib.util.spec_from_file_location("apache_engine_limit_proof", PATH)
PROOF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROOF)


class ApacheEngineLimitProofTests(unittest.TestCase):
    def arguments(self, mode="partial"):
        uri = PROOF.URI[mode]
        action = "ProcessPartial" if mode == "partial" else "Reject"
        mime = "text/plain" if mode == "partial" else "text/html"
        size = 17 if mode == "partial" else 36 if mode == "reject" else 8 if mode == "at" else 7
        messages = [f"Appending response body: {size} bytes. Limit set to: 8"]
        if mode == "partial":
            messages += ["Response body limit is marked to process partial"]
        if mode == "reject":
            messages += ["Response body limit is marked to reject the request"]
        messages += ["Starting phase RESPONSE_BODY. (SecRules 4)"]
        if mode == "partial":
            messages += ['(Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.',
                         'Target value: "first-by" (Variable: RESPONSE_BODY)', 'Rule returned 0.']
        status = 403 if mode == "reject" else 200
        event = {"event": "body_limit", "uri": uri, "body_limit_outcome": "reject", "actual_action": "deny",
                 "http_status": 403, "response_committed": False, "eos_seen": True}
        return dict(uri=uri, rules=f"SecRuleEngine On\nSecResponseBodyAccess On\nSecResponseBodyLimit 8\nSecResponseBodyLimitAction {action}\nSecResponseBodyMimeType {mime}\n".encode(),
                    debug="\n".join(f"[engine-tx] [{uri}] [9] {message}" for message in messages).encode(),
                    headers=f"HTTP/1.1 {status} OK\r\nContent-Type: {mime}\r\n\r\n".encode(),
                    body=PROOF.PARTIAL_BODY if mode == "partial" else PROOF.REJECT_BODY if mode == "reject" else b"01234567" if mode == "at" else b"0123456",
                    events=json.dumps(event).encode() if mode == "reject" else b"", client_exit=0, status=status)

    def test_partial_requires_real_prefix_and_normal_full_client_completion(self):
        args = self.arguments()
        self.assertEqual(PROOF.verify("partial", **args)["engine_inspected_prefix_bytes"], 8)
        mutations = [("debug", b""), ("body", PROOF.PARTIAL_PREFIX), ("client_exit", 18),
                     ("debug", args["debug"].replace(b'"first-by"', b'"first-byte-prefix"')),
                     ("debug", args["debug"].replace(b"Rule returned 0.", b"Rule returned 1.")),
                     ("debug", args["debug"].replace(b"engine-tx", b"other", 1)),
                     ("debug", args["debug"] + b'\n[engine-tx] [' + args["uri"].encode() + b'] [4] Content-Type is not marked to be inspected'),
                     ("events", b'{"actual_action":"deny"}'),
                     ("debug", args["debug"] + b'\n[engine-tx] [' + args["uri"].encode() + b'] [4] (Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.\n[engine-tx] [' + args["uri"].encode() + b'] [9] Target value: "first-byte-prefixno-crs-response-body-marker" (Variable: RESPONSE_BODY)\n[engine-tx] [' + args["uri"].encode() + b'] [4] Rule returned 1.'),
                     ("rules", args["rules"].replace(b"Limit 8", b"Limit 9"))]
        for field, value in mutations:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                PROOF.verify("partial", **dict(args, **{field: value}))

    def test_reject_requires_native_event_and_no_original_entity(self):
        args = self.arguments("reject")
        self.assertIsNone(PROOF.verify("reject", **args)["engine_inspected_prefix_bytes"])
        for field, value in (("events", b""), ("body", b"body-exceeds-eight-byte-phase4-limit"),
                             ("body", b"body-exceeds-eight-byte"),
                             ("body", PROOF.REJECT_BODY + b"body-exceeds-eight-byte"),
                             ("events", args["events"] + b'\n' + args["events"]),
                             ("events", args["events"] + b'\n' + args["events"].replace(b'"response_committed": false', b'"response_committed": true')),
                             ("events", args["events"].replace(b'"response_committed": false', b'"response_committed": true')),
                             ("status", 500)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                PROOF.verify("reject", **dict(args, **{field: value}))

    def test_under_and_at_limit_have_complete_entities_and_no_rejection(self):
        for mode, count in (("under", 7), ("at", 8)):
            args = self.arguments(mode)
            self.assertEqual(PROOF.verify(mode, **args)["engine_inspected_prefix_bytes"], count)
            with self.assertRaises(ValueError):
                PROOF.verify(mode, **dict(args, body=args["body"][:-1]))
            with self.assertRaises(ValueError):
                PROOF.verify(mode, **dict(args, events=b'{"event":"body_limit"}'))

    def test_partial_timing_requires_prefix_before_release_and_paused_upstream(self):
        paused = json.dumps({"upstream_paused": True, "upstream_eos_sent": False}).encode()
        PROOF.verify_timing(PROOF.PARTIAL_PREFIX, paused, 1, 2)
        for prefix, state, first, release in ((b"wrong", paused, 1, 2), (b"first-byte-prefix", paused, 1, 2),
                                            (PROOF.PARTIAL_PREFIX, paused, 2, 2),
                                            (PROOF.PARTIAL_PREFIX, paused.replace(b"false", b"true"), 1, 2)):
            with self.assertRaises(ValueError):
                PROOF.verify_timing(prefix, state, first, release)

    def test_reject_requires_boolean_native_state_and_object_records(self):
        args = self.arguments("reject")
        for field, old, new in (("event", b'"response_committed": false', b'"response_committed": 0'),
                                ("event", b'"eos_seen": true', b'"eos_seen": 1'),
                                ("event", b'"http_status": 403', b'"http_status": "403"')):
            changed_args = dict(args, events=args["events"].replace(old, new))
            with self.subTest(field=field, new=new), self.assertRaises(ValueError):
                PROOF.verify("reject", **changed_args)
        with self.assertRaises(ValueError):
            PROOF.verify("reject", **dict(args, events=b'[]'))

    def test_native_debug_counts_remain_ascii_decimal(self):
        args = self.arguments("at")
        for old, new in (("[9]", "[٩]"), ("8 bytes", "٨ bytes")):
            changed_args = dict(args, debug=args["debug"].decode().replace(old, new).encode())
            with self.subTest(new=new), self.assertRaises(ValueError):
                PROOF.verify("at", **changed_args)

    def test_writer_creates_private_proof_inside_case_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            logs = root / "logs"
            logs.mkdir()
            output = logs / "engine-limit-proof.json"
            result = PROOF.verify("at", **self.arguments("at"))
            PROOF.write_proof(root, output, result)
            self.assertEqual(json.loads(output.read_text()), result)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                PROOF.write_proof(root, output, {"replaced": True})
            self.assertEqual(json.loads(output.read_text()), result)

    def test_writer_rejects_escape_relative_and_unexpected_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            root = parent / "case"
            root.mkdir()
            for output in (parent / "engine-limit-proof.json", Path("engine-limit-proof.json"),
                           root / ".." / "engine-limit-proof.json", root / "other.json"):
                with self.subTest(output=output), self.assertRaises(ValueError):
                    PROOF.write_proof(root, output, {"status": "PASS"})
            self.assertEqual(list(root.iterdir()), [])

    def test_writer_rejects_output_and_parent_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            root = parent / "case"
            root.mkdir()
            outside = parent / "outside"
            outside.mkdir()
            sentinel = outside / "sentinel"
            sentinel.write_bytes(b"unchanged")
            output = root / "engine-limit-proof.json"
            output.symlink_to(sentinel)
            with self.assertRaises(ValueError):
                PROOF.write_proof(root, output, {"status": "PASS"})
            output.unlink()
            link = root / "logs"
            link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                PROOF.write_proof(root, link / "engine-limit-proof.json", {"status": "PASS"})
            self.assertEqual(sentinel.read_bytes(), b"unchanged")
            self.assertFalse((outside / "engine-limit-proof.json").exists())

    def test_writer_rejects_parent_replaced_after_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            root = parent / "case"
            root.mkdir()
            logs = root / "logs"
            logs.mkdir()
            outside = parent / "outside"
            outside.mkdir()
            original = PROOF.case_path

            def replace_directory(case_root, output):
                admitted = original(case_root, output)
                logs.rename(root / "original-logs")
                logs.symlink_to(outside, target_is_directory=True)
                return admitted

            with mock.patch.object(PROOF, "case_path", side_effect=replace_directory), self.assertRaises(OSError):
                PROOF.write_proof(root, logs / "engine-limit-proof.json", {"status": "PASS"})
            self.assertEqual(list(outside.iterdir()), [])
            self.assertEqual(list((root / "original-logs").iterdir()), [])

    def test_writer_rejects_root_ancestor_replaced_after_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            cases = parent / "cases"
            root = cases / "case"
            root.mkdir(parents=True)
            outside = parent / "outside"
            (outside / "case").mkdir(parents=True)
            original = PROOF.case_path

            def replace_ancestor(case_root, output):
                admitted = original(case_root, output)
                cases.rename(parent / "original-cases")
                cases.symlink_to(outside, target_is_directory=True)
                return admitted

            with mock.patch.object(PROOF, "case_path", side_effect=replace_ancestor), self.assertRaises(OSError):
                PROOF.write_proof(root, root / "engine-limit-proof.json", {"status": "PASS"})
            self.assertEqual(list((outside / "case").iterdir()), [])
            self.assertEqual(list((parent / "original-cases" / "case").iterdir()), [])

    def cli_arguments(self, root, output):
        args = self.arguments("at")
        argv = [str(PATH), "--mode", "at", "--uri", args["uri"], "--root", str(root),
                "--client-exit", "0", "--status", "200"]
        for name in ("rules", "debug", "headers", "body", "events"):
            path = root / name
            path.write_bytes(args[name])
            argv.extend(("--" + name, str(path)))
        return argv + ["--output", str(output)]

    def test_cli_accepts_portable_temp_anchor_and_rejects_noncanonical_root(self):
        with tempfile.TemporaryDirectory() as directory:
            external = Path(directory).resolve()
            anchor = external
            root = anchor / "case"
            root.mkdir(parents=True)
            output = root / "engine-limit-proof.json"
            argv = self.cli_arguments(root, output)
            env = {PROOF.AUTHORITY_ENV: str(root), "VERIFIED_RUN_ROOT": str(anchor)}
            with mock.patch.dict(PROOF.os.environ, env, clear=True):
                with mock.patch("sys.argv", argv):
                    PROOF.main()
                self.assertEqual(json.loads(output.read_text())["status_result"], "PASS")
                output.unlink()
                argv[argv.index("--root") + 1] = str(root / ".." / root.name)
                with mock.patch("sys.argv", argv), mock.patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit) as exit_context:
                    PROOF.main()
                self.assertEqual(exit_context.exception.code, 1)
                self.assertFalse(output.exists())

    def test_cli_rejects_missing_broad_and_forged_authorities_before_io(self):
        with tempfile.TemporaryDirectory() as directory:
            external = Path(directory).resolve()
            anchor = external / "project"
            root = anchor / "case"
            root.mkdir(parents=True)
            output = root / "engine-limit-proof.json"
            argv = self.cli_arguments(root, output)
            cases = (
                ({"VERIFIED_RUN_ROOT": str(anchor)}, str(root), str(output)),
                ({PROOF.AUTHORITY_ENV: str(root)}, str(root), str(output)),
                ({PROOF.AUTHORITY_ENV: str(root), "VERIFIED_RUN_ROOT": str(anchor)}, "/", "/etc/engine-limit-proof.json"),
                ({PROOF.AUTHORITY_ENV: "/", "VERIFIED_RUN_ROOT": str(anchor)}, "/", "/etc/engine-limit-proof.json"),
                ({PROOF.AUTHORITY_ENV: "/etc", "VERIFIED_RUN_ROOT": "/"}, "/etc", "/etc/engine-limit-proof.json"),
                ({PROOF.AUTHORITY_ENV: str(root), "VERIFIED_RUN_ROOT": "/"}, str(root), str(output)),
                ({PROOF.AUTHORITY_ENV: str(anchor), "VERIFIED_RUN_ROOT": str(anchor)}, str(anchor), str(output)),
            )
            for env, selected, target in cases:
                command = list(argv)
                command[command.index("--root") + 1] = selected
                command[command.index("--output") + 1] = target
                with self.subTest(env=env, selected=selected):
                    with mock.patch.dict(PROOF.os.environ, env, clear=True), mock.patch("sys.argv", command):
                        with mock.patch("sys.stderr", new=io.StringIO()), mock.patch.object(PROOF.os, "open") as sink:
                            with self.assertRaises(SystemExit) as exit_context:
                                PROOF.main()
                        self.assertEqual(exit_context.exception.code, 1)
                        sink.assert_not_called()
            self.assertFalse(output.exists())

    def test_cli_rejects_etc_output_with_valid_launcher_root_and_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            external = Path(directory).resolve()
            anchor = external / "project"
            root = anchor / "case"
            root.mkdir(parents=True)
            argv = self.cli_arguments(root, Path("/etc/engine-limit-proof.json"))
            env = {PROOF.AUTHORITY_ENV: str(root), "VERIFIED_RUN_ROOT": str(anchor)}
            with mock.patch.dict(PROOF.os.environ, env, clear=True):
                with mock.patch("sys.argv", argv), mock.patch("sys.stderr", new=io.StringIO()):
                    with mock.patch.object(PROOF.os, "open") as sink, self.assertRaises(SystemExit) as exit_context:
                        PROOF.main()
                    self.assertEqual(exit_context.exception.code, 1)
                    sink.assert_not_called()


if __name__ == "__main__":
    unittest.main()
