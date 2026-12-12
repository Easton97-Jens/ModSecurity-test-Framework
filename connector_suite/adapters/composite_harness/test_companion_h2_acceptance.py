"""Reader controls using recorded metadata with synthetic body-digest inputs."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from connector_suite.adapters.composite_harness import (
    companion_h2_acceptance as harness,
)


class CompanionReaderTests(unittest.TestCase):
    def test_selection_admits_only_supported_extra_case_for_traefik(self):
        for adapter in harness.PROFILES:
            harness.validate_selection(adapter, "phase4_off")
            harness.validate_selection(adapter, "allow")
        harness.validate_selection("envoy_ext_authz_h2", "phase2_allow")
        for adapter, case in (
            ("traefik_forwardauth_h2", "phase2_allow"),
            ("traefik_forwardauth_h2", "unknown"),
            ("unknown", "phase4_off"),
        ):
            with self.subTest(adapter=adapter, case=case), self.assertRaises(ValueError):
                harness.validate_selection(adapter, case)

    def test_traefik_off_execution_stays_closed_without_runtime_mode_evidence(self):
        with self.assertRaisesRegex(ValueError, "independent parsed-runtime mode evidence"):
            harness.validate_selection("traefik_forwardauth_h2", "phase4_off", execution=True)
        harness.validate_selection("envoy_ext_authz_h2", "phase4_off", execution=True)
        harness.validate_selection("traefik_forwardauth_h2", "allow", execution=True)

    def test_traefik_off_cli_rejects_before_executable_or_host_admission(self):
        selected = mock.Mock(adapter="traefik_forwardauth_h2", case="phase4_off")
        with (
            mock.patch.object(harness.argparse.ArgumentParser, "parse_args", return_value=selected),
            mock.patch.object(harness, "validate_executable") as admission,
            self.assertRaisesRegex(ValueError, "independent parsed-runtime mode evidence"),
        ):
            harness.parse_arguments()
        admission.assert_not_called()

    def synthetic_traefik_off(self):
        """Model Off reader inputs; these are not an observed host acceptance."""
        proof = self.metadata_with_synthetic_digests("allow")
        adapter, case = "traefik_forwardauth_h2", "phase4_off"
        proof.update(adapter=adapter, case=case)
        wire = proof["wire"]
        for request in wire["requests"]:
            role = request["path"].rsplit("/", 1)[1]
            request.update(path=f"/{case}/{role}", transaction_id=f"{adapter}-{case}-{role}")
            binding = hashlib.sha256(("GET\x00" + request["path"]).encode()).hexdigest()
            for row in proof["records"]:
                if row["decision_id"] == proof["mapping"][role]:
                    row.update(connector="traefik", request_path="traefik.forwardAuth",
                               response_path="traefik.native_uds",
                               transport="traefik_forwardauth_private_uds", request_sha256=binding)
        proof["access"] = [
            {"RequestPath": request["path"], "RequestProtocol": "HTTP/2.0",
             "request_X-Acceptance-Id": request["transaction_id"], "RequestMethod": "GET",
             "ClientAddr": "127.0.0.1:12345", "RequestCount": request["stream_id"],
             "DownstreamStatus": 200}
            for request in wire["requests"]
        ]
        for row in proof["upstream"]:
            role = row["transaction_id"].rsplit("-", 1)[1]
            row["transaction_id"] = f"{adapter}-{case}-{role}"
        wire["body_bytes"]["3"] = 33
        wire["body_sha256"]["3"] = hashlib.sha256(b"first\nno-crs-response-body-marker").hexdigest()
        first = next(row for row in wire["frames"] if row.get("type") == 0 and row.get("stream_id") == 3)
        wire["frames"].append({"type": "first_byte_before_eos", "peer_held": True,
                               "target_eos_held": True, "monotonic_ns": first["monotonic_ns"] + 1})
        return proof

    def test_synthetic_traefik_off_enforces_entity_digests_and_no_late_action(self):
        original = self.synthetic_traefik_off()
        self.assertEqual(harness.validate_case(**original)["status"], "PASS")
        for stream in ("1", "3", "5"):
            proof = copy.deepcopy(original)
            proof["wire"]["body_sha256"][stream] = "0" * 64
            with self.subTest(stream=stream), self.assertRaisesRegex(ValueError, "entity digest mismatch"):
                harness.validate_case(**proof)
        for phase in ("host_action", "host_action_request"):
            proof = copy.deepcopy(original)
            row = copy.deepcopy(next(row for row in proof["records"] if row["phase"] == "P4"))
            row.update(phase=phase, decision_id=proof["mapping"]["target"])
            proof["records"].append(row)
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "late host action"):
                harness.validate_case(**proof)

    def test_synthetic_traefik_off_rejects_truncation_and_missing_eos(self):
        for mutation in (
            lambda proof: proof["wire"]["body_bytes"].update({"3": 6}),
            lambda proof: proof["wire"]["terminal"]["3"].update(flags=0),
            lambda proof: proof["wire"].pop("body_sha256"),
        ):
            proof = self.synthetic_traefik_off()
            mutation(proof)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                harness.validate_case(**proof)

    def test_executable_admission_rejects_path_search_and_nonexecutables(self):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "host"
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o700)
            harness.validate_executable(executable)
            for invalid in (
                Path("host"),
                executable.parent,
                executable.parent / "missing",
            ):
                with self.subTest(path=str(invalid)), self.assertRaises(ValueError):
                    harness.validate_executable(invalid)
            executable.chmod(0o600)
            with self.assertRaises(ValueError):
                harness.validate_executable(executable)

    def test_post_cleanup_source_or_artifact_change_cannot_publish_pass(self):
        for failing_check in ("validate_sources", "admit_build"):
            with (
                self.subTest(check=failing_check),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                report = {
                    "status": "VALIDATED",
                    "cleanup": "PASS",
                    "uds_cleanup": "PASS",
                    "results": [{"status": "PASS"}],
                }
                with (
                    mock.patch.object(harness, "validate_sources"),
                    mock.patch.object(harness, "admit_build"),
                ):
                    with mock.patch.object(
                        harness,
                        failing_check,
                        side_effect=ValueError("changed after cleanup"),
                    ):
                        harness.finalize_report(None, root, report)
                saved = json.loads((root / "report.json").read_text())
                self.assertEqual(saved["status"], "FAIL")
                self.assertEqual(saved["results"], [])

    def test_final_report_replaces_cleanup_intermediate_atomically(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = {
                "status": "VALIDATED",
                "cleanup": "PASS",
                "uds_cleanup": "PASS",
                "results": [{"status": "PASS"}],
            }
            harness.native.write_json(root / "report.json", report)
            with (
                mock.patch.object(harness, "validate_sources"),
                mock.patch.object(harness, "admit_build"),
            ):
                harness.finalize_report(None, root, report)
            self.assertEqual(
                json.loads((root / "report.json").read_text())["status"], "PASS"
            )
            self.assertFalse((root / "final-report.pending.json").exists())

    def test_foreign_linked_or_changed_final_report_is_not_replaced(self):
        for kind in ("foreign", "symlink", "hardlink", "changed"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                report = {
                    "status": "VALIDATED",
                    "cleanup": "PASS",
                    "uds_cleanup": "PASS",
                    "results": [{"status": "PASS"}],
                }
                destination = root / "report.json"
                other = root / "other.json"
                harness.native.write_json(other, report)
                if kind == "symlink":
                    destination.symlink_to(other)
                elif kind == "hardlink":
                    destination.hardlink_to(other)
                else:
                    harness.native.write_json(
                        destination, {"foreign": True} if kind == "foreign" else report
                    )
                original = destination.read_bytes()
                write = harness.native.write_json

                def write_and_change(path, value):
                    write(path, value)
                    if kind == "changed":
                        destination.unlink()
                        destination.write_text('{"changed": true}')

                with (
                    mock.patch.object(harness, "validate_sources"),
                    mock.patch.object(harness, "admit_build"),
                    mock.patch.object(
                        harness.native, "write_json", side_effect=write_and_change
                    ),
                ):
                    harness.finalize_report(None, root, report)
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report["results"], [])
                self.assertEqual(
                    destination.read_bytes(),
                    b'{"changed": true}' if kind == "changed" else original,
                )
                self.assertFalse((root / "final-report.pending.json").exists())

    def test_cleanup_failure_discards_validated_results(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = {
                "status": "FAIL",
                "cleanup": "FAIL",
                "results": [{"status": "PASS"}],
            }
            with mock.patch.object(harness, "admit_build") as admission:
                harness.finalize_report(None, Path(temporary), report)
            admission.assert_not_called()
            self.assertEqual(report["results"], [])

    def metadata_with_synthetic_digests(self, name):
        """Preserve archived observations; model the current producer digest fields."""
        proof = json.loads(
            (Path(__file__).with_name("fixtures") / f"h2-{name}-metadata.json").read_text()
        )
        # These known upstream entities are test inputs, not recovered wire data.
        bodies = {"1": b"first\nend\n", "5": b"first\nend\n"}
        if proof["case"] == "allow":
            bodies["3"] = b"first\nend\n"
        elif proof["case"] == "phase4_strict":
            bodies["3"] = b"first\nno-crs-response-body-marker"
        else:
            self.assertEqual(proof["case"], "client_cancel")
            bodies["3"] = b"first\n"
        self.assertEqual(
            {stream: len(body) for stream, body in bodies.items()},
            proof["wire"]["body_bytes"],
        )
        self.assertNotIn("body_sha256", proof["wire"])
        proof["wire"]["body_sha256"] = {
            stream: hashlib.sha256(body).hexdigest() for stream, body in bodies.items()
        }
        return proof

    def setUp(self):
        self.proof = self.metadata_with_synthetic_digests("allow")

    def validate(self):
        return harness.validate_case(**self.proof)

    def test_recorded_allow_metadata_with_synthetic_digests(self):
        self.assertEqual(self.validate()["status"], "PASS")

    def test_archived_metadata_without_client_digests_is_rejected(self):
        archived = json.loads(
            (Path(__file__).with_name("fixtures") / "h2-allow-metadata.json").read_text()
        )
        with self.assertRaisesRegex(ValueError, "entity digest mismatch"):
            harness.validate_case(**archived)

    def test_missing_traffic_fails(self):
        self.proof["wire"]["requests"] = []
        with self.assertRaises(ValueError):
            self.validate()

    def test_synthetic_digest_metadata_binding_corruptions_fail(self):
        original = copy.deepcopy(self.proof)
        corruptions = (
            lambda proof: proof["access"].clear(),
            lambda proof: proof["records"].clear(),
            lambda proof: proof["upstream"].clear(),
            lambda proof: proof["wire"].update(alpn="http/1.1"),
            lambda proof: proof["wire"].update(tls_verified=False),
            lambda proof: proof["mapping"].update(target=proof["mapping"]["peer"]),
            lambda proof: proof["mapping"].update(
                target=proof["mapping"]["peer"], peer=proof["mapping"]["target"]
            ),
            lambda proof: proof["access"][0].update(
                stream_id=proof["access"][1]["stream_id"]
            ),
            lambda proof: proof["access"][0].update(connection_id=999),
            lambda proof: proof["access"][0].update(request_id="crossed"),
            lambda proof: proof["access"].append(copy.deepcopy(proof["access"][0])),
            lambda proof: proof["records"][0].update(request_path="native.ext_proc"),
            lambda proof: proof["records"][0].update(connector="traefik"),
            lambda proof: proof["records"].append(copy.deepcopy(proof["records"][0])),
            lambda proof: proof["wire"]["requests"][0].update(body_bytes=1),
            lambda proof: proof["wire"]["requests"][0].update(method="POST"),
            lambda proof: proof["wire"]["body_bytes"].update({"1": 0}),
            lambda proof: proof["wire"].pop("body_sha256"),
            lambda proof: proof["wire"]["body_sha256"].update({"1": "0" * 64}),
            lambda proof: proof["wire"]["body_sha256"].update({"3": "0" * 64}),
            lambda proof: proof["wire"]["body_sha256"].update({"5": "0" * 64}),
            lambda proof: proof["wire"]["frames"].clear(),
            lambda proof: proof["upstream"].append(
                {"event": "fixture_error", "transaction_id": "writer"}
            ),
        )
        for mutation in corruptions:
            with self.subTest(control=corruptions.index(mutation)):
                self.proof = copy.deepcopy(original)
                mutation(self.proof)
                with self.assertRaises(ValueError):
                    self.validate()

    def test_failed_cleanup_is_rejected(self):
        terminal = next(
            row for row in self.proof["records"] if row["phase"] == "terminal"
        )
        terminal["cleanup_outcome"] = "failed"
        with self.assertRaises(ValueError):
            self.validate()

    def test_phase2_entity_and_common_rule_required(self):
        with self.assertRaises(ValueError):
            harness.validate_rule("phase2", [], [], {"target": "server-owned"})

    def test_held_case_requires_real_first_data_and_cleanup_barriers(self):
        with self.assertRaises(ValueError):
            harness.validate_terminal(
                "phase4_safe",
                self.proof["wire"],
                self.proof["records"],
                self.proof["mapping"],
            )

    def test_unattributed_cancel_cannot_substitute_ordinary_eos(self):
        with self.assertRaises(ValueError):
            harness.validate_terminal(
                "client_cancel",
                self.proof["wire"],
                self.proof["records"],
                self.proof["mapping"],
            )

    def test_synthetic_strict_digests_and_recorded_corruption_controls(self):
        self.proof = self.metadata_with_synthetic_digests("strict")
        self.assertEqual(self.validate()["status"], "PASS")
        original = copy.deepcopy(self.proof)
        corruptions = (
            lambda proof: proof["wire"]["terminal"]["3"].update(reset_code=8),
            lambda proof: proof["wire"]["body_bytes"].update({"3": 0}),
            lambda proof: proof["wire"].update(
                frames=[
                    row
                    for row in proof["wire"]["frames"]
                    if row.get("type") != "first_byte_before_eos"
                ]
            ),
            lambda proof: proof["wire"].update(
                frames=[row for row in proof["wire"]["frames"] if row.get("type") != 0]
            ),
            lambda proof: proof["records"].append(
                copy.deepcopy(
                    next(row for row in proof["records"] if row.get("phase") == "P4")
                )
            ),
            lambda proof: proof["common"][0].update(transaction_id="crossed"),
            lambda proof: proof["common"][0].update(integration_mode="ext_authz"),
        )
        for number, mutation in enumerate(corruptions):
            with self.subTest(control=number):
                self.proof = copy.deepcopy(original)
                mutation(self.proof)
                with self.assertRaises(ValueError):
                    self.validate()

    def test_synthetic_cancel_digests_require_typed_transport_cleanup(self):
        self.proof = self.metadata_with_synthetic_digests("cancel")
        self.assertEqual(self.validate()["status"], "PASS")
        target = self.proof["mapping"]["target"]
        terminal = next(
            row
            for row in self.proof["records"]
            if row.get("phase") == "terminal" and row.get("decision_id") == target
        )
        terminal["reason"] = "response_end_of_stream"
        with self.assertRaises(ValueError):
            self.validate()

    def test_synthetic_digests_retain_eos_and_reset_rejection(self):
        for name in ("allow", "strict"):
            proof = self.metadata_with_synthetic_digests(name)
            self.proof = copy.deepcopy(proof)
            self.assertEqual(self.validate()["status"], "PASS")
            target = f"{proof['adapter']}-{proof['case']}-target"
            eos = next(
                row
                for row in proof["upstream"]
                if row.get("transaction_id") == target
                and row.get("event") == "upstream_eos"
            )
            controls = {
                "missing_eos": lambda value: value.update(
                    upstream=[row for row in value["upstream"] if row != eos]
                ),
                "unconfirmed_eos": lambda value: next(
                    row for row in value["upstream"] if row == eos
                ).update(eos_sent=False),
                "duplicate_eos": lambda value: value["upstream"].append(
                    copy.deepcopy(eos)
                ),
                "reset_instead_of_eos": lambda value: next(
                    row for row in value["upstream"] if row == eos
                ).update(event="upstream_abort", eos_sent=False),
                "reset_with_eos": lambda value: value["upstream"].append(
                    {
                        "event": "upstream_abort",
                        "transaction_id": target,
                        "eos_sent": False,
                    }
                ),
                "disconnect_with_eos": lambda value: value["upstream"].append(
                    {"event": "upstream_disconnected", "transaction_id": target}
                ),
            }
            for label, mutation in controls.items():
                with self.subTest(fixture=name, control=label):
                    self.proof = copy.deepcopy(proof)
                    mutation(self.proof)
                    with self.assertRaises(ValueError):
                        self.validate()

    def test_safe_target_requires_confirmed_eos_and_no_abort(self):
        target = f"{self.proof['adapter']}-allow-target"
        selected = [
            row for row in self.proof["upstream"] if row.get("transaction_id") == target
        ]
        harness.validate_target_eos("phase4_safe", selected)
        selected.append({"event": "upstream_abort", "eos_sent": False})
        with self.assertRaises(ValueError):
            harness.validate_target_eos("phase4_safe", selected)


if __name__ == "__main__":
    unittest.main()
