"""Functional admission guards for the retired SPOP route; no host is started."""
from __future__ import annotations

import contextlib
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from connector_native_tests import run
from modsecurity_test_framework.connector_context import load_source
from modsecurity_connector_ci.runtime.contracts import runtime_observation as observations


class HAProxyHtxRetirementTests(unittest.TestCase):
    def test_retired_native_targets_are_rejected_before_projection(self):
        for target in ("haproxy-spoa-starter", "haproxy-spop-runtime"):
            with self.subTest(target=target):
                args = ["native-test", "--connector-root", "/unused/connector",
                    "--connector-revision", "a" * 40, "--test-root", "/unused/framework",
                    "--target", target, "--output-root", "/unused/output"]
                with patch("sys.argv", args), patch.object(run, "run", return_value=0) as execute:
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                        run.main()
                    self.assertEqual(result.exception.code, 2)
                    execute.assert_not_called()

    def test_retired_spop_adapter_is_rejected_without_falling_back_to_htx(self):
        with self.assertRaises(observations.RuntimeObservationError):
            observations.adapter_for("haproxy", "haproxy-spoe-spop-agent", "spoe-spop-agent")

    def test_exact_native_htx_adapter_remains_selected(self):
        adapter = observations.adapter_for("haproxy", "haproxy-native-htx-filter", "native-htx-filter")
        self.assertEqual(adapter.adapter_id, "haproxy-native-htx-filter")
        with self.assertRaises(observations.RuntimeObservationError):
            observations.adapter_for("haproxy", "haproxy-native-htx-filter", "spoe-spop-agent")

    def test_retained_native_binding_target_is_still_dispatched(self):
        args = ["native-test", "--connector-root", "/unused/connector",
            "--connector-revision", "a" * 40, "--test-root", "/unused/framework",
            "--target", "haproxy-modsecurity-binding", "--output-root", "/unused/output"]
        with patch("sys.argv", args), patch.object(run, "run", return_value=0) as execute:
            self.assertEqual(run.main(), 0)
            self.assertEqual(execute.call_args.args[0].target, "haproxy-modsecurity-binding")

    @staticmethod
    def collector():
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py"
        return load_source(path)

    def test_native_reference_reader_refuses_non_htx_identity(self):
        collector = self.collector()
        root = "/unused/htx-run"
        expected = [(Path(root) / "allow/no-crs-hostruntime-receipt.json",
            "allow_without_marker", Path(root) / "allow/client-probe.json"),
            (Path(root) / "phase1_403/no-crs-hostruntime-receipt.json",
            "deny_header_marker_403", Path(root) / "phase1_403/client-probe.json")]
        self.assertEqual(collector.native_hostruntime_references(
            [{"integration_mode": "native-htx-filter", "hostruntime_receipt_root": root}]), expected)
        with self.assertRaises(ValueError):
            collector.native_hostruntime_references(
                [{"integration_mode": "spoe-spop-agent", "hostruntime_receipt_root": root}])

    def test_retired_source_rows_cannot_supply_a_native_receipt(self):
        collector = self.collector()
        args = SimpleNamespace(connector="haproxy", stage_rc=0, source_results_jsonl=[])
        retired = [{"case": "allow_without_marker", "status": "pass",
            "evidence_path": "/unused/retired/allow.json"},
            {"case": "deny_header_marker_403", "status": "pass",
            "evidence_path": "/unused/retired/deny.json"}]
        with patch.object(collector, "source_case_rows", return_value=retired):
            with patch.object(collector, "admit_collected_hostruntime_receipts", return_value=["retired"]) as admit:
                self.assertEqual(collector.collected_hostruntime_receipts(args, Path("/unused"), []), [])
                admit.assert_not_called()

    def test_retired_no_crs_selection_is_rejected(self):
        from ci.checks.catalog import no_crs_baseline
        with self.assertRaises(no_crs_baseline.ContractError):
            no_crs_baseline.selection_profile({"selection_profile": "haproxy_spop_h1_observer_v1"})
        with self.assertRaises(no_crs_baseline.ContractError):
            no_crs_baseline.selection_profile({"spop_h1_observer_receipt": {}})

    def test_unavailable_legacy_crs_cell_refuses_before_reading_sources(self):
        path = Path(__file__).resolve().parents[2] / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/with-crs-no-mrts-profile.py"
        profile = load_source(path)
        with self.assertRaisesRegex(profile.ProfileError, "unavailable"):
            profile.produce(SimpleNamespace(connector="haproxy"))

    def test_retained_htx_still_requires_explicit_adapter_identity(self):
        for adapter_id, mode in ((None, None), ("haproxy-native-htx-filter", None),
                                 (None, "native-htx-filter")):
            with self.subTest(adapter_id=adapter_id, mode=mode):
                with self.assertRaises(observations.RuntimeObservationError):
                    observations.adapter_for("haproxy", adapter_id, mode)
