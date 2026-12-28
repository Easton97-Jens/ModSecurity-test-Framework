"""Host-family binding and literal-path checks for the Apache native lane."""
import copy
from pathlib import Path
import unittest
from connector_native_tests import apache_native as native
from connector_native_tests.native_common import _validate_events
from modsecurity_test_framework.event_integrity import event_integrity_hash
from tests.connector_adapter import test_nginx_native_lane as nginx_tests


class ApacheNativeGuardTests(unittest.TestCase):
    def test_selected_mpm_keeps_two_processes_and_distinct_thread_capacity(self):
        for mpm in ("prefork", "worker", "event"):
            with self.subTest(mpm=mpm):
                args = native.argument_parser().parse_args([
                    "--apache-prefix", "/external/apache", "--worker-parent", "/external/workers",
                    "--mpm", mpm])
                self.assertEqual(args.mpm, mpm)
                self.assertEqual(native.profile(mpm), f"apache-rust-native-{mpm}-h1")
                configuration = native.mpm_configuration(mpm)
                self.assertIn("ServerLimit 2\n", configuration)
                self.assertIn("StartServers 2\n", configuration)
                self.assertIn("MaxRequestWorkers 2\n" if mpm == "prefork" else
                              "ThreadsPerChild 2\nMaxRequestWorkers 4\n", configuration)

    def test_literal_paths_accept_spaces_but_reject_config_syntax(self):
        self.assertEqual(native.quote(Path("/external/Apache SDK")), '\"/external/Apache SDK\"')
        for path in ("relative", "/external/$value", "/external/quote\"", "/external/line\nnext", "/external/semicolon;", "/external/{block}", "/external/back\\slash"):
            with self.subTest(path=path):
                with self.assertRaises(native.NativeLaneError):
                    native.quote(Path(path))

    def test_apache_events_require_apache_identity_and_its_observed_worker(self):
        rows = copy.deepcopy(nginx_tests.NativeNginxEventTests.rows())
        previous = 0
        for row in rows:
            row.update(connector="apache", integration_mode="native-httpd-module", transaction_id="httpd-123-1", previous_event_hash=previous)
            row["event_hash"] = event_integrity_hash(row, previous)
            previous = row["event_hash"]
        arguments = dict(connector="apache", integration_mode="native-httpd-module", id_prefix="httpd")
        groups = _validate_events(rows, "native-fixture", {123}, **arguments)
        self.assertEqual(set(groups), {"httpd-123-1"})
        for workers, options in (({456}, arguments), ({123}, {})):
            with self.subTest(workers=workers, options=options):
                with self.assertRaises(native.NativeLaneError):
                    _validate_events(rows, "native-fixture", workers, **options)


if __name__ == "__main__":
    unittest.main()
