"""Real loopback HTTP controls for the HAProxy case request driver."""
from modsecurity_test_framework.connector_context import test_root

import unittest

if __package__:
    from . import header_driver_test_support
else:
    import modsecurity_connector_tests.header_driver_test_support as header_driver_test_support


class HaproxyEmptyHeaderDriverTest(header_driver_test_support.RealHeaderDriverCase):
    harness = test_root() / "connector_suite/adapters/haproxy/harness/run_haproxy_smoke.sh"
    empty_header_forms = ("X-No-Crs-Empty:\n", "X-No-Crs-Empty: \n")


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
