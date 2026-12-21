# Native connector regression tests

**Language:** English | [Deutsch](README.de.md)

This package contains extracted C self-test definitions for the direct
HAProxy HTX binding. They verify native binding functions and do not replace
runtime tests on a real host.

Run an explicitly authorized specialist self-test with the local Framework
and Connector roots:

    ON_DEMAND_TESTS=1 python connector_native_tests/run.py \
      --connector-root /absolute/Connector \
      --connector-revision <exact-commit-sha> \
      --test-root /absolute/Framework/connector_native_tests \
      --profile native-selftest \
      --target haproxy-modsecurity-binding \
      --output-root /absolute/output

The target requires a compatible native ModSecurity SDK/library. The active
No-CRS host gate remains separate.
