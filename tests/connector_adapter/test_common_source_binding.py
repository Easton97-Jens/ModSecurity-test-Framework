"""Bind every actual Common code/reference read without executing a child."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest import mock


FRAMEWORK = Path(__file__).resolve().parents[2]
CATALOG = "connector_suite/config/testing/active-cases.rust-v1.json"


class CommonConsumedSourceBindingTests(unittest.TestCase):
    def declared_sources(self):
        catalog = json.loads((FRAMEWORK / CATALOG).read_bytes())
        mapping = json.loads(
            (FRAMEWORK / "connector_suite/source-map.json").read_bytes()
        )["paths"]
        prefix = "modules/ModSecurity-test-Framework/"
        return frozenset(
            row["path"].removeprefix(prefix)
            if row["path"].startswith(prefix)
            else mapping[row["path"]]
            for row in catalog["source_bindings"]
        )

    def test_runtime_digest_consumed_sources_are_declared(self):
        from connector_native_tests import native_common, rust_invoke

        observed = ()

        def observe(path):
            nonlocal observed
            observed = (*observed, path.relative_to(FRAMEWORK).as_posix())
            return "0" * 64

        with mock.patch.object(rust_invoke, "_source_digest", side_effect=observe):
            native_common._framework_sources(FRAMEWORK)
        self.assertTrue(observed, "the real digest producer must consume sources")
        self.assertFalse(frozenset(observed) - self.declared_sources())

    def test_original_common_reference_reads_are_declared(self):
        from connector_native_tests import common_rust

        original_read = common_rust.read_contained
        observed = ()

        def observe(root, relative, **options):
            nonlocal observed
            self.assertEqual(root, FRAMEWORK)
            observed = (*observed, relative)
            return original_read(root, relative, **options)

        with mock.patch.object(common_rust, "read_contained", side_effect=observe):
            selected = common_rust.reference_cases(FRAMEWORK)
        self.assertEqual(len(selected), 3)
        self.assertTrue(observed, "the real reference reader must consume data")
        self.assertFalse(frozenset(observed) - self.declared_sources())
