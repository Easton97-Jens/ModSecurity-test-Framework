"""Regression coverage for comprehensive logical-connector examples.

The existing matrix checker deliberately covers the CI-owned three-profile
layout.  This test owns the fourth, configuration-completeness `all` layout
without redefining `phase4_mode`: every materialized profile must keep a real
`strict` value and its source-backed P1--P4/companion boundary.
"""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import json
import re
import tempfile
import unittest
from pathlib import Path
from shutil import copytree


ROOT = connector_root()
THREE_VARIANTS = ("off", "safe", "strict")
INVALID_PHASE4_VALUES = (
    "phase4_mode=all",
    "phase4-mode all",
    "modsecurity_phase4_mode all",
)
UNSAFE_TRANSACTION_ID_VALUES = (
    "%{REQUEST_URI}",
    "$request_uri",
)
ROOT_EXAMPLE_READMES = (
    source_path('examples/README.md', root=ROOT),
    source_path('examples/README.de.md', root=ROOT),
)
ROOT_ALL_PATHS = ("apache/all/httpd.conf", "nginx/all/nginx.conf", "haproxy/all/haproxy-htx.cfg", "lighttpd/patched/all/")
CONNECTOR_NAVIGATION_DOCS = (
    source_path('docs/connectors/README.md', root=ROOT),
    source_path('docs/connectors/README.de.md', root=ROOT),
)
LOGICAL_PROFILE_IDS = ("apache", "nginx", "haproxy-htx", "lighttpd-patched")


PROFILE_MATRIX = {
    "apache": {
        "directory": "examples/apache",
        "files": ("httpd.conf",),
        "required": (
            "LoadModule security3_module",
            "modsecurity on",
            "modsecurity_rules_file",
            "modsecurity_use_error_log on",
            "modsecurity_phase4_mode strict",
            "modsecurity_phase4_log",
            "modsecurity_transaction_id_expr",
            "modsecurity_transaction_id example-apache-transaction",
            "modsecurity_rules_remote key",
        ),
    },
    "nginx": {
        "directory": "examples/nginx",
        "files": ("nginx.conf",),
        "required": (
            "load_module",
            "modsecurity on",
            "modsecurity_rules_file",
            "modsecurity_phase4_mode strict",
            "modsecurity_phase4_log",
            "modsecurity_use_error_log on",
            "modsecurity_transaction_id",
            "modsecurity_rules_remote key",
            "listen 127.0.0.1:8080;",
        ),
    },
    "haproxy-htx": {
        "directory": "examples/haproxy",
        "files": ("haproxy-htx.cfg",),
        "required": (
            "filter modsecurity-htx",
            "rules-file",
            "phase4-mode strict",
            "bind 127.0.0.1",
        ),
    },
    "lighttpd-patched": {
        "directory": "examples/lighttpd/patched",
        "files": ("lighttpd.conf", "msconnector-runtime.conf"),
        "required": (
            "mod_msconnector",
            "msconnector.config-file",
            "msconnector.request-body-gate = \"pre-upstream\"",
            "request_body_mode=streaming",
            "response_body_mode=streaming",
            "phase4_mode=strict",
            "max_event_json_bytes=16384",
        ),
    },
}


def _all_paths(profile: dict[str, tuple[str, ...] | str], root: Path) -> tuple[Path, ...]:
    return tuple(root / profile["directory"] / "all" / name for name in profile["files"])


def all_example_errors(root: Path) -> list[str]:
    """Return every materialization/configuration-completeness violation."""
    errors: list[str] = []
    for name, profile in PROFILE_MATRIX.items():
        paths = _all_paths(profile, root)
        missing = [str(path.relative_to(root)) for path in paths if not path.is_file()]
        if missing:
            errors.append(f"{name}/all: missing artifact(s): {', '.join(missing)}")
            continue
        text = "\n".join(path.read_text(encoding="utf-8") for path in paths)
        for token in profile["required"]:
            if token not in text:
                errors.append(f"{name}/all: missing source-backed parameter {token!r}")
        for invalid in INVALID_PHASE4_VALUES:
            if invalid in text:
                errors.append(f"{name}/all: unsupported phase4 value {invalid!r}")
        if any(value in text for value in UNSAFE_TRANSACTION_ID_VALUES):
            errors.append(f"{name}/all: request-controlled transaction identifier is forbidden")
        if "0.0.0.0" in text:
            errors.append(f"{name}/all: public default binding is forbidden")
        if name == "nginx" and re.search(
            r"(?m)^\s*listen\s+(?!127\.0\.0\.1:)", text
        ):
            errors.append(f"{name}/all: public default binding is forbidden")
    return errors


class LogicalConnectorAllExamplesTests(unittest.TestCase):
    def test_removed_phase4_body_limit_is_absent_from_host_examples(self) -> None:
        for connector, filename in (("apache", "httpd.conf"), ("nginx", "nginx.conf")):
            for variant in (*THREE_VARIANTS, "all"):
                path = source_path('examples', root=ROOT) / connector / variant / filename
                with self.subTest(path=path):
                    text = path.read_text()
                    self.assertNotIn("modsecurity_phase4_body_limit", text)
                    self.assertNotIn("configurable 1 MiB byte cap", text)
                    self.assertNotIn("explicit response bound", text)

    def test_connector_navigation_docs_preserve_selected_native_profiles(self) -> None:
        for path in CONNECTOR_NAVIGATION_DOCS:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("C/C++", text)
                for profile in LOGICAL_PROFILE_IDS:
                    self.assertIn(f"`{profile}`", text)
                self.assertNotRegex(text, r"(?i)envoy|traefik")

        manifest = json.loads(
            (source_path('connectors/lighttpd/capabilities.json', root=ROOT)).read_text(encoding="utf-8")
        )
        self.assertEqual(
            manifest["transaction_contract_profiles"],
            ["lighttpd-patched"],
        )
        self.assertEqual(
            manifest["logical_routes"]["lighttpd-patched"]["integration_mode"],
            "patched-native-lighttpd",
        )
        self.assertIn("matched patched lighttpd core", manifest["host_model_constraints"][0])

    def test_root_documentation_catalogues_selected_native_solutions(self) -> None:
        for path in ROOT_EXAMPLE_READMES:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                for relative_path in ROOT_ALL_PATHS:
                    self.assertIn(f"({relative_path})", text)
                self.assertNotRegex(text, r"(?i)envoy|traefik")

    def test_all_profiles_are_materialized_with_real_phase4_values(self) -> None:
        self.assertEqual(all_example_errors(ROOT), [])

    def test_request_body_hold_modes_are_consistent(self) -> None:
        haproxy = source_path("examples/haproxy/all/haproxy-htx.cfg", root=ROOT).read_text()
        if "request-body-mode buffered" in haproxy:
            self.assertIn("option http-buffer-request", haproxy)


    def test_existing_off_safe_and_strict_layouts_remain_materialized(self) -> None:
        for name, profile in PROFILE_MATRIX.items():
            for variant in THREE_VARIANTS:
                for filename in profile["files"]:
                    with self.subTest(profile=name, variant=variant, file=filename):
                        path = ROOT / profile["directory"] / variant / filename
                        self.assertTrue(path.is_file(), path)

    def test_missing_all_artifact_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copytree(source_path('examples', root=ROOT), root / "examples")
            (root / "examples/apache/all/httpd.conf").unlink()
            errors = all_example_errors(root)
            self.assertTrue(any("apache/all: missing artifact" in error for error in errors))


    def test_nonexistent_all_phase4_value_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copytree(source_path('examples', root=ROOT), root / "examples")
            runtime = root / "examples/apache/all/httpd.conf"
            runtime.write_text(
                runtime.read_text(encoding="utf-8").replace(
                    "modsecurity_phase4_mode strict", "modsecurity_phase4_mode all"
                ),
                encoding="utf-8",
            )
            errors = all_example_errors(root)
            self.assertTrue(
                any("apache/all" in error and "unsupported phase4 value" in error for error in errors)
            )

    def test_wildcard_nginx_binding_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copytree(source_path('examples', root=ROOT), root / "examples")
            configuration = root / "examples/nginx/all/nginx.conf"
            configuration.write_text(
                configuration.read_text(encoding="utf-8").replace(
                    "listen 127.0.0.1:8080;", "listen 80;"
                ),
                encoding="utf-8",
            )
            errors = all_example_errors(root)
            self.assertIn("nginx/all: public default binding is forbidden", errors)

    def test_request_controlled_transaction_identifier_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copytree(source_path('examples', root=ROOT), root / "examples")
            configuration = root / "examples/nginx/all/nginx.conf"
            configuration.write_text(
                configuration.read_text(encoding="utf-8").replace(
                    "# modsecurity_transaction_id $request_id;",
                    "modsecurity_transaction_id $request_uri;",
                ),
                encoding="utf-8",
            )
            errors = all_example_errors(root)
            self.assertIn(
                "nginx/all: request-controlled transaction identifier is forbidden", errors
            )


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
