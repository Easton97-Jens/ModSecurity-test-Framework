from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool

import ast
import json
import os
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = connector_root()
DOCUMENTATION_CHECKS = source_path('ci/checks/documentation', root=ROOT)


import modsecurity_connector_ci.checks.documentation.connector_config_reference as REFERENCE


class ConnectorConfigReferenceTests(unittest.TestCase):
    def test_retired_common_keys_are_rejections_instead_of_accepted_inventory(self) -> None:
        source = (source_path('common/runtime/msconnector_runtime.c', root=ROOT)).read_text(encoding="utf-8")
        self.assertNotIn("request_body_limit", REFERENCE.common_runtime_parser_keys(source))
        start = source.index('if (strcmp(key, "request_body_limit")')
        end = source.index("result = assign_boolean_config_value", start)
        rejection = source[start:end]
        for replacement in (
            rejection.replace("return 0;", "return 1;"),
            rejection.replace("was removed", "configured"),
        ):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, "explicitly reject"):
                REFERENCE.common_runtime_parser_keys(source[:start] + replacement + source[end:])

    def test_common_runtime_limits_are_extracted_from_enforced_header_caps(self) -> None:
        limits = REFERENCE.common_runtime_limits(ROOT)
        self.assertEqual(
            limits,
            {
                "max_header_count": 256,
                "max_header_name_size": 256,
                "max_header_value_size": 8192,
                "max_total_header_bytes": 65536,
                "max_event_json_bytes": 16384,
            },
        )
        options = {
            option["name"]: option
            for option in REFERENCE.extract_common_runtime(ROOT)
        }
        self.assertEqual(options["max_header_count"]["allowed_values"], "1 through 256")
        self.assertIn(
            "values above the hard cap of 256",
            options["max_header_count"]["validation"],
        )

    def test_lighttpd_native_directive_inventory_is_closed_and_documents_opt_in_evidence(self) -> None:
        directives = {
            option["name"]: option
            for option in REFERENCE.extract_lighttpd(ROOT)
            if option["configuration_layer"] == "host_connector_directive"
        }

        self.assertSetEqual(
            set(directives),
            {
                "msconnector.enabled",
                "msconnector.config-file",
                "msconnector.expose-host-transaction-id",
                "msconnector.request-body-gate",
            },
        )
        evidence = directives["msconnector.expose-host-transaction-id"]
        self.assertEqual(evidence["default"], "off")
        self.assertEqual(
            evidence["syntax"],
            'msconnector.expose-host-transaction-id = "enable" | "disable"',
        )
        self.assertIn("server-generated", evidence["security_relevance"])
        self.assertIn("never reflects a request header", evidence["security_relevance"])
        request_gate = directives["msconnector.request-body-gate"]
        self.assertEqual(
            request_gate["syntax"],
            'msconnector.request-body-gate = "pre-upstream"',
        )
        self.assertIn("P2", request_gate["phase_relevance"])
        self.assertIn("pre-upstream", request_gate["security_relevance"])

    def test_apache_example_file_mapping_is_complete_and_stable(self) -> None:
        example_by_directive = {
            item["name"]: item["example_file"]
            for item in REFERENCE.extract_apache(ROOT)
        }
        source_directives = {
            "modsecurity_rules_remote",
        }
        source_example = "connectors/apache/src/msc_config.c"
        minimal_example = "examples/apache/off/httpd.conf"
        safe_example = "examples/apache/safe/httpd.conf"
        minimal_directives = {
            "modsecurity",
            "modsecurity_rules_file",
            "modsecurity_use_error_log",
        }

        self.assertTrue(
            all(example_by_directive[directive] == source_example for directive in source_directives)
        )
        self.assertSetEqual(
            {
                directive
                for directive, example_file in example_by_directive.items()
                if example_file == minimal_example
            },
            minimal_directives,
        )
        safe_directives = set(example_by_directive) - minimal_directives - source_directives
        self.assertTrue(safe_directives)
        self.assertTrue(
            all(example_by_directive[directive] == safe_example for directive in safe_directives)
        )

    def test_haproxy_spop_limits_match_runtime_contract(self) -> None:
        options = {
            option["name"].split(":", 1)[1]: option
            for option in REFERENCE.extract_haproxy(ROOT)
            if option["name"].startswith("spoe-agent:")
        }
        self.assertEqual(options["worker-count"]["default"], "8")
        self.assertEqual(
            options["worker-count"]["allowed_values"],
            "decimal integer, 2..64; worker-count * max-transactions <= 65536",
        )
        self.assertEqual(
            options["max-transactions"]["allowed_values"],
            "decimal integer, 1..4096; worker-count * max-transactions <= 65536",
        )
        self.assertEqual(options["spoe-timeout"]["allowed_values"], "positive decimal milliseconds, 1..60000")
        self.assertEqual(
            options["response-body-timeout"]["allowed_values"],
            "unsigned decimal milliseconds, 0..60000; must be 0 with response-companion=none",
        )
        self.assertIn(
            "in 0..60000 and must be 0 with response-companion=none",
            options["response-body-timeout"]["validation"],
        )
        self.assertIn("unknown keys and malformed values", options["max-transactions"]["validation"])

        german = REFERENCE._german_option(options["worker-count"])
        self.assertIn("dezimale Ganzzahl", german["allowed_values"])
        self.assertIn("worker-count akzeptiert 2..64", REFERENCE._german_option(options["worker-count"])["validation"])

    def test_generator_preserves_disabled_remote_and_secure_nginx_file_contracts(self) -> None:
        # Header and event bounds remain source-backed independently of body
        # inspection policy, which belongs to the engine.
        self.assertIsNone(REFERENCE._assert_common_source_defaults(ROOT))
        apache = {item["name"]: item for item in REFERENCE.extract_apache(ROOT)}
        nginx = {item["name"]: item for item in REFERENCE.extract_nginx(ROOT)}
        common = {
            item["name"]: item
            for item in REFERENCE.extract_common_runtime(ROOT)
        }

        for option in (
            apache["modsecurity_rules_remote"],
            nginx["modsecurity_rules_remote"],
            common["rules_remote_key"],
            common["rules_remote_url"],
        ):
            self.assertTrue(option["example_unavailable"])
            self.assertIn("no", option["allowed_values"])
            self.assertIn("reject", option["validation"])

        phase4_log = nginx["modsecurity_phase4_log"]
        self.assertNotIn("example_unavailable", phase4_log)
        self.assertTrue(phase4_log["implemented"])
        self.assertIn("no-follow", phase4_log["validation"])
        self.assertIn("regular file", phase4_log["validation"])
        self.assertIn("0600", phase4_log["validation"])
        self.assertIn("configuration reload", phase4_log["validation"])
        self.assertIn("USR1", phase4_log["security_relevance"])

        self.assertNotIn("modsecurity_phase4_content_types_file", nginx)

        self.assertEqual(common["max_event_json_bytes"]["allowed_values"], "1 through 16384 bytes")
        self.assertNotIn("request_body_limit", common)
        self.assertNotIn("body_limit_action", common)
        self.assertIn("65536", common["max_total_header_bytes"]["allowed_values"])

    def test_german_translation_literal_keys_are_unique(self) -> None:
        source = DOCUMENTATION_CHECKS / "connector_config_reference.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        assignment = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "GERMAN_TEXT"
        )
        self.assertIsInstance(assignment.value, ast.Dict)
        literal_keys = [
            key.value
            for key in assignment.value.keys
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        ]
        self.assertCountEqual(literal_keys, set(literal_keys))

    def test_response_companion_keys_are_accepted_together_or_not_at_all(self) -> None:
        source = (source_path('common/runtime/msconnector_runtime.c', root=ROOT)).read_text(encoding="utf-8")
        group = sorted(REFERENCE.COMMON_RESPONSE_COMPANION_KEYS)
        base = source
        for key in group:
            base = base.replace(f'strcmp(key, "{key}")', "strcmp(key, removed_key)")
        self.assertTrue(set(group).isdisjoint(REFERENCE.common_runtime_parser_keys(base)))
        accepted = base + "".join(f'\nstrcmp(key, "{key}")' for key in group)
        self.assertLessEqual(set(group), set(REFERENCE.common_runtime_parser_keys(accepted)))
        for key in group:
            with self.subTest(only=key), self.assertRaisesRegex(ValueError, "parser/schema drift"):
                REFERENCE.common_runtime_parser_keys(base + f'\nstrcmp(key, "{key}")')

    def test_response_companion_rows_follow_the_parent_parser_and_header(self) -> None:
        source = (source_path('common/runtime/msconnector_runtime.c', root=ROOT)).read_text(encoding="utf-8")
        accepted = "response_companion_ttl" in REFERENCE.common_runtime_parser_keys(source)
        options = {
            option["name"]: option
            for option in REFERENCE.extract_common_runtime(ROOT)
        }
        group = REFERENCE.COMMON_RESPONSE_COMPANION_KEYS
        self.assertEqual(group <= set(options), accepted)
        self.assertTrue(group <= set(options) or group.isdisjoint(options))
        self.assertTrue(group.isdisjoint(REFERENCE.connector_runtime_keys("lighttpd")))
        if accepted:
            self.assertEqual(
                {name: options[name]["default"] for name in sorted(group)},
                {
                    "response_companion_pending_limit": "64",
                    "response_companion_total_limit": "128",
                    "response_companion_ttl": "30000",
                },
            )
            self.assertEqual(options["response_companion_ttl"]["allowed_values"], "1000 through 600000")
            self.assertEqual(REFERENCE.german_translation_errors(options[name] for name in group), [])

    def test_response_companion_header_drift_is_rejected(self) -> None:
        import tempfile

        header = "\n".join((
            "#define MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_CAPACITY \\",
            "    MSCONNECTOR_TRANSACTION_CORRELATION_CAPACITY",
            "#define MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_ACTIVE_CAPACITY 128U",
            "#define MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_MAX_CAPACITY 1024U",
            "#define MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_DEFAULT_TTL_MS 30000U",
            "#define MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_MIN_TTL_MS 1000U",
            "#define MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_MAX_TTL_MS 600000U",
            "",
        ))
        contract = "#define MSCONNECTOR_TRANSACTION_CORRELATION_CAPACITY 64U\n"
        cases = {
            "current": (header, contract, None),
            "total default": (header.replace("ACTIVE_CAPACITY 128U", "ACTIVE_CAPACITY 256U"), contract, "changed"),
            "maximum": (header.replace("MAX_CAPACITY 1024U", "MAX_CAPACITY 2048U"), contract, "changed"),
            "ttl default": (header.replace("DEFAULT_TTL_MS 30000U", "DEFAULT_TTL_MS 60000U"), contract, "changed"),
            "pending default": (header, contract.replace("64U", "32U"), "changed"),
        }
        for label, (header_text, contract_text, error) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "common/runtime").mkdir(parents=True)
                (root / "common/include/msconnector").mkdir(parents=True)
                (root / "common/runtime/msconnector_runtime.h").write_text(header_text, encoding="utf-8")
                (root / "common/include/msconnector/transaction_contract.h").write_text(
                    contract_text, encoding="utf-8")
                if error is None:
                    REFERENCE.assert_response_companion_constants(root)
                else:
                    with self.assertRaisesRegex(ValueError, error):
                        REFERENCE.assert_response_companion_constants(root)


class ConnectorConfigProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.checker = load_tool("ci/checks/documentation/check-connector-config-reference.py")

    def write_projection(self, root: Path) -> dict[str, str]:
        content = {
            "examples/apache/configuration-reference.md": "## `current`\n",
            "examples/apache/configuration-reference.de.md": "## `current`\n",
            "reports/connector-configuration-inventory.json": json.dumps({"schema_version": 1, "options": []}),
        }
        for relative, value in content.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(value, encoding="utf-8")
        return content

    def test_projection_context_requires_the_exact_validator_namespace(self) -> None:
        environment = {"VALIDATOR_EXTERNAL_ROOT": "/external", "GITHUB_WORKSPACE": "/source"}
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(Path, "cwd", return_value=Path("/source")):
            self.checker.require_projection_context(Path("/source"), Path("/external/submodule-docs"))
            for source, projection in (
                (Path("/elsewhere"), Path("/external/submodule-docs")),
                (Path("/source"), Path("/external/other")),
                (Path("/source"), Path("/source/submodule-docs")),
            ):
                with self.subTest(source=source, projection=projection), self.assertRaisesRegex(ValueError, "official validator"):
                    self.checker.require_projection_context(source, projection)
            for key, value in (("VALIDATOR_EXTERNAL_ROOT", "/elsewhere"), ("GITHUB_WORKSPACE", "/elsewhere")):
                with self.subTest(key=key), mock.patch.dict(os.environ, {key: value}), self.assertRaisesRegex(ValueError, "official validator"):
                    self.checker.require_projection_context(Path("/source"), Path("/external/submodule-docs"))
            with mock.patch.object(Path, "cwd", return_value=Path("/elsewhere")), self.assertRaisesRegex(ValueError, "official validator"):
                self.checker.require_projection_context(Path("/source"), Path("/external/submodule-docs"))

    def test_projection_reads_exactly_the_registered_documents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = self.write_projection(root)
            self.assertEqual(self.checker.read_projection(root), expected)
            extra = root / "unregistered.md"
            extra.write_text("unexpected", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unregistered"):
                self.checker.read_projection(root)
            extra.unlink()
            (root / "examples/apache/configuration-reference.md").unlink()
            with self.assertRaisesRegex(ValueError, "incomplete"):
                self.checker.read_projection(root)

    def test_projection_rejects_unsafe_file_types_sizes_and_encodings(self) -> None:
        for mutation in ("symlink", "hardlink", "executable", "size", "utf8", "json"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_projection(root)
                target = root / "examples/apache/configuration-reference.md"
                if mutation == "symlink":
                    target.unlink()
                    target.symlink_to(root / "examples/apache/configuration-reference.de.md")
                elif mutation == "hardlink":
                    os.link(target, root / "linked")
                elif mutation == "executable":
                    target.chmod(0o700)
                elif mutation == "size":
                    target.write_bytes(b"x" * (self.checker.PROJECTION_MAX_BYTES + 1))
                elif mutation == "utf8":
                    target.write_bytes(b"\xff")
                else:
                    (root / "reports/connector-configuration-inventory.json").write_text("[]", encoding="utf-8")
                with self.assertRaises((ValueError, UnicodeError)):
                    self.checker.read_projection(root)

    def test_projection_rejects_symlinked_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            projection = root / "projection"
            self.write_projection(projection)
            alias = root / "alias"
            alias.symlink_to(projection, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "unsafe"):
                self.checker.read_projection(alias)
            apache = projection / "examples/apache"
            apache.rename(projection / "apache-data")
            apache.symlink_to(projection / "apache-data", target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "unregistered"):
                self.checker.read_projection(projection)

    def test_local_path_checks_cover_projected_bytes_and_preserve_normal_decoding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            example = root / "examples/example.md"
            example.parent.mkdir()
            example.write_bytes(b"\xff /root" + b"/git/example\n")
            self.assertEqual(self.checker.profile_local_path_errors(root), ["examples/example.md: contains a local development path"])
            example.unlink()
            projected = self.write_projection(root / "external")
            relative = "examples/apache/configuration-reference.md"
            projected[relative] += "/root" + "/git/projected\n"
            self.assertIn(relative + ": contains a local development path", self.checker.profile_local_path_errors(root, projected))

    def test_projected_bytes_keep_exact_structural_and_other_output_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            table = "| Option | Layer | Type | Required | Default | Context | Short description |\n"
            english = "examples/apache/configuration-reference.md"
            german = "examples/apache/configuration-reference.de.md"
            other = "examples/nginx/configuration-reference.md"
            for relative in (english, german, other):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(table + "## `old`\n", encoding="utf-8")
            expected = table + "## `current`\n"
            projected = {english: expected, german: expected}
            rendered = {root / english: expected, root / german: expected, root / other: expected}
            names = {english: {"current"}, german: {"current"}, other: {"current"}}
            errors = self.checker.rendered_reference_errors(root, rendered, names, projected)
            self.assertTrue(errors)
            self.assertTrue(all(error.startswith(other + ":") for error in errors))
            self.assertEqual(self.checker.language_parity_errors(root, projected), [])
            projected[german] = "## `different`\n## Scope and source of truth\n"
            errors = self.checker.rendered_reference_errors(root, rendered, names, projected)
            for fragment in ("generated content differs", "missing required top", "missing option sections", "untranslated renderer"):
                self.assertTrue(any(german + ":" in error and fragment in error for error in errors))
            self.assertIn("apache: English/German option-section parity differs", self.checker.language_parity_errors(root, projected))
            self.assertTrue(self.checker.rendered_reference_errors(root, {root / english: expected}, names))
            self.assertEqual((root / english).read_text(encoding="utf-8"), table + "## `old`\n")

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
