from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path, load_tool
from modsecurity_connector_ci.lib.common_runtime_source import read_common_runtime

import ast
import json
import os
import tempfile
import unittest
from unittest import mock
from unittest.mock import patch
from pathlib import Path


ROOT = connector_root()
DOCUMENTATION_CHECKS = source_path('ci/checks/documentation', root=ROOT)


import modsecurity_connector_ci.checks.documentation.connector_config_reference as REFERENCE


class ConnectorConfigReferenceTests(unittest.TestCase):
    def test_retired_common_keys_are_rejections_instead_of_accepted_inventory(self) -> None:
        source = read_common_runtime(root=ROOT)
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

    def test_event_log_values_follow_the_parent_header(self) -> None:
        def options() -> list[dict[str, str]]:
            return [{"name": name, "allowed_values": "path", "runtime_effect": "", "description": ""}
                    for name in ("event_path", "phase4_event_log", "modsecurity_phase4_log", "rules_file")]

        both = '#define MSCONNECTOR_EVENT_LOG_GENERAL "general"\n#define MSCONNECTOR_EVENT_LOG_OFF "off"\n'
        for text, expected in (("", "path"), (both, REFERENCE.EVENT_LOG_ALLOWED_VALUES)):
            with self.subTest(text=text), patch.object(REFERENCE, "_read", return_value=text):
                rows = options()
                REFERENCE._apply_event_log_values(ROOT, rows)
                self.assertEqual([row["allowed_values"] for row in rows], [expected] * 3 + ["path"])
        with patch.object(REFERENCE, "_read", return_value=both.splitlines()[0]), \
                self.assertRaisesRegex(ValueError, "both general and off"):
            REFERENCE._apply_event_log_values(ROOT, options())
        for text in (REFERENCE.EVENT_LOG_ALLOWED_VALUES, REFERENCE.EVENT_LOG_EFFECT):
            self.assertNotEqual(REFERENCE._german_text(text), text)

    def test_engine_directives_accept_either_include_form(self) -> None:
        used = [name for name in REFERENCE.ENGINE_DETAILS if not name.startswith("Include")]
        for includes, valid in ((["Include"], True), (["IncludeOptional"], True),
                                (["Include", "IncludeOptional"], True), ([], False), (["IncludeOther"], False)):
            with self.subTest(includes=includes), tempfile.TemporaryDirectory() as temporary:
                rules = Path(temporary) / "examples/nginx/rules"
                rules.mkdir(parents=True)
                (rules / "a.conf").write_text("".join(f"{name} value\n" for name in used + includes), encoding="utf-8")
                if valid:
                    names = {row["name"] for row in REFERENCE.extract_engine_directives(Path(temporary))}
                    self.assertEqual(names, set(used + includes))
                else:
                    with self.assertRaisesRegex(ValueError, "schema drift"):
                        REFERENCE.extract_engine_directives(Path(temporary))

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

    @staticmethod
    def apache_output_fixture(*, precommit: bool) -> str:
        prepare = """
    rc = apache_output_filter_prepare_response_brigade(msr, conf, f, &bb_in,
        &eos_bucket);
    if (rc != APR_SUCCESS)
    {
        return rc;
    }
"""
        empty = """
    if (APR_BRIGADE_EMPTY(bb_in))
    {
        /* An empty callback establishes P3 without committing output. */
        return APR_SUCCESS;
    }
"""
        nonterminal = """
    if (eos_bucket == NULL)
    {
        return apache_phase4_release_response_brigade(msr, f, bb_in, 0);
    }
"""
        uncommitted = """
    if (!apache_phase4_response_committed(msr, r))
    {
        return apache_output_filter_finish_response(msr, conf, f,
            bb_in, bb_in);
    }
"""
        terminal = """
    terminal_brigade = apr_brigade_split_ex(bb_in, eos_bucket, NULL);
    if (terminal_brigade == NULL)
    {
        return apache_phase4_fail_closed(msr, f, bb_in,
            "failed to split response brigade at EOS");
    }
    if (APR_BRIGADE_FIRST(bb_in) != APR_BRIGADE_SENTINEL(bb_in))
    {
        rc = apache_phase4_release_response_brigade(msr, f, bb_in, 0);
        if (rc != APR_SUCCESS)
        {
            apr_brigade_cleanup(terminal_brigade);
            return rc;
        }
    }
    return apache_output_filter_finish_response(msr, conf, f,
        terminal_brigade, terminal_brigade);
"""
        body = prepare + (empty if precommit else "") + nonterminal
        body += (uncommitted if precommit else "") + terminal
        return "apr_status_t output_filter(ap_filter_t *f, apr_bucket_brigade *bb_in)\n{\n" + body + "}\n"

    def test_apache_phase4_descriptions_follow_each_parent_without_shared_state(self) -> None:
        old_root, new_root = Path("/fixture/apache-old"), Path("/fixture/apache-new")
        sources = {
            old_root: self.apache_output_fixture(precommit=False),
            new_root: self.apache_output_fixture(precommit=True),
        }
        original_read = REFERENCE._read

        def read(root: Path, relative: str) -> str:
            if relative == "connectors/apache/src/msc_filters.c":
                return sources[root]
            return original_read(ROOT, relative)

        original_detail = dict(REFERENCE.APACHE_DIRECTIVE_DETAILS["modsecurity_phase4_mode"])
        with patch.object(REFERENCE, "_read", side_effect=read):
            for root in (old_root, new_root, old_root, new_root):
                with self.subTest(root=root):
                    option = next(item for item in REFERENCE.extract_apache(root)
                                  if item["name"] == "modsecurity_phase4_mode")
                    german = REFERENCE._german_option(option)
                    self.assertEqual(option["description"], option["runtime_effect"])
                    self.assertEqual(german["description"], german["runtime_effect"])
                    if root == old_root:
                        self.assertIn("retains only the terminal EOS fragment", option["runtime_effect"])
                        self.assertIn("hält nur das terminale EOS-Fragment", german["runtime_effect"])
                        self.assertNotIn("Before commitment", option["runtime_effect"])
                    else:
                        self.assertIn("current EOS-containing brigade before forwarding", option["runtime_effect"])
                        self.assertIn("Vor dem Commit beendet es P4", german["runtime_effect"])
                        self.assertIn("keine Response-Brigaden über Filteraufrufe", german["runtime_effect"])
                    self.assertEqual(REFERENCE.german_translation_errors([option]), [])
        self.assertEqual(REFERENCE.APACHE_DIRECTIVE_DETAILS["modsecurity_phase4_mode"], original_detail)

    def test_apache_phase4_hold_selects_its_own_complete_description(self) -> None:
        current = self.apache_output_fixture(precommit=True)
        hold = """    if (eos_bucket == NULL && (apache_phase4_hold_applies(msr, conf, r) ||
            apache_phase4_strict_end_applies(msr, conf, r)))
    {
        rc = apache_phase4_hold_response_brigade(msr, f, bb_in);
        return rc == APR_SUCCESS ? rc : apache_phase4_fail_closed(msr, f,
            bb_in, "could not hold response brigade");
    }
    if (msr->response_brigade != NULL)
    {
        APR_BRIGADE_PREPEND(bb_in, msr->response_brigade);
    }
"""
        nonterminal = "    if (eos_bucket == NULL)\n"
        uncommitted = "    if (!apache_phase4_response_committed(msr, r))\n"
        strict = ("    if (!apache_phase4_response_committed(msr, r) ||\n"
                  "        conf->common_config.phase4_mode == MSCONNECTOR_PHASE4_MODE_STRICT)\n")
        held = current.replace(nonterminal, hold + nonterminal, 1).replace(uncommitted, strict, 1)
        with patch.object(REFERENCE, "_read", return_value=held):
            effect = REFERENCE.apache_phase4_runtime_effect(ROOT)
        self.assertEqual(effect, REFERENCE.APACHE_HOLD_PHASE4_EFFECT)
        self.assertIn("up to 64 KiB of the body back until EOS", effect)
        for label, source in {
            "hold without the strict decision": held.replace(strict, uncommitted, 1),
            "strict decision without the hold": current.replace(uncommitted, strict, 1),
            "held bytes are dropped": held.replace(
                "        APR_BRIGADE_PREPEND(bb_in, msr->response_brigade);\n", "", 1),
        }.items():
            with self.subTest(case=label), patch.object(REFERENCE, "_read", return_value=source):
                with self.assertRaisesRegex(ValueError, "output-filter source contract"):
                    REFERENCE.apache_phase4_runtime_effect(ROOT)

    def test_apache_phase4_unknown_partial_or_reordered_paths_are_rejected(self) -> None:
        current = self.apache_output_fixture(precommit=True)
        old = self.apache_output_fixture(precommit=False)
        empty_start = current.index("    if (APR_BRIGADE_EMPTY(bb_in))")
        empty_end = current.index("    if (eos_bucket == NULL)", empty_start)
        empty = current[empty_start:empty_end]
        branch_start = current.index("    if (!apache_phase4_response_committed(msr, r))")
        branch_end = current.index("    terminal_brigade =", branch_start)
        branch = current[branch_start:branch_end]
        malformed = {
            "unknown output": "apr_status_t output_filter(void)\n{\nreturn 0;\n}\n",
            "empty callback missing": current[:empty_start] + current[empty_end:],
            "precommit branch missing": current[:branch_start] + current[branch_end:],
            "precommit after split": current.replace(branch, "").replace(
                "    if (terminal_brigade == NULL)", branch + "    if (terminal_brigade == NULL)"),
            "uninspected output before decision": current.replace(branch, "    forward(bb_in);\n" + branch),
            "inverted commitment": current.replace("if (!apache_phase4_response_committed", "if (apache_phase4_response_committed"),
            "different finish input": current.replace("            bb_in, bb_in);", "            terminal_brigade, bb_in);"),
            "comment-only branch": old.replace("    terminal_brigade =", "/* " + empty + branch + " */\n    terminal_brigade =").replace(
                "        /* An empty callback establishes P3 without committing output. */", ""),
            "duplicate output filters": current + old,
        }
        # Comments containing the complete new path must not upgrade old code.
        comment_only = malformed.pop("comment-only branch")
        with patch.object(REFERENCE, "_read", return_value=comment_only):
            self.assertEqual(REFERENCE.apache_phase4_runtime_effect(ROOT), REFERENCE.APACHE_LEGACY_PHASE4_EFFECT)
        for label, source in malformed.items():
            with self.subTest(case=label), patch.object(REFERENCE, "_read", return_value=source):
                with self.assertRaisesRegex(ValueError, "output-filter source contract"):
                    REFERENCE.apache_phase4_runtime_effect(ROOT)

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
        source = read_common_runtime(root=ROOT)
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
        source = read_common_runtime(root=ROOT)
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
