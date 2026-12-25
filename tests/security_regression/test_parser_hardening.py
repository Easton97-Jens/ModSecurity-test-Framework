"""Regression coverage for bounded YAML and Markdown parser handling."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
RUNNERS = ROOT / "tests" / "runners"
CHECK_DOC_LINKS = ROOT / "ci" / "checks" / "documentation" / "check-doc-links.py"

if str(RUNNERS) not in sys.path:
    sys.path.insert(0, str(RUNNERS))

runner_core = importlib.import_module("runner_core")


def load_doc_link_checker():
    spec = importlib.util.spec_from_file_location("check_doc_links", CHECK_DOC_LINKS)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FallbackYamlParserHardeningTests(unittest.TestCase):
    def parse_content(self, content: str) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as temporary_directory:
            case_path = Path(temporary_directory) / "case.yaml"
            case_path.write_text(content, encoding="utf-8")
            return dict(runner_core._load_minimal_yaml(case_path))

    def parse_header(self, header: str) -> dict[str, object]:
        return self.parse_content(f"rules: {header}\n  SecRuleEngine On\n")

    def test_preserves_inline_sequence_mapping_and_rejects_overindentation(self) -> None:
        parsed = self.parse_content(
            "headers:\n"
            "  - name: Content-Type\n"
            "    value: application/json\n"
            "  - Accept\n"
        )
        self.assertEqual(
            parsed,
            {"headers": [{"name": "Content-Type", "value": "application/json"}, "Accept"]},
        )

        with self.assertRaisesRegex(ValueError, "unexpected indentation"):
            self.parse_content("headers:\n  - name: Content-Type\n      value: json\n")

    def test_preserves_colon_containing_plain_sequence_scalars(self) -> None:
        parsed = self.parse_content(
            "known_limitations:\n"
            "  - ARGS:foo.\n"
            "  - https://example.invalid/path\n"
        )
        self.assertEqual(
            parsed,
            {"known_limitations": ["ARGS:foo.", "https://example.invalid/path"]},
        )

    def test_preserves_mapping_value_forms(self) -> None:
        parsed = self.parse_content(
            "name: parser-hardening\n"
            "rules: |-\n"
            "  SecRuleEngine On\n"
            "metadata:\n"
            "  enabled: true\n"
        )

        self.assertEqual(
            parsed,
            {
                "name": "parser-hardening",
                "rules": "SecRuleEngine On\n",
                "metadata": {"enabled": True},
            },
        )

    def test_accepts_documented_block_scalar_header_forms(self) -> None:
        headers: list[str] = []
        for style in "|>":
            headers.extend((style, f"{style}+", f"{style}-"))
            for indentation in "123456789":
                headers.extend(
                    (
                        f"{style}{indentation}",
                        f"{style}+{indentation}",
                        f"{style}-{indentation}",
                        f"{style}{indentation}+",
                        f"{style}{indentation}-",
                    )
                )

        for header in headers:
            with self.subTest(header=header):
                self.assertEqual(self.parse_header(header)["rules"], "SecRuleEngine On\n")

    def test_rejects_invalid_block_scalar_headers(self) -> None:
        for header in ("|0", "|10", "|++", "|--", "|+-", "|-+", "|1+2"):
            with self.subTest(header=header):
                with self.assertRaisesRegex(ValueError, "unsupported block scalar header"):
                    self.parse_header(header)

    def test_rejects_a_long_invalid_block_scalar_header_without_backtracking(self) -> None:
        header = "|" + ("9" * 10_000) + "x"
        started = time.perf_counter()
        with self.assertRaisesRegex(ValueError, "unsupported block scalar header"):
            self.parse_header(header)
        self.assertLess(time.perf_counter() - started, 0.5)


class ResponseFillBytesTests(unittest.TestCase):
    """The filler keeps a case response above the connectors' 64 KiB hold."""

    def test_filler_follows_the_configured_body(self) -> None:
        case = {"response": {"body": "marker\n", "fill_bytes": 70000}}
        runner_core._validate_response(case, "")
        self.assertEqual(runner_core.response_body(case), "marker\n" + "x" * 70000)

    def test_a_case_without_filler_keeps_its_body(self) -> None:
        self.assertEqual(runner_core.response_body({"response": {"body": "marker\n"}}), "marker\n")
        self.assertEqual(runner_core.response_body({}), runner_core.DEFAULT_RESPONSE_BODY)

    def test_rejects_an_unbounded_or_untyped_filler(self) -> None:
        for value in (-1, runner_core.MAX_RESPONSE_FILL_BYTES + 1, True, "70000", 1.5, None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "fill_bytes must be an integer"):
                    runner_core._validate_response({"response": {"fill_bytes": value}}, "")


class MarkdownHeadingHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.checker = load_doc_link_checker()

    def anchors_for(self, content: str) -> set[str]:
        with tempfile.TemporaryDirectory() as temporary_directory:
            markdown_path = Path(temporary_directory) / "headings.md"
            markdown_path.write_text(content, encoding="utf-8")
            return self.checker.heading_anchors(markdown_path)

    def test_preserves_heading_anchor_forms_used_by_documentation(self) -> None:
        anchors = self.anchors_for(
            "# Getting *Started* ###\n"
            "## `FRAMEWORK_ROOT`\n"
            "### Duplicate Heading\n"
            "### Duplicate Heading\n"
            "# Inline `formatting` *and* ~strike~\n"
            '<a id="manual-anchor"></a>\n'
        )

        self.assertEqual(
            anchors,
            {
                "getting-started",
                "framework_root",
                "duplicate-heading",
                "duplicate-heading-1",
                "inline-formatting-and-strike",
                "manual-anchor",
            },
        )

    def test_handles_the_previous_malformed_heading_shape_in_linear_time(self) -> None:
        prefix = "a" * 1_000
        started = time.perf_counter()
        anchors = self.anchors_for(f"# {prefix}{' ' * 1_000}x\n")
        self.assertLess(time.perf_counter() - started, 0.5)
        self.assertEqual(anchors, {f"{prefix}-x"})

    def test_preserves_a_long_legitimate_heading(self) -> None:
        heading = "legitimate-" + ("a" * 10_000)
        started = time.perf_counter()
        self.assertEqual(self.anchors_for(f"# {heading}\n"), {heading})
        self.assertLess(time.perf_counter() - started, 0.5)

    def test_rejects_non_atx_heading_markers(self) -> None:
        self.assertEqual(set(), self.anchors_for("####### too deep\n#\n# \n"))

    def test_excludes_mrts_submodule_paths_even_if_git_reports_them(self) -> None:
        """The Framework documentation aggregate must never enter MRTS."""

        with tempfile.TemporaryDirectory() as temporary_directory:
            repository_root = Path(temporary_directory)
            framework_guide = repository_root / "docs" / "guide.md"
            mrts_document = repository_root / "tools" / "MRTS" / "ignored.md"
            framework_guide.parent.mkdir(parents=True)
            mrts_document.parent.mkdir(parents=True)
            framework_guide.write_text("# Framework guide\n", encoding="utf-8")
            mrts_document.write_text("[broken](missing.md)\n", encoding="utf-8")

            with (
                mock.patch.object(self.checker, "REPO_ROOT", repository_root),
                mock.patch.object(
                    self.checker.subprocess,
                    "check_output",
                    return_value="docs/guide.md\ntools/MRTS/ignored.md\n",
                ),
            ):
                self.assertEqual(self.checker.markdown_files(), [framework_guide])


if __name__ == "__main__":
    unittest.main()
