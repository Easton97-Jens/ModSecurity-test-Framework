#!/usr/bin/env python3
"""Verify build/link targets are separate from self-tests and runtime smokes."""
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path

import re
import sys


ROOT = connector_root()
PRODUCT_MAKEFILE = source_path("Makefile", root=ROOT).read_text(encoding="utf-8")
MAKEFILE = (test_root() / "connector_suite/connector.mk").read_text(encoding="utf-8")
errors: list[str] = []


def target_lines(source: str, target: str) -> list[str]:
    matches = list(re.finditer(
        rf"^{re.escape(target)}[ \t]*:[^\n]*\n(?:\t[^\n]*(?:\n|$))*",
        source, flags=re.MULTILINE,
    ))
    if len(matches) == 1:
        return matches[0].group().splitlines()
    recipes = [match.group().splitlines() for match in matches if len(match.group().splitlines()) > 1]
    return recipes[0] if len(recipes) == 1 else []


forwarder = target_lines(PRODUCT_MAKEFILE, "%")
if forwarder != [
        "%: FORCE",
        '\t@test -f "$(TEST_ROOT)/connector_suite/connector.mk" || { echo "BLOCKED: pinned Framework connector suite is missing" >&2; exit 77; }',
        '\t@$(MAKE) --no-print-directory -f "$(TEST_ROOT)/connector_suite/connector.mk" -C "$(CONNECTOR_ROOT)" "$@"']:
    errors.append("Product Makefile must forward targets to the explicit pinned Framework connector.mk")
if target_lines(PRODUCT_MAKEFILE, "framework-native-selftest") != [
        "framework-native-selftest:",
        '\t@$(PYTHON) -P "$(TEST_ROOT)/connector_native_tests/invoke.py"']:
    errors.append("Product native self-test entry must delegate to the explicit Framework adapter")


for target, expected in (
    ("build-lighttpd-connector", [
        "build-lighttpd-connector:",
        "\tsh $(TEST_ROOT)/connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-remaining-connector-target.sh lighttpd build-lighttpd-connector",
    ]),
    ("build-remaining-connectors", ["build-remaining-connectors: build-lighttpd-connector"]),
):
    if target_lines(MAKEFILE, target) != expected:
        errors.append(f"Framework connector.mk must delegate {target} to the native lighttpd build")

relative = "connectors/lighttpd/build/build_module.sh"
path = ROOT / relative
if not path.is_file():
    errors.append(f"build script missing: {relative}")
else:
    content = path.read_text(encoding="utf-8", errors="replace")
    if "--self-test" in content:
        errors.append(f"build script runs or references a self-test: {relative}")
    if not any(flag in content for flag in ("-std=c17", '-std="$MSCONNECTOR_C_STD"')):
        errors.append(f"C17 build policy missing: {relative}")
    if "-Werror" not in content:
        errors.append(f"warnings-as-errors missing: {relative}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    raise SystemExit(1)
print("remaining connectors build wiring: ok")
