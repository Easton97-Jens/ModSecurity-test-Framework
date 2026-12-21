#!/usr/bin/env python3
"""Verify config, request-free start and request runtime stages remain distinct."""
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path

import re
import sys


ROOT = connector_root()
MAKEFILE = (test_root() / "connector_suite/connector.mk").read_text(encoding="utf-8")
errors: list[str] = []

for connector in ("lighttpd",):
    for prefix in ("check", "start-smoke", "runtime-smoke"):
        target = f"{prefix}-{connector}" if prefix != "check" else f"check-{connector}-config"
        if re.search(rf"^{re.escape(target)}\s*:", MAKEFILE, flags=re.MULTILINE) is None:
            errors.append(f"Framework connector.mk missing {target}")

start_scripts = {
    "lighttpd": source_path('connectors/lighttpd/harness/start_lighttpd_smoke.sh', root=ROOT),
}
for connector, path in start_scripts.items():
    if not path.is_file():
        errors.append(f"{connector}: start-smoke script missing")
        continue
    content = path.read_text(encoding="utf-8", errors="replace")
    for request_token in ("curl ", "urllib.request", "X-Modsec-Smoke", "/blocked"):
        if request_token in content:
            errors.append(f"{connector}: request-free start smoke contains {request_token!r}")
    if not any(token in content for token in ("kill -0", "process.poll")):
        errors.append(f"{connector}: start smoke does not check process liveness")
    if not any(token in content for token in ("wait ", ".wait(")):
        errors.append(f"{connector}: start smoke does not wait for clean shutdown")


if re.search(r"^start-smoke-remaining-connectors:[ \t]*start-smoke-lighttpd[ \t]*$", MAKEFILE, flags=re.MULTILINE) is None:
    errors.append("aggregate start smoke must select native lighttpd only")
if re.search(r"^runtime-smoke-remaining-connectors:[ \t]*runtime-smoke-lighttpd[ \t]*$", MAKEFILE, flags=re.MULTILINE) is None:
    errors.append("aggregate runtime smoke must select native lighttpd only")

if errors:
    print("\n".join(errors), file=sys.stderr)
    raise SystemExit(1)
print("remaining connectors start wiring: ok")
