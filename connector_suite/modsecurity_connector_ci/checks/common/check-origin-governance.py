#!/usr/bin/env python3
"""Check the generated origin governance documents."""
from modsecurity_test_framework.connector_context import connector_root, source_path
ROOT = connector_root()
required = [
    source_path('docs/generated/origin-governance.md', root=ROOT),
    source_path('docs/generated/origin-governance.de.md', root=ROOT),
]
missing = [str(p.relative_to(ROOT)) for p in required if not p.exists()]
if missing:
    for item in missing: print(f"missing origin governance document: {item}")
    raise SystemExit(1)
for path in sorted((source_path('connectors', root=ROOT)).glob("*")):
    if path.is_dir(): print(f"INFO: {path.relative_to(ROOT)} not enforced; common origin governance not yet adopted")
print("origin-governance: generated documents present")
