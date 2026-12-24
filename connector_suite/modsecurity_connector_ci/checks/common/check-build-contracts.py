#!/usr/bin/env python3
"""Check the generated connector build contract document."""
from modsecurity_test_framework.connector_context import connector_root
ROOT = connector_root()
for rel in ["docs/generated/connector-contract.md"]:
    if not (ROOT / rel).exists():
        print(f"missing build contract document: {rel}")
        raise SystemExit(1)
print("build-contracts: generated document present; connectors not enforced")
