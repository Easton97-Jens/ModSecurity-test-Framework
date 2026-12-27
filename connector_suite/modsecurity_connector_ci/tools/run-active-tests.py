#!/usr/bin/env python3
"""Explicit-checkout CLI; forwards the separately selected --product-contract.

The host profile remains independent. No product-family inference or fallback
occurs here; the inventory engine admits the complete canonical contract first.
"""
from modsecurity_test_framework.connector import main


if __name__ == "__main__":
    raise SystemExit(main())
