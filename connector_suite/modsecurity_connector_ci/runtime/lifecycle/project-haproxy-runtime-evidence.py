#!/usr/bin/env python3
"""Retired compatibility entrypoint; no evidence or runtime producer remains."""
from __future__ import annotations

import sys


def main() -> int:
    print("UNAVAILABLE: the retired HAProxy compatibility CRS cell has no transferred HTX qualification", file=sys.stderr)
    return 77


if __name__ == "__main__":
    raise SystemExit(main())
