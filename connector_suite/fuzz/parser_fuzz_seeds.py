#!/usr/bin/env python3
"""Print the seed inputs of the connector parser fuzz targets (review item B10).

Usage: parser_fuzz_seeds.py <target> --list
       parser_fuzz_seeds.py <target> <seed-name>

--list prints the seed names, one per line; a seed name prints that seed's
bytes to stdout. The caller writes the files, so this tool never opens a path.

Targets: http-authorization-request and haproxy-spop-payload. Each seed is one valid input, so libFuzzer starts inside
the decoder instead of searching for the framing first. The first byte of the
SPOP input selects the decoder, as in the fuzz targets.
"""
from __future__ import annotations

import sys


def _spop_varint(value: int) -> bytes:
    if value < 240:
        return bytes([value])
    out = bytearray([(value | 240) & 0xFF])
    value = (value - 240) >> 4
    while value >= 128:
        out.append((value | 128) & 0xFF)
        value = (value - 128) >> 7
    out.append(value)
    return bytes(out)


def _spop_text(value: str) -> bytes:
    data = value.encode()
    return _spop_varint(len(data)) + data


SPOP_STRING = 8
SPOP_UINT32 = 3


def seeds(target: str) -> dict[str, bytes]:
    if target == "http-authorization-request":
        return {
            "forwarded-uri": b"GET /x HTTP/1.1\r\nHost: a\r\nX-Forwarded-Uri: /y\r\n"
                             b"Content-Length: 3\r\n\r\nabc",
            "original-uri": b"POST /p?q=1 HTTP/1.1\r\nHost: h\r\nX-Original-Uri: /o\r\n"
                            b"Transfer-Encoding: chunked\r\n\r\n",
        }
    if target == "haproxy-spop-payload":
        hello = (_spop_text("supported-versions") + bytes([SPOP_STRING]) + _spop_text("2.0")
                 + _spop_text("max-frame-size") + bytes([SPOP_UINT32]) + _spop_varint(16380)
                 + _spop_text("capabilities") + bytes([SPOP_STRING]) + _spop_text(""))
        notify = (_spop_text("modsecurity-request") + bytes([2])
                  + _spop_text("method") + bytes([SPOP_STRING]) + _spop_text("GET")
                  + _spop_text("path") + bytes([SPOP_STRING]) + _spop_text("/x"))
        return {"hello": b"\x00" + hello, "notify": b"\x01" + notify}
    raise ValueError(f"unknown fuzz target: {target}")


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: parser_fuzz_seeds.py <target> --list|<seed-name>", file=sys.stderr)
        return 2
    try:
        selected = seeds(argv[1])
    except ValueError as error:
        print(f"parser_fuzz_seeds: {error}", file=sys.stderr)
        return 2
    try:
        if argv[2] == "--list":
            sys.stdout.write("".join(f"{name}\n" for name in selected))
        elif argv[2] in selected:
            sys.stdout.buffer.write(selected[argv[2]])
        else:
            print(f"parser_fuzz_seeds: unknown seed for {argv[1]}: {argv[2]}", file=sys.stderr)
            return 2
        sys.stdout.flush()
    except OSError as error:
        print(f"parser_fuzz_seeds: cannot write to stdout: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
