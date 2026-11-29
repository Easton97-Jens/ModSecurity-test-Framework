#!/usr/bin/env python3
"""Validate synthetic Apache limit cases against original engine and client data."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

PARTIAL_BODY = b"first-byte-prefixno-crs-response-body-marker"
REJECT_BODY = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n'
               b'<html><head>\n<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n'
               b"<p>You don't have permission to access this resource.</p>\n</body></html>\n")
URI = {"reject": "/apache-phase4/limit-reject", "partial": "/apache-phase4/engine-limit-process-partial",
       "at": "/apache-phase4/limit-at", "under": "/apache-phase4/limit-under"}


def verify_timing(prefix: bytes, paused: bytes, prefix_ns: int, release_ns: int) -> None:
    state = json.loads(paused)
    if (prefix != b"first-byte-prefix" or prefix_ns >= release_ns
            or state.get("upstream_paused") is not True
            or state.get("upstream_eos_sent") is not False):
        raise ValueError("partial prefix was not received before upstream EOS release")


def verify(mode: str, *, uri: str, rules: bytes, debug: bytes, headers: bytes,
           body: bytes, events: bytes, client_exit: int, status: int) -> dict:
    if mode not in URI or uri != URI[mode] or client_exit != 0:
        raise ValueError("limit case identity or client completion differs")
    action = "ProcessPartial" if mode == "partial" else "Reject"
    text = rules.decode()
    required = (r"^SecRuleEngine On$", r"^SecResponseBodyAccess On$", r"^SecResponseBodyLimit 8$",
                rf"^SecResponseBodyLimitAction {action}$")
    if not all(re.search(pattern, text, re.M) for pattern in required):
        raise ValueError("effective engine limit directives differ")
    expected_status = 403 if mode == "reject" else 200
    if status != expected_status or re.findall(rb"(?m)^HTTP/1\.[01] ([0-9]{3})", headers) != [str(status).encode()]:
        raise ValueError("client status differs")
    mime = "text/plain" if mode == "partial" else "text/html"
    if (not re.search(rf"^SecResponseBodyMimeType .*\b{re.escape(mime)}(?:\s|$)", text, re.M)
            or (mode != "reject" and not re.search(rb"(?im)^Content-Type: " + mime.encode() + rb"(?:;[^\r\n]*)?\r?$", headers))):
        raise ValueError("selected engine/client MIME differs")
    # The debug producer supplies one engine transaction for this exact URI.
    lines = []
    transaction_ids = set()
    for line in debug.decode().splitlines():
        match = re.fullmatch(r"\[([^\]]+)\] \[([^\]]+)\] \[[0-9]+\] (.*)", line)
        if match and match[2] == uri:
            transaction_ids.add(match[1])
            lines.append(match[3])
    if len(transaction_ids) != 1 or not lines:
        raise ValueError("engine transaction binding missing or ambiguous")
    if any("not marked to be inspected" in line for line in lines):
        raise ValueError("engine skipped response MIME")
    append_sizes = [int(match[1]) for line in lines
                    if (match := re.fullmatch(r"Appending response body: ([0-9]+) bytes\. Limit set to: 8", line))]
    if not append_sizes or not any(line.startswith("Starting phase RESPONSE_BODY.") for line in lines):
        raise ValueError("native engine append or P4 evaluation missing")
    records = [json.loads(line) for line in events.splitlines() if line.strip()]
    if mode == "partial":
        if body != PARTIAL_BODY or not any("limit is marked to process partial" in line for line in lines):
            raise ValueError("partial full entity or native limit action missing")
        rule_start = '(Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.'
        try:
            index = lines.index(rule_start)
        except ValueError as exc:
            raise ValueError("partial tail rule was not evaluated") from exc
        if (sum('(Rule: 2190405)' in line for line in lines) != 1
                or [line for line in lines if line.startswith('Target value:') and '(Variable: RESPONSE_BODY)' in line]
                   != ['Target value: "first-by" (Variable: RESPONSE_BODY)']
                or [line for line in lines if line.startswith('Rule returned ')] != ['Rule returned 0.']
                or lines[index + 1:index + 3] != ['Target value: "first-by" (Variable: RESPONSE_BODY)', 'Rule returned 0.']):
            raise ValueError("engine did not evaluate exactly the eight-byte prefix without tail match")
        if records:
            raise ValueError("partial emitted an unexpected intervention")
        inspected = 8
    elif mode == "reject":
        if (body != REJECT_BODY
                or not any("limit is marked to reject" in line for line in lines)):
            raise ValueError("Reject leaked original entity or native action missing")
        if len(records) != 1 or not any(row.get("event") == "body_limit" and row.get("uri") == uri
                   and row.get("body_limit_outcome") == "reject" and row.get("actual_action") == "deny"
                   and row.get("http_status") == 403 and row.get("response_committed") is False
                   and row.get("eos_seen") is True for row in records):
            raise ValueError("native uncommitted Reject event missing")
        # Reject debug proves refusal of the offered chunk; common counters do
        # not report the engine-inspected prefix, so no count is invented here.
        inspected = None
    else:
        expected = b"01234567" if mode == "at" else b"0123456"
        if body != expected or append_sizes != [len(expected)] or records:
            raise ValueError("within-limit entity, append or intervention differs")
        if any("bigger than the maximum expected" in line for line in lines):
            raise ValueError("within-limit native engine rejected response")
        inspected = len(expected)
    return {"schema_version": 1, "case": mode, "uri": uri, "status": status,
            "client_exit": client_exit, "client_bytes": len(body), "engine_limit": 8,
            "limit_action": action, "engine_inspected_prefix_bytes": inspected,
            "engine_transaction_count": 1, "body_sha256": hashlib.sha256(body).hexdigest(),
            "status_result": "PASS"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=tuple(URI), required=True)
    parser.add_argument("--uri", required=True)
    parser.add_argument("--root", type=Path, required=True)
    for name in ("rules", "debug", "headers", "body", "events", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--client-exit", type=int, required=True)
    parser.add_argument("--status", type=int, required=True)
    for name in ("prefix", "paused", "release"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        paths = {key: getattr(args, key) for key in ("rules", "debug", "headers", "body", "events", "output")}
        if args.mode == "partial":
            paths.update({name: getattr(args, name) for name in ("prefix", "paused", "release")})
        for name, path in paths.items():
            if path is None or not path.is_absolute() or not path.resolve().is_relative_to(root):
                raise ValueError("limit evidence escaped case root")
            if any(parent.is_symlink() for parent in (path, *path.parents) if parent.is_relative_to(root)):
                raise ValueError("limit evidence symlink")
        raw = {name: path.read_bytes() if path.exists() else b"" for name, path in paths.items() if name != "output"}
        result = verify(args.mode, uri=args.uri, client_exit=args.client_exit, status=args.status,
                        **{name: raw[name] for name in ("rules", "debug", "headers", "body", "events")})
        if args.mode == "partial":
            verify_timing(raw["prefix"], raw["paused"], args.prefix.stat().st_mtime_ns,
                          args.release.stat().st_mtime_ns)
            result["first_byte_before_upstream_eos"] = True
        result["artifacts"] = {name: {"path": str(paths[name]), "sha256": hashlib.sha256(data).hexdigest()}
                               for name, data in raw.items()}
        args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    except (ValueError, OSError, KeyError, TypeError, IndexError) as exc:
        parser.exit(1, "apache_engine_limit_proof: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
