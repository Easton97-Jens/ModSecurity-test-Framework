#!/usr/bin/env python3
"""Validate synthetic Apache limit cases against original engine and client data."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

# The upstream sends more than the 64 KiB response hold before it pauses.
PARTIAL_PREFIX = b"first-byte-prefix" + b"x" * 70000
PARTIAL_BODY = PARTIAL_PREFIX + b"no-crs-response-body-marker"
REJECT_BODY = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">\n'
               b'<html><head>\n<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n'
               b"<p>You don't have permission to access this resource.</p>\n</body></html>\n")
AUTHORITY_ENV = "MSCONNECTOR_LIMIT_PROOF_AUTHORITY_ROOT"

URI = {"reject": "/apache-phase4/limit-reject", "partial": "/apache-phase4/engine-limit-process-partial",
       "at": "/apache-phase4/limit-at", "under": "/apache-phase4/limit-under"}


def verify_timing(prefix: bytes, paused: bytes, prefix_ns: int, release_ns: int) -> None:
    state = json.loads(paused)
    if (prefix != PARTIAL_PREFIX or prefix_ns >= release_ns
            or state.get("upstream_paused") is not True
            or state.get("upstream_eos_sent") is not False):
        raise ValueError("partial prefix was not received before upstream EOS release")


def verify_rules(mode: str, rules: bytes, headers: bytes, status: int) -> str:
    action = "ProcessPartial" if mode == "partial" else "Reject"
    text = rules.decode()
    required = (r"^SecRuleEngine On$", r"^SecResponseBodyAccess On$", r"^SecResponseBodyLimit 8$",
                rf"^SecResponseBodyLimitAction {action}$")
    if not all(re.search(pattern, text, re.M) for pattern in required):
        raise ValueError("effective engine limit directives differ")
    expected_status = 403 if mode == "reject" else 200
    if status != expected_status or re.findall(rb"(?m)^HTTP/1\.[01] (\d{3})", headers) != [str(status).encode()]:
        raise ValueError("client status differs")
    mime = "text/plain" if mode == "partial" else "text/html"
    if not re.search(rf"^SecResponseBodyMimeType .*\b{re.escape(mime)}(?:\s|$)", text, re.M):
        raise ValueError("selected engine/client MIME differs")
    if mode != "reject" and not re.search(rb"(?im)^Content-Type: " + mime.encode() + rb"(?:;[^\r\n]*)?\r?$", headers):
        raise ValueError("selected engine/client MIME differs")
    return action


def engine_messages(debug: bytes, uri: str) -> tuple[list[str], list[int]]:
    # The debug producer supplies one engine transaction for this exact URI.
    lines = []
    transaction_ids = set()
    for line in debug.decode().splitlines():
        match = re.fullmatch(r"\[([^\]]+)\] \[([^\]]+)\] \[\d+\] (.*)", line, re.ASCII)
        if match and match[2] == uri:
            transaction_ids.add(match[1])
            lines.append(match[3])
    if len(transaction_ids) != 1 or not lines:
        raise ValueError("engine transaction binding missing or ambiguous")
    if any("not marked to be inspected" in line for line in lines):
        raise ValueError("engine skipped response MIME")
    append_sizes = [int(match[1]) for line in lines
                    if (match := re.fullmatch(r"Appending response body: (\d+) bytes\. Limit set to: 8", line, re.ASCII))]
    if not append_sizes or not any(line.startswith("Starting phase RESPONSE_BODY.") for line in lines):
        raise ValueError("native engine append or P4 evaluation missing")
    return lines, append_sizes


def verify_partial_rule(lines: list[str]) -> None:
    rule_start = '(Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.'
    try:
        index = lines.index(rule_start)
    except ValueError as exc:
        raise ValueError("partial tail rule was not evaluated") from exc
    target = 'Target value: "first-by" (Variable: RESPONSE_BODY)'
    returned = 'Rule returned 0.'
    target_lines = [line for line in lines if line.startswith('Target value:') and '(Variable: RESPONSE_BODY)' in line]
    return_lines = [line for line in lines if line.startswith('Rule returned ')]
    if (sum('(Rule: 2190405)' in line for line in lines) != 1
            or target_lines != [target] or return_lines != [returned]
            or lines[index + 1:index + 3] != [target, returned]):
        raise ValueError("engine did not evaluate exactly the eight-byte prefix without tail match")


def verify_partial(body: bytes, lines: list[str], records: list[dict]) -> int:
    if body != PARTIAL_BODY or not any("limit is marked to process partial" in line for line in lines):
        raise ValueError("partial full entity or native limit action missing")
    verify_partial_rule(lines)
    if records:
        raise ValueError("partial emitted an unexpected intervention")
    return 8


def verify_reject(body: bytes, lines: list[str], records: list[dict], uri: str) -> None:
    if body != REJECT_BODY or not any("limit is marked to reject" in line for line in lines):
        raise ValueError("Reject leaked original entity or native action missing")
    if len(records) != 1:
        raise ValueError("native uncommitted Reject event missing")
    required = {"event": "body_limit", "uri": uri, "body_limit_outcome": "reject",
                "actual_action": "deny", "http_status": 403, "response_committed": False,
                "eos_seen": True}
    row = records[0]
    if not all(type(row.get(key)) is type(value) and row.get(key) == value for key, value in required.items()):
        raise ValueError("native uncommitted Reject event missing")
    # Reject proves refusal of the offered chunk; the native counters do not
    # report an engine-inspected prefix, so no count is invented here.


def verify_within_limit(mode: str, body: bytes, lines: list[str], append_sizes: list[int], records: list[dict]) -> int:
    expected = b"01234567" if mode == "at" else b"0123456"
    if body != expected or append_sizes != [len(expected)] or records:
        raise ValueError("within-limit entity, append or intervention differs")
    if any("bigger than the maximum expected" in line for line in lines):
        raise ValueError("within-limit native engine rejected response")
    return len(expected)


def verify(mode: str, *, uri: str, rules: bytes, debug: bytes, headers: bytes,
           body: bytes, events: bytes, client_exit: int, status: int) -> dict:
    if mode not in URI or uri != URI[mode] or client_exit != 0:
        raise ValueError("limit case identity or client completion differs")
    action = verify_rules(mode, rules, headers, status)
    lines, append_sizes = engine_messages(debug, uri)
    records = [json.loads(line) for line in events.splitlines() if line.strip()]
    if not all(isinstance(row, dict) for row in records):
        raise ValueError("native intervention record is not an object")
    if mode == "partial":
        inspected = verify_partial(body, lines, records)
    elif mode == "reject":
        verify_reject(body, lines, records, uri)
        inspected = None
    else:
        inspected = verify_within_limit(mode, body, lines, append_sizes, records)
    return {"schema_version": 1, "case": mode, "uri": uri, "status": status,
            "client_exit": client_exit, "client_bytes": len(body), "engine_limit": 8,
            "limit_action": action, "engine_inspected_prefix_bytes": inspected,
            "engine_transaction_count": 1, "body_sha256": hashlib.sha256(body).hexdigest(),
            "status_result": "PASS"}


def canonical_directory(path: Path) -> Path:
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError("case authority is not a canonical absolute directory")
    return path


def authority_root(selected_root: Path) -> Path:
    authority_value = os.environ.get(AUTHORITY_ENV)
    anchor_value = os.environ.get("VERIFIED_RUN_ROOT")
    if not authority_value or not anchor_value:
        raise ValueError("launcher authority and verified run anchor are required")
    anchor = canonical_directory(Path(anchor_value))
    if anchor == Path(anchor.anchor):
        raise ValueError("filesystem root cannot be the verified run anchor")
    authority = canonical_directory(Path(authority_value))
    if authority == anchor or not authority.is_relative_to(anchor):
        raise ValueError("case authority is not a strict child of the verified run anchor")
    if selected_root != authority:
        raise ValueError("CLI case root differs from launcher authority")
    return authority


def case_path(root: Path, path: Path | None) -> Path:
    if path is None or not path.is_absolute() or ".." in path.parts:
        raise ValueError("limit evidence escaped case root")
    relative = path.relative_to(root)
    if not path.resolve().is_relative_to(root):
        raise ValueError("limit evidence escaped case root")
    if any(parent.is_symlink() for parent in (path, *path.parents) if parent.is_relative_to(root)):
        raise ValueError("limit evidence symlink")
    return root / relative


def evidence_paths(args: argparse.Namespace, root: Path) -> dict[str, Path]:
    names = ["rules", "debug", "headers", "body", "events", "output"]
    if args.mode == "partial":
        names.extend(("prefix", "paused", "release"))
    return {name: case_path(root, getattr(args, name)) for name in names}


def open_directory(root: Path) -> int:
    directory_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in root.parts[1:]:
            child_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = child_fd
    except OSError:
        os.close(directory_fd)
        raise
    return directory_fd


def write_proof(root: Path, output: Path, result: dict) -> None:
    # Open each directory beneath the admitted root without following symlinks.
    # The final filename is fixed; CLI text never selects the file being opened.
    output = case_path(root, output)
    relative = output.relative_to(root)
    if relative.name != "engine-limit-proof.json":
        raise ValueError("unexpected limit proof filename")
    directory_fd = open_directory(root)
    try:
        for part in relative.parts[:-1]:
            child_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = child_fd
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        file_fd = os.open("engine-limit-proof.json", flags, 0o600, dir_fd=directory_fd)
        with os.fdopen(file_fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
    finally:
        os.close(directory_fd)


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
        root = authority_root(args.root)
        paths = evidence_paths(args, root)
        raw = {name: path.read_bytes() if path.exists() else b"" for name, path in paths.items() if name != "output"}
        result = verify(args.mode, uri=args.uri, client_exit=args.client_exit, status=args.status,
                        **{name: raw[name] for name in ("rules", "debug", "headers", "body", "events")})
        if args.mode == "partial":
            verify_timing(raw["prefix"], raw["paused"], args.prefix.stat().st_mtime_ns,
                          args.release.stat().st_mtime_ns)
            result["first_byte_before_upstream_eos"] = True
        result["artifacts"] = {name: {"path": str(paths[name]), "sha256": hashlib.sha256(data).hexdigest()}
                               for name, data in raw.items()}
        write_proof(root, paths["output"], result)
    except (ValueError, OSError, KeyError, TypeError, IndexError) as exc:
        parser.exit(1, "apache_engine_limit_proof: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
