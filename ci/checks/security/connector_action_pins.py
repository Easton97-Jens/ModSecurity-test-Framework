"""Closed migration authority for preserved connector integration sources.

The snapshot is Framework-owned. It never reads a Connector checkout. Native
Framework maintenance cannot repin these sources under its different lock.
Whole-source digests retain the reviewed jobs, credentials, runner labels,
conditions and shell boundaries instead of exempting them from inspection.
Explicit Framework-owned current-source amendments retain their immutable
migration anchor and require exact replacement bytes, never a path exemption.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat

LOCK = "ci/tooling/connector-actions.lock.json"
AUTHORITY = {"repository": "Easton97-Jens/ModSecurity-conector",
             "revision": "ec18f9e92286379a2410e917f76e6a5502675804",
             "path": "ci/tooling/security-tools.lock.yml",
             "sha256": "ad2b62a5d698ba7211a02df8b0239b7d0be7b105e2154fef738d96242aeb7f64"}
ACTION_RECORDS_SHA256 = "3830ab9e7242edf449b834f83b08b0e862e601d7ac7ec6586bf4ea1490b9b240"
SOURCES_SHA256 = "8b547af9b90cf5a93ed4c58ca7584308f84251ae02ccbfbed50411e036b0586b"
REVIEWED_CURRENT_SOURCE_AMENDMENTS = {
    ".github/actions/connector-ci/test-haproxy/haproxy-structure/action.yml": {
        "baseline_sha256": "f02d66fca9774d7e5f05f015b1d16234c564724fe78fe365786bfe62917dd660",
        "current_sha256": "53b7f5b96067957721a54463cd67b5768191318cb5f0345bcf635bb7514add7e",
        "reason": "User-directed SPOP retirement removes its active checks and examples; retained HTX source, byte, owner and cleanup tests select the checked-in direct HTX configuration. Action references and the immutable migration anchor are unchanged.",
        "change_record": "CR-20261222-rust-workspace-support",
    },
    ".github/workflows/connector-trusted-lighttpd-namespace.yml": {
        "baseline_sha256": "e3ce730eac85162fcf68dfda70ecf6f84407cee5469dc72f332761c1df0b824f",
        "current_sha256": "1da61526058b9e236f7f0c4b110888cfa397eef09c936ed6973caf01f1a490dc",
        "reason": "Reject all candidate symlinks before trusted checkout, exclude only the verified Framework subtree from the final scan, and prevent candidate-directory Python imports.",
        "change_record": "CR-20261212-offline-provenance-and-subcases",
    },
    ".github/actions/connector-ci/quick-framework-check/quick-check/action.yml": {
        "baseline_sha256": "8b3ffdefc58a7a729e1183e2ea8373ef8a837dd22e04cb267017db8db7675ecb",
        "current_sha256": "7debcbce070b0ffa06a6708f5ad2268798b8cef88e814e2c433148b6e7bb8bb0",
        "reason": "Verify Connector matrix outputs in a private exact-revision checkout before source checks.",
        "change_record": "20261130-02-isolate-connector-matrix-checks",
    },
    ".github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml": {
        "baseline_sha256": "8e3b30d2fadb3ff858dd2d75dc55f0af48109696f6786c2fbdbcf3e27812cd41",
        "current_sha256": "f63cd3940fce5a47b02fa39f779e7025d979f853c3b527a8be037cb7a7216b47",
        "reason": "Export pinned libModSecurity paths from the invocation-local No-CRS provisioning snapshot,"
        " give the native lighttpd build its staged source and build trees, and admit the NGINX"
        " native-module row of the extended closed No-CRS profile; retain CR/LF rejection"
        " using shell syntax supported by the static Python contract parser.",
        "change_record": "CR-20261215-maintenance-validator-repair",
    },
    ".github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml": {
        "baseline_sha256": "ee594515c0485bdfe396bc104434f6b843bc77791da07cf9a09556b079551c7d",
        "current_sha256": "bb7f4fb8d69b8456b08e73a2d51c0ab83c72fbc5a25dfa978dc4e82e38d924d4",
        "reason": "Derive the expected five-profile artifact count from the emitted profile connector"
        " list instead of the historical literal five, so the extended closed profile aggregates"
        " every admitted row.",
        "change_record": "CR-20261214-framework-ci-schedules",
    },
    ".github/actions/connector-ci/test-connectors-with-crs-no-mrts/connector-mode/action.yml": {
        "baseline_sha256": "748352eec501d6c8220cb64b405ebbd5ba1e6e2aa10d265d59610894685372c3",
        "current_sha256": "44f207ba4d8d1b7e4e8a51a351c16613a566a21bb4a0c8ad00a0ebe24bb6654a",
        "reason": "Retain bounded Apache build diagnostics in the existing failure-only upload.",
        "change_record": "20261106-01-protocol-acceptance-preparation",
    },
}
WORKFLOWS = frozenset({"connector-nginx-root-broker-historical.yml",
    "connector-protected-nginx-exact-head.yml", "connector-protected-nginx-root-broker-caller.yml",
    "connector-trusted-lighttpd-namespace.yml"})
HISTORICAL_WORKFLOW = "Easton97-Jens/ModSecurity-conector/.github/workflows/nginx-root-broker.yml@8ae707d72f1a8acb25d239e55e28a73cbc7522b1"

def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def _read(root: Path, relative: str) -> bytes:
    if relative.startswith("/") or any(part in ("", ".", "..") for part in relative.split("/")):
        raise ValueError("integration source path escapes its fixed owner")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = relative.split("/")
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        child = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(child, "rb") as stream:
            identity = os.fstat(stream.fileno())
            if not stat.S_ISREG(identity.st_mode) or identity.st_size > 1024 * 1024:
                raise ValueError("integration source is not bounded regular data")
            body = stream.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise ValueError("integration source exceeds bound")
        return body
    finally:
        os.close(descriptor)

def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate integration authority key")
        value[key] = item
    return value

def load_lock(root: Path):
    value = json.loads(_read(root, LOCK), object_pairs_hook=_unique)
    if (set(value) != {"schema_version", "authority", "actions", "sources"}
            or type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["authority"] != AUTHORITY
            or _digest(value["actions"]) != ACTION_RECORDS_SHA256
            or _digest(value["sources"]) != SOURCES_SHA256):
        raise ValueError("integration authority differs from the reviewed immutable migration snapshot")
    return value

def current_source_digest(lock, relative):
    expected = lock["sources"][relative]
    amendment = REVIEWED_CURRENT_SOURCE_AMENDMENTS.get(relative)
    if amendment is not None:
        if amendment["baseline_sha256"] != expected:
            raise ValueError("integration amendment baseline differs from immutable migration source")
        expected = amendment["current_sha256"]
    return expected


def validate_source(root: Path, relative: str, text: str | None = None):
    """Fail closed for unknown paths, changed trust boundaries or action pins."""
    try:
        lock = load_lock(root)
        if relative not in lock["sources"]:
            raise ValueError("source is outside the closed integration registry")
        body = _read(root, relative)
        if text is not None and body != text.encode():
            raise ValueError("integration source changed during inspection")
        expected = current_source_digest(lock, relative)
        if hashlib.sha256(body).hexdigest() != expected:
            raise ValueError("integration source differs from its reviewed migration contract")
        # These exact source bytes are authenticated above. Their reviewed uses
        # entries are literal block scalars, so bootstrap validation needs no YAML
        # package before CI installs its development dependencies.
        for item in re.findall(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", body.decode(), re.MULTILINE):
            if item == HISTORICAL_WORKFLOW or item == "$/.github/actions/connector-context":
                continue
            match = re.fullmatch(r"([^@]+)@([a-f0-9]{40})", item)
            if match is None:
                raise ValueError("unknown integration source reference")
            record = lock["actions"].get(match[1])
            if record is None or record["sha"] != match[2]:
                raise ValueError("integration action does not match its immutable authority")
        return []
    except (OSError, ValueError, TypeError) as error:
        return [f"{relative}: connector integration contract: {error}"]
