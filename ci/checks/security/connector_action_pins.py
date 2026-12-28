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
    ".github/actions/connector-ci/test-nginx-exact-head/nginx-exact-head/action.yml": {
        "baseline_sha256": "2fbf70e6497ca8d7b11ff322b8ccc8a17216db95b3d085d1b254e53c2a9dc0d5",
        "current_sha256": "054f91cb6cdc898a080ac79c905e8f503d62b901dba54993732245126ec839ac",
        "reason": "Carry the explicit source profile and place inventory output under the existing private runner-owned fixture while preserving runtime isolation, exact revision and selectors.",
        "change_record": "CR-20261228-nginx-inventory-reader-layout",
    },
    ".github/workflows/connector-trusted-lighttpd-namespace.yml": {
        "baseline_sha256": "e3ce730eac85162fcf68dfda70ecf6f84407cee5469dc72f332761c1df0b824f",
        "current_sha256": "1da61526058b9e236f7f0c4b110888cfa397eef09c936ed6973caf01f1a490dc",
        "reason": "Reject candidate symlinks before trusted checkout and keep candidate Python imports outside the verified Framework subtree.",
        "change_record": "CR-20261212-offline-provenance-and-subcases",
    },
    ".github/actions/connector-ci/quick-framework-check/quick-check/action.yml": {
        "baseline_sha256": "8b3ffdefc58a7a729e1183e2ea8373ef8a837dd22e04cb267017db8db7675ecb",
        "current_sha256": "7debcbce070b0ffa06a6708f5ad2268798b8cef88e814e2c433148b6e7bb8bb0",
        "reason": "Verify Connector matrix outputs in a private exact-revision checkout before source checks.",
        "change_record": "20261130-02-isolate-connector-matrix-checks",
    },
    ".github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml": {
        "baseline_sha256": "ee594515c0485bdfe396bc104434f6b843bc77791da07cf9a09556b079551c7d",
        "current_sha256": "ef666c21eae5bfcc29ed0dcd744c4aa55560fef177affcd0d5bd0854d6c0a267",
        "reason": "Aggregate only the selected native connector profile while retaining exact action pins and invocation-local evidence paths.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml": {
        "baseline_sha256": "8e3b30d2fadb3ff858dd2d75dc55f0af48109696f6786c2fbdbcf3e27812cd41",
        "current_sha256": "f37ed00e70f05bec2fdda0fe34dca61a623aafd7db2e7268adf2e5cb6d0b887b",
        "reason": "Build and test the four native No-CRS host routes with the existing pinned provisioning and checkout controls.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/reusable-five-connectors-profile/resolve-profile/action.yml": {
        "baseline_sha256": "9f5fb5ac38a7de64b967ffbef083bab9dc7556d12c0ffce5c3596ba7b15b7e75",
        "current_sha256": "ac2453e53f85fd7c73d097626bb92af8e5be6c7157ef0cc123b6b483628a6ab5",
        "reason": "Resolve the selected four-native-connector profile without admitting retired external host routes.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/test-connectors-with-crs-no-mrts/aggregate-with-crs-no-mrts/action.yml": {
        "baseline_sha256": "00d7026f0d1d807f45883d3bfca1e7ab6afad7d4fa9971f4bcff7850e13e812b",
        "current_sha256": "0a5246728a92e0d1277d45d9ce1222aff8d225d1c09f5f710be6e7ea1b3666d0",
        "reason": "Aggregate the scoped native CRS receipts and explicit blocked rows without accepting external-route evidence.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/test-connectors-with-crs-no-mrts/connector-mode/action.yml": {
        "baseline_sha256": "748352eec501d6c8220cb64b405ebbd5ba1e6e2aa10d265d59610894685372c3",
        "current_sha256": "42059a37b06afa405d2ff5fc1331a50bb506bd07da92b10511935c0d30e77a2f",
        "reason": "Run only native Apache and patched-lighttpd CRS modes while retaining bounded failure diagnostics and pinned actions.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/test-haproxy/haproxy-structure/action.yml": {
        "baseline_sha256": "f02d66fca9774d7e5f05f015b1d16234c564724fe78fe365786bfe62917dd660",
        "current_sha256": "8db4e858603d26f0a0ef294e7369ca634dfcec78530030c5de6ea799f7d5caf1",
        "reason": "Run the native HAProxy HTX structure and preflight checks without retired SPOP routes.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/test-lighttpd/lighttpd-contract/action.yml": {
        "baseline_sha256": "8b7895c9b732826d8a3401b968960e2e07fb688d0258694dd1d657fc181e3048",
        "current_sha256": "5235c2906c0d05eff4e67e85b5f1022b96b1ef12227eb6fc98176e824a7ab18c",
        "reason": "Retain patched native lighttpd structure checks without an undefined active test group.",
        "change_record": "CR-20261220-native-framework-scope",
    },
    ".github/actions/connector-ci/open-connectors-smoke/open-connectors-smoke/action.yml": {
        "baseline_sha256": "e9e165a97f5e19c3f538a3a35de6c51757b596f6a31280edb481aea4c2dcb91e",
        "current_sha256": "a56c86280cc5d8c51864356028cb28d5a34e57a63f4ff7941b0c158cf40bfed7",
        "reason": "Remove retired Envoy/Traefik provisioning, probes and result rows while preserving native lighttpd diagnostics and all CI trust checks.",
        "change_record": "CR-20261222-retire-envoy-traefik"
    },
}

REVIEWED_RETIRED_SOURCES = {
    ".github/actions/connector-ci/test-envoy/envoy-contract/action.yml": {
        "baseline_sha256": "eaf55bc2bcece05ccd2eab257a675c3e087feed14e58b2635d2ca29b3d4d7430",
        "reason": "Retired Envoy/Traefik-only action; the exact historical authority remains immutable.",
        "change_record": "CR-20261222-retire-envoy-traefik"
    },
    ".github/actions/connector-ci/test-traefik/traefik-contract/action.yml": {
        "baseline_sha256": "9d98db46d3990fd4f8ed919825d8678a849f11add5ed848765b11de9f02d4efa",
        "reason": "Retired Envoy/Traefik-only action; the exact historical authority remains immutable.",
        "change_record": "CR-20261222-retire-envoy-traefik"
    }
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


def _validate_retired_source(root: Path, relative: str, retirement, lock, text):
    if text is not None:
        raise ValueError("retired integration source has no current content")
    if lock["sources"][relative] != retirement["baseline_sha256"]:
        raise ValueError("retired integration baseline differs from immutable authority")
    path = root
    for part in Path(relative).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("retired integration source was reintroduced through a symlink")
    if path.exists():
        raise ValueError("retired integration source was reintroduced")


def validate_source(root: Path, relative: str, text: str | None = None):
    """Fail closed for unknown paths, changed trust boundaries or action pins."""
    try:
        lock = load_lock(root)
        if relative not in lock["sources"]:
            raise ValueError("source is outside the closed integration registry")
        retirement = REVIEWED_RETIRED_SOURCES.get(relative)
        if retirement is not None:
            _validate_retired_source(root, relative, retirement, lock, text)
            return []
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
