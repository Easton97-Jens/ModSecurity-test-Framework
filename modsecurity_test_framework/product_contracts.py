"""Explicit, commit-authenticated product contracts and complete source closures.

A source snapshot identifies admitted inputs; it is never host acceptance.
The legacy catalogue is untouched; no missing-source or Cargo-based fallback exists.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tomllib

from .connector_context import ConnectorContext


LEGACY_CONTRACT = "legacy-c"
RUST_CONTRACT = "rust-product-v1"
CONTRACT_PATH = "connector_suite/config/testing/product-contracts/rust-product-v1.json"
RUST_INVENTORY_PATH = "connector_suite/config/testing/active-cases.rust-v1.json"
SOURCE_MAP_PATH = "connector_suite/source-map.json"
FRAMEWORK_MOUNT = "modules/ModSecurity-test-Framework"
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
WORKSPACE_MEMBERS = (
    "modsecurity-rs", "modsecurity-core", "modsecurity-connectors/apache",
    "modsecurity-connectors/engvoyext_proc", "modsecurity-connectors/haproxy",
    "modsecurity-connectors/lighttpd", "modsecurity-connectors/native-engine",
    "modsecurity-connectors/nginx", "modsecurity-connectors/traefik",
    "modsecurity-connectors/ext_authz",
)
PRODUCT_SCOPES = ("modsecurity-core", "modsecurity-rs", "modsecurity-connectors",
                  "ci", ".github/workflows", "scripts", "tests")
REQUIRED_FILES = ("Cargo.toml", "Cargo.lock", "Makefile", "rust-toolchain.toml",
                  ".python-version", ".github/actionlint.yaml", ".gitattributes", ".gitignore", ".gitmodules",
                  "driver.py", "driver_extended.py", ".github/dependabot.yml", ".github/ISSUE_TEMPLATE/config.yml",
                  ".gitleaksignore", ".go-version", "sonar-project.properties")
ABSENT_CARGO_CONFIGS = (".cargo/config", ".cargo/config.toml")
RUST_SCENARIOS = ("valid-length", "duplicate-length", "overflow-length")
CORE_CASES = (
    "common.header-valid-length.case",
    "common.header-duplicate-length.case",
    "workflow-fixture.insecure.case",
    "workflow-fixture.safe.case",
    "workflow-fixture.permission-unsafe.case",
    "workflow-fixture.permission-safe.case",
    "supply.source_hash_failure_prevents_backend_or_target_installation.case",
    "supply.archive_parent_traversal_is_rejected_before_extraction.case",
    "supply.writable_ancestor_cannot_hide_behind_private_build_root.case",
    "runtime-path.python-allowed.case",
    "runtime-path.python-blocked.case",
    "runtime-path.shell-allowed.case",
    "runtime-path.shell-blocked.case",
)
SPECIALIST_CASES = ("rust.common.header-overflow-length.case",)
VECTOR_PATH = "connector_suite/modsecurity_connector_tests/active_header_case.c"
VECTOR_SHA256 = "5726be75b5c2d652ad308c91c1f5909aa903c27b27a58435dc173756ecc83134"


class ProductContractError(ValueError):
    """The selected product contract or its complete source closure is invalid."""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProductContractError("duplicate product-contract JSON key")
        result[key] = value
    return result


def _json(data: bytes):
    if len(data) > MAX_JSON_BYTES:
        raise ProductContractError("product contract exceeds its bounded size")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ProductContractError("product contract requires bounded strict UTF-8 JSON") from error


def _keys(value, expected, label):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ProductContractError(label + " requires its closed schema")


def _relative(value: str) -> str:
    if (not isinstance(value, str) or not value or "\\" in value or
            any(ord(c) < 32 or ord(c) == 127 for c in value) or
            PurePosixPath(value).is_absolute() or
            any(part in ("", ".", "..") for part in value.split("/"))):
        raise ProductContractError("source requires a canonical contained relative path")
    return value


def _paths(value, label) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ProductContractError(label + " requires a nonempty explicit path list")
    result = tuple(_relative(path) for path in value)
    if len(result) != len(set(result)):
        raise ProductContractError(label + " has duplicate or ambiguous ownership")
    return result


def _under(name: str, scope: str) -> bool:
    return name == scope or name.startswith(scope + "/")


def _git(root: Path, *arguments: str) -> bytes:
    from . import connector_integration as integration
    try:
        result = integration.git(root, "--literal-pathspecs", *arguments)
    except integration.IntegrationError as error:
        raise ProductContractError("cannot authenticate product-contract Git identity") from error
    if len(result) > MAX_SOURCE_BYTES:
        raise ProductContractError("product-contract Git response exceeds its bound")
    return result


def _authenticated_entry(root: Path, revision: str, relative: str):
    """Use the existing native Git object-authentication primitive at every ancestor."""
    from . import connector_integration as integration
    try:
        commit = integration.raw_object(root, revision, "commit")
        first = commit.split(b"\n", 1)[0]
        if re.fullmatch(rb"tree [a-f0-9]{40}", first) is None:
            raise ProductContractError("selected commit lacks its authenticated root tree")
        identity = first[5:].decode()
        for index, part in enumerate(_relative(relative).split("/")):
            entries = integration.tree_entries(integration.raw_object(root, identity, "tree"))
            selected = [(mode, oid) for mode, name, oid in entries if name == part]
            if len(selected) != 1:
                raise ProductContractError("required source is absent or ambiguous in its authenticated tree: " + relative)
            mode, identity = selected[0]
            if index != len(relative.split("/")) - 1 and mode != "40000":
                raise ProductContractError("source ancestor is not an authenticated directory")
        return mode, identity
    except integration.IntegrationError as error:
        raise ProductContractError("native Git could not authenticate the selected source object") from error


def _parent_tree_entries(root: Path, revision: str) -> dict[str, tuple[str, str]]:
    """Authenticate Parent metadata completely, never traversing a gitlink owner."""
    from . import connector_integration as integration
    try:
        commit = integration.raw_object(root, revision, "commit")
        first = commit.split(b"\n", 1)[0]
        if re.fullmatch(rb"tree [a-f0-9]{40}", first) is None:
            raise ProductContractError("product commit lacks its authenticated root tree")
        result, pending = {}, [("", first[5:].decode(), 0)]
        while pending:
            prefix, identity, depth = pending.pop()
            if depth > 64 or len(result) > 4096:
                raise ProductContractError("Parent metadata exceeds its bounded source closure")
            for mode, name, oid in integration.tree_entries(integration.raw_object(root, identity, "tree")):
                path = prefix + name
                result[path] = (mode, oid)
                if mode == "40000":
                    pending.append((path + "/", oid, depth + 1))
                elif mode == "160000" and path != FRAMEWORK_MOUNT:
                    raise ProductContractError("Parent metadata contains an unapproved gitlink owner")
        return result
    except integration.IntegrationError as error:
        raise ProductContractError("native Git could not authenticate Parent source membership") from error


def _rust_input(name: str) -> bool:
    return (Path(name).suffix == ".rs" or Path(name).name in {"Cargo.toml", "Cargo.lock"} or
            name in {".cargo/config", ".cargo/config.toml"} or
            name.endswith(("/.cargo/config", "/.cargo/config.toml")))


def _root_committed_sources(contract, *, include_blobs: bool):
    from . import connector_integration as integration
    root = contract.context.connector
    entries = _parent_tree_entries(root, contract.context.revision)
    result = {}
    for scope in PRODUCT_SCOPES:
        if entries.get(scope, (None,))[0] != "40000":
            raise ProductContractError("product scope is not an authenticated directory")
    for name in REQUIRED_FILES:
        if entries.get(name, (None,))[0] not in {"100644", "100755"}:
            raise ProductContractError("required product file is not an authenticated regular blob")
    for name, (mode, oid) in entries.items():
        declared = name in REQUIRED_FILES or any(_under(name, scope) for scope in PRODUCT_SCOPES)
        if mode == "40000":
            continue
        if declared:
            if mode not in {"100644", "100755"}:
                raise ProductContractError("product source tree contains a foreign or special source: " + name)
            result[name] = (mode, oid)
        elif _rust_input(name):
            raise ProductContractError("unregistered Rust/Cargo input in authenticated Parent tree: " + name)
    if set(result) != set(contract.source_paths):
        raise ProductContractError("product commit membership differs from the reviewed Rust source closure")
    if not include_blobs:
        return tuple((name, mode, oid) for name, (mode, oid) in sorted(result.items()))
    try:
        blobs, total, records = {}, 0, []
        for name, (mode, oid) in sorted(result.items()):
            if oid not in blobs:
                blob = integration.raw_object(root, oid, "blob")
                total += len(blob)
                if total > 64 * 1024 * 1024:
                    raise ProductContractError("product sources exceed their aggregate bound")
                blobs[oid] = (_digest(blob), len(blob))
            digest, size = blobs[oid]
            records.append((name, mode, oid, digest, size))
        return tuple(records)
    except integration.IntegrationError as error:
        raise ProductContractError("native Git could not authenticate the product source closure") from error


def _directory(root: Path, relative: str = "") -> int:
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in relative.split("/") if relative else ():
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read(root: Path, relative: str) -> tuple[bytes, os.stat_result]:
    _relative(relative)
    path = PurePosixPath(relative)
    directory = descriptor = None
    try:
        parent = path.parent.as_posix()
        directory = _directory(root, "" if parent == "." else parent)
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            before = os.fstat(stream.fileno())
            owner_allowed = before.st_uid in {0, os.geteuid()}
            if not owner_allowed and os.fstatvfs(stream.fileno()).f_flag & os.ST_RDONLY:
                from . import connector_integration as integration
                source_directory = _directory(integration.physical_directory(root))
                try:
                    owner_allowed = before.st_uid == integration._readonly_directory_owner(source_directory)
                finally:
                    os.close(source_directory)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                    not owner_allowed or before.st_mode & 0o022 or
                    before.st_size > MAX_SOURCE_BYTES):
                raise ProductContractError("source must be an owned bounded single-link regular file: " + relative)
            data = stream.read(MAX_SOURCE_BYTES + 1)
            after = os.fstat(stream.fileno())
        def identity(st):
            return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                    st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if len(data) > MAX_SOURCE_BYTES or identity(before) != identity(after) or len(data) != after.st_size:
            raise ProductContractError("source changed while being admitted: " + relative)
        return data, after
    except OSError as error:
        raise ProductContractError("source requires existing non-symlink regular paths: " + relative) from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if directory is not None:
            os.close(directory)


def _walk(root: Path, relative: str) -> tuple[str, ...]:
    try:
        descriptor = _directory(root, relative)
        try:
            rows = sorted((entry.name, os.stat(entry.name, dir_fd=descriptor, follow_symlinks=False))
                          for entry in os.scandir(descriptor))
        finally:
            os.close(descriptor)
        names = []
        for name, metadata in rows:
            path = relative + "/" + name if relative else name
            if stat.S_ISDIR(metadata.st_mode):
                names.extend(_walk(root, path))
            elif stat.S_ISREG(metadata.st_mode):
                names.append(path)
            else:
                raise ProductContractError("scope contains a symlink or special source: " + path)
        return tuple(names)
    except OSError as error:
        raise ProductContractError("source scope requires physical nofollow directories: " + relative) from error


def _identity(context: ConnectorContext) -> tuple[str, str]:
    if not isinstance(context, ConnectorContext):
        raise ProductContractError("product contract requires the explicit authenticated connector context")
    for root in (context.connector, context.tests):
        if not root.is_absolute() or root.resolve(strict=True) != root:
            raise ProductContractError("product-contract checkout paths must be physical and absolute")
    product = _git(context.connector, "rev-parse", "--show-toplevel", "HEAD").decode().splitlines()
    framework = _git(context.tests, "rev-parse", "--show-toplevel", "HEAD").decode().splitlines()
    if product != [str(context.connector), context.revision] or len(framework) != 2 or framework[0] != str(context.tests):
        raise ProductContractError("product-contract checkout revision does not match admission")
    if any(re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", rev) is None
           for rev in (context.revision, framework[1])):
        raise ProductContractError("product contract requires exact Git revisions")
    row = _git(context.connector, "ls-tree", "HEAD", "--", FRAMEWORK_MOUNT)
    match = re.fullmatch(rb"160000 commit ([a-f0-9]{40}(?:[a-f0-9]{24})?)\t" + FRAMEWORK_MOUNT.encode() + rb"\n", row)
    if match is None:
        raise ProductContractError("product contract requires the recorded immutable Framework gitlink")
    recorded = match[1].decode()
    if _authenticated_entry(context.connector, context.revision, FRAMEWORK_MOUNT) != ("160000", recorded):
        raise ProductContractError("recorded Framework identity differs from authenticated Parent tree")
    if context.connector == context.tests or any(context.tests.is_relative_to(context.connector / scope)
                                               for scope in PRODUCT_SCOPES):
        raise ProductContractError("product and Framework source ownership must be disjoint")
    return framework[1], recorded


def _framework_blob(context: ConnectorContext, revision: str, path: str) -> bytes:
    row = _git(context.tests, "ls-tree", revision, "--", path)
    if re.fullmatch(rb"100644 blob [a-f0-9]{40}(?:[a-f0-9]{24})?\t" + re.escape(path.encode()) + rb"\n", row) is None:
        raise ProductContractError("contract input must be a regular authenticated Framework commit blob: " + path)
    from . import connector_integration as integration
    mode, identity = _authenticated_entry(context.tests, revision, path)
    if mode != "100644":
        raise ProductContractError("Framework contract requires an authenticated regular source blob")
    try:
        committed = integration.raw_object(context.tests, identity, "blob")
    except integration.IntegrationError as error:
        raise ProductContractError("Framework contract blob failed native object authentication") from error
    current, metadata = _read(context.tests, path)
    if stat.S_IMODE(metadata.st_mode) != 0o644 or current != committed:
        raise ProductContractError("Framework contract bytes differ from the selected immutable commit: " + path)
    return current


@dataclass(frozen=True)
class ProductContract:
    id: str
    context: ConnectorContext
    framework_revision: str
    recorded_framework_revision: str
    registry_bytes: bytes = b""
    inventory_bytes: bytes = b""
    source_map_bytes: bytes = b""
    source_paths: tuple[str, ...] = ()
    required_core_case_ids: tuple[str, ...] = ()
    specialist_case_ids: tuple[str, ...] = ()
    combination_mode: str = "source-only"
    standard_combination: bool = False
    development_framework_revision: str | None = None
    committed_sources: tuple[tuple[str, str, str, str, int], ...] = ()

    @property
    def inventory_path(self) -> Path:
        relative = RUST_INVENTORY_PATH if self.id == RUST_CONTRACT else "connector_suite/config/testing/active-cases.json"
        return self.context.tests / relative


@dataclass(frozen=True)
class ProductSource:
    owner: str
    path: str
    mode: int
    size: int
    sha256: str
    uid: int
    git_oid: str | None = None


def resolve_product_contract(context: ConnectorContext, expected_id: str) -> ProductContract:
    """Resolve exactly one caller-selected contract; never infer or fall back."""
    if expected_id not in (LEGACY_CONTRACT, RUST_CONTRACT):
        raise ProductContractError("unknown or ambiguous product contract")
    framework, recorded = _identity(context)
    if expected_id == LEGACY_CONTRACT:
        return ProductContract(LEGACY_CONTRACT, context, framework, recorded)
    raw = _framework_blob(context, framework, CONTRACT_PATH)
    value = _json(raw)
    _keys(value, {"schema_version", "product_contract_id", "inventory_path", "source_policy",
                  "required_core_case_ids", "allowed_specialist_case_ids", "original_vector"}, "product contract")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["product_contract_id"] != RUST_CONTRACT or value["inventory_path"] != RUST_INVENTORY_PATH):
        raise ProductContractError("product contract has an unsupported identity or canonical inventory")
    policy = value["source_policy"]
    _keys(policy, {"scopes", "required_files", "workspace_members", "expected_absent", "paths"}, "source policy")
    for key, approved in (("scopes", PRODUCT_SCOPES), ("required_files", REQUIRED_FILES),
                          ("workspace_members", WORKSPACE_MEMBERS), ("expected_absent", ABSENT_CARGO_CONFIGS)):
        if _paths(policy[key], key) != approved:
            raise ProductContractError("product contract differs from the closed Rust source policy: " + key)
    names = _paths(policy["paths"], "product sources")
    if set(REQUIRED_FILES) - set(names) or any(sum(_under(name, scope) for scope in PRODUCT_SCOPES) +
                                              (name in REQUIRED_FILES) != 1 for name in names):
        raise ProductContractError("product source ownership is missing, ambiguous or outside approved scopes")
    if value["required_core_case_ids"] != list(CORE_CASES) or value["allowed_specialist_case_ids"] != list(SPECIALIST_CASES):
        raise ProductContractError("product contract case authorization differs from its closed registry")
    if value["original_vector"] != {"path": VECTOR_PATH, "sha256": VECTOR_SHA256}:
        raise ProductContractError("Rust compatibility requires the unchanged original Common vector")
    vector, _ = _read(context.tests, VECTOR_PATH)
    if _digest(vector) != VECTOR_SHA256:
        raise ProductContractError("original Common vector source changed")
    return ProductContract(RUST_CONTRACT, context, framework, recorded, raw,
                           _framework_blob(context, framework, RUST_INVENTORY_PATH),
                           _framework_blob(context, framework, SOURCE_MAP_PATH), names, CORE_CASES, SPECIALIST_CASES)


def _contained_input(root: Path, manifest: str, value: str, paths: set[str], *, directory=False) -> str:
    if not isinstance(value, str) or not value or Path(value).is_absolute() or "\\" in value:
        raise ProductContractError("Cargo source path must be a contained bound input")
    candidate = (root / manifest).parent / value
    try:
        physical = candidate.resolve(strict=True)
        relative = physical.relative_to(root).as_posix()
    except (ValueError, OSError) as error:
        raise ProductContractError("Cargo source path escapes or lacks a bound product input") from error
    target = relative + "/Cargo.toml" if directory else relative
    # The complete nofollow snapshot separately proves every lexical component.
    if target not in paths or (directory and not physical.is_dir()):
        raise ProductContractError("Cargo source path requires a declared product source: " + target)
    lexical = Path(os.path.abspath(candidate))
    if lexical != physical:
        raise ProductContractError("Cargo source path must not contain symlink aliases")
    return target


def _manifest_paths(root: Path, names: set[str]) -> None:
    for manifest in sorted(name for name in names if name.endswith("Cargo.toml")):
        try:
            value = tomllib.loads(_read(root, manifest)[0].decode("utf-8"))
        except (UnicodeError, tomllib.TOMLDecodeError) as error:
            raise ProductContractError("product Cargo manifest is invalid") from error
        if manifest == "Cargo.toml":
            members = value.get("workspace", {}).get("members")
            if not isinstance(members, list) or sorted(members) != sorted(WORKSPACE_MEMBERS):
                raise ProductContractError("Rust workspace must contain exactly the ten approved members")
        package = value.get("package", {})
        build = package.get("build") if isinstance(package, dict) else None
        if build is not None and build is not False:
            _contained_input(root, manifest, build, names)
        def dependencies(node, active=False):
            if not isinstance(node, dict):
                return
            if active and "path" in node:
                _contained_input(root, manifest, node["path"], names, directory=True)
            for key, item in node.items():
                dependencies(item, active or key in {"dependencies", "build-dependencies", "dev-dependencies", "patch", "replace"})
        dependencies(value)


def _extra_build_sources(root: Path, declared: set[str]) -> None:
    excluded = {".git", ".codex", ".agents", ".aws"}
    references = {"docs", "reports", "licenses", "common", "connectors"}
    suffixes = {".rs", ".py", ".sh", ".mk", ".toml", ".yml", ".yaml", ".json"}
    for name in _walk_outside(root, "", excluded):
        reference = name.split("/", 1)[0] in references
        if name not in declared and (_rust_input(name) or not reference and
                (Path(name).suffix in suffixes or Path(name).name in {"Cargo.lock", "Makefile"})):
            raise ProductContractError("unregistered product build/test source: " + name)


def _walk_outside(root: Path, relative: str, excluded: set[str]) -> tuple[str, ...]:
    if relative.count("/") > 64:
        raise ProductContractError("source discovery exceeds its bounded depth")
    descriptor = _directory(root, relative)
    try:
        rows = sorted((entry.name, os.stat(entry.name, dir_fd=descriptor, follow_symlinks=False))
                      for entry in os.scandir(descriptor))
    finally:
        os.close(descriptor)
    result = []
    for name, mode in rows:
        path = relative + "/" + name if relative else name
        if not relative and name in excluded:
            continue
        if path == FRAMEWORK_MOUNT:
            # This exact gitlink is the separately authenticated Framework owner;
            # no other modules/ path inherits that ownership or an exclusion.
            continue
        if stat.S_ISDIR(mode.st_mode):
            result.extend(_walk_outside(root, path, excluded))
        elif stat.S_ISREG(mode.st_mode):
            result.append(path)
        else:
            raise ProductContractError("unregistered source tree contains a symlink or special path: " + path)
        if len(result) > 4096:
            raise ProductContractError("source discovery exceeds its bounded membership")
    return tuple(result)


def snapshot_product_sources(contract: ProductContract) -> tuple[ProductSource, ...]:
    """Bind every declared product source and reject extra membership before selection."""
    source_contract = replace(contract, combination_mode="source-only", standard_combination=False,
                              development_framework_revision=None, committed_sources=())
    if contract.id != RUST_CONTRACT or resolve_product_contract(contract.context, contract.id) != source_contract:
        raise ProductContractError("product contract differs from freshly authenticated source authority")
    if contract.combination_mode != "source-only":
        _recheck_combination(contract)
    root = contract.context.connector
    for name in ABSENT_CARGO_CONFIGS:
        if os.path.lexists(root / name):
            raise ProductContractError("unexpected product Cargo configuration: " + name)
    names = set(REQUIRED_FILES)
    for scope in PRODUCT_SCOPES:
        names.update(_walk(root, scope))
    if names != set(contract.source_paths):
        raise ProductContractError("complete product source membership differs from its reviewed contract")
    _extra_build_sources(root, names)
    _manifest_paths(root, names)
    sources = []
    for name in sorted(names):
        data, mode = _read(root, name)
        committed = {row[0]: row[1:] for row in contract.committed_sources}.get(name)
        if committed is not None and (stat.S_IMODE(mode.st_mode) != int(committed[0], 8) & 0o777 or
                                      _digest(data) != committed[2] or len(data) != committed[3]):
            raise ProductContractError("physical product source differs from its authenticated commit blob: " + name)
        sources.append(ProductSource("product", name, stat.S_IMODE(mode.st_mode), len(data), _digest(data), mode.st_uid,
                                     committed[1] if committed is not None else None))
    return tuple(sources)


def recheck_product_sources(contract: ProductContract, sources: tuple[ProductSource, ...]) -> tuple[ProductSource, ...]:
    current = snapshot_product_sources(contract)
    if current != sources:
        raise ProductContractError("complete product source identity changed after admission")
    return current


@dataclass(frozen=True)
class ProductAdmission:
    """Immutable identities from full source/catalogue admission, never environment claims."""

    contract: ProductContract
    product_sources: tuple[ProductSource, ...]
    framework_sources: tuple[ProductSource, ...]
    inventory_sha256: str
    core_case_ids: tuple[str, ...]
    offline_case_ids: tuple[str, ...]
    execution_bindings: tuple[tuple[str, bytes], ...]
    def recheck(self) -> None:
        recheck_product_admission(self, self.contract.context)

    def receipt_binding(self) -> dict:
        self.recheck()
        return {**self.as_dict(), "admission_sha256": self.admission_sha256}

    def as_dict(self) -> dict:
        c = self.contract
        def source(row):
            return {"owner": row.owner, "path": row.path, "mode": row.mode,
                    "size": row.size, "sha256": row.sha256, "uid": row.uid, "git_oid": row.git_oid}
        sources = [source(row) for row in (*self.product_sources, *self.framework_sources)]
        return {
            "schema_version": 1, "admission_scope": "source-and-catalog",
            "product_contract_id": c.id, "contract_sha256": _digest(c.registry_bytes),
            "inventory_sha256": self.inventory_sha256, "source_map_sha256": _digest(c.source_map_bytes),
            "connector_root": str(c.context.connector), "connector_revision": c.context.revision,
            "framework_root": str(c.context.tests), "recorded_framework_revision": c.recorded_framework_revision,
            "selected_framework_revision": c.framework_revision,
            "combination_mode": c.combination_mode, "standard_combination": c.standard_combination,
            "host_profile": c.context.profile,
            "product_membership_sha256": _digest(_canonical([row.path for row in self.product_sources])),
            "source_bindings_sha256": _digest(_canonical(sources)),
            "core_case_ids": list(self.core_case_ids), "offline_case_ids": list(self.offline_case_ids),
            "execution_bindings": [{"id": name, "execution": json.loads(raw)}
                                   for name, raw in self.execution_bindings],
            "scopes": list(PRODUCT_SCOPES), "sources": sources,
        }

    @property
    def admission_sha256(self) -> str:
        return _digest(_canonical(self.as_dict()))


def framework_source_record(contract: ProductContract, relative: str, expected: str) -> ProductSource:
    data, metadata = _read(contract.context.tests, relative)
    if _digest(data) != expected:
        raise ProductContractError("Framework source digest differs from its fixed catalogue binding: " + relative)
    return ProductSource("framework", relative, stat.S_IMODE(metadata.st_mode), len(data), expected, metadata.st_uid)


def build_product_admission(contract: ProductContract, product_sources: tuple[ProductSource, ...],
                            framework_sources: tuple[ProductSource, ...], inventory_sha256: str,
                            executions: tuple[dict, ...], core_ids: tuple[str, ...],
                            offline_ids: tuple[str, ...]) -> ProductAdmission:
    if (contract.id != RUST_CONTRACT or inventory_sha256 != _digest(contract.inventory_bytes) or
            contract.combination_mode not in {"standard", "development"} or
            set(core_ids) != set(contract.required_core_case_ids) or
            set(offline_ids) != set(contract.specialist_case_ids) or
            len(core_ids) != len(set(core_ids)) or len(offline_ids) != len(set(offline_ids))):
        raise ProductContractError("Rust catalogue must admit exactly its required core and separate specialist cases")
    seen = set()
    for row in framework_sources:
        if row.owner != "framework" or row.path in seen:
            raise ProductContractError("Framework source ownership is ambiguous")
        seen.add(row.path)
    bindings = tuple((execution["id"], _canonical(execution)) for execution in executions)
    return ProductAdmission(contract, product_sources, tuple(sorted(framework_sources, key=lambda row: row.path)),
                            inventory_sha256, core_ids, offline_ids, bindings)


def recheck_product_admission(admission: ProductAdmission, context: ConnectorContext) -> None:
    if (not isinstance(admission, ProductAdmission) or admission.contract.id != RUST_CONTRACT or
            context != admission.contract.context or admission.contract.combination_mode not in {"standard", "development"}):
        raise ProductContractError("product receipt differs from its authenticated combination identity")
    recheck_product_sources(admission.contract, admission.product_sources)
    current = tuple(framework_source_record(admission.contract, row.path, row.sha256)
                    for row in admission.framework_sources)
    if current != admission.framework_sources:
        raise ProductContractError("unselected Framework source metadata changed after admission")


def require_product_contract(admission: ProductAdmission, expected_id: str) -> None:
    """Consumers supply their own expected family and rederive source authority."""
    if expected_id != RUST_CONTRACT or admission.contract.id != expected_id:
        raise ProductContractError("product receipt cannot satisfy a different product-family gate")
    recheck_product_admission(admission, admission.contract.context)


def authenticate_product_combination(contract: ProductContract,
                                     development_framework_revision: str | None = None) -> ProductContract:
    """Bind a clean exact pair; a development override never becomes standard."""
    _clean_combination(contract, development_framework_revision)
    if _identity(contract.context) != (contract.framework_revision, contract.recorded_framework_revision):
        raise ProductContractError("product combination revisions changed before admission")
    if development_framework_revision is None:
        if contract.framework_revision != contract.recorded_framework_revision:
            raise ProductContractError("standard product admission requires the recorded Framework gitlink")
        _validate_recorded_lock(contract)
        return replace(contract, combination_mode="standard", standard_combination=True,
                       committed_sources=_root_committed_sources(contract, include_blobs=True))
    if (not isinstance(development_framework_revision, str) or
            re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", development_framework_revision) is None or
            development_framework_revision != contract.framework_revision):
        raise ProductContractError("development admission requires the exact selected Framework revision")
    _validate_recorded_lock(contract)
    return replace(contract, combination_mode="development", standard_combination=False,
                   development_framework_revision=development_framework_revision,
                   committed_sources=_root_committed_sources(contract, include_blobs=True))


def _validate_recorded_lock(contract):
    from . import connector_integration as integration
    mode, identity = _authenticated_entry(contract.context.connector, contract.context.revision,
                                          "ci/tooling/project-versions.lock.json")
    if mode != "100644":
        raise ProductContractError("recorded version lock must be an authenticated regular source")
    try:
        raw = integration.raw_object(contract.context.connector, identity, "blob")
        lock = _json(raw)
        mode, mrts = _authenticated_entry(contract.context.tests, contract.framework_revision, "tools/MRTS")
        if mode != "160000":
            raise ProductContractError("Framework must retain its approved MRTS gitlink")
        integration.validate_version_lock(lock, contract.recorded_framework_revision,
                                          {"tools/MRTS": (mode, mrts)})
    except integration.IntegrationError as error:
        raise ProductContractError("recorded Parent/Framework/MRTS lock identity differs") from error


def _recheck_combination(contract):
    if _identity(contract.context) != (contract.framework_revision, contract.recorded_framework_revision):
        raise ProductContractError("product combination revisions changed after admission")
    _clean_combination(contract, contract.development_framework_revision)
    expected_mode = "development" if contract.development_framework_revision is not None else "standard"
    if (contract.combination_mode != expected_mode or contract.standard_combination != (expected_mode == "standard") or
            (expected_mode == "standard" and contract.framework_revision != contract.recorded_framework_revision) or
            (expected_mode == "development" and contract.development_framework_revision != contract.framework_revision)):
        raise ProductContractError("product combination mode differs from authenticated captured identity")
    if not contract.committed_sources or _root_committed_sources(contract, include_blobs=False) != tuple(
            row[:3] for row in contract.committed_sources):
        raise ProductContractError("product commit membership changed after admission")
    _validate_recorded_lock(contract)


def owned_source_path(contract: ProductContract, logical: str) -> tuple[str, Path]:
    """Resolve one declared owner using captured roots and authenticated mapping only."""
    _relative(logical)
    mapping = _json(contract.source_map_bytes)
    _keys(mapping, {"schema_version", "paths", "connector_paths"}, "Framework source map")
    if (type(mapping["schema_version"]) is not int or mapping["schema_version"] != 1 or
            not isinstance(mapping["paths"], dict) or not isinstance(mapping["connector_paths"], dict)):
        raise ProductContractError("unsupported Framework source ownership map")
    prefix = FRAMEWORK_MOUNT + "/"
    if logical in contract.source_paths:
        if logical in mapping["paths"] or logical.startswith(prefix):
            raise ProductContractError("ambiguous product/Framework source ownership")
        return "product", contract.context.connector / logical
    relative = logical.removeprefix(prefix) if logical.startswith(prefix) else mapping["paths"].get(logical)
    if not isinstance(relative, str):
        raise ProductContractError("source has no explicit product or Framework owner: " + logical)
    _relative(relative)
    if _under(relative, "tools/MRTS") or _under(relative, ".git"):
        raise ProductContractError("source owner is outside the Framework contract")
    return "framework", contract.context.tests / relative


def read_owned_source(contract: ProductContract, logical: str) -> bytes:
    owner, physical = owned_source_path(contract, logical)
    root = contract.context.connector if owner == "product" else contract.context.tests
    return _read(root, physical.relative_to(root).as_posix())[0]


def _clean_combination(contract: ProductContract, development_framework_revision: str | None) -> None:
    context = contract.context
    def status(root):
        return _git(root, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none")
    if status(context.tests):
        raise ProductContractError("canonical Framework checkout or nested dependency is dirty")
    product_status = status(context.connector)
    expected = b""
    if (development_framework_revision is not None and
            contract.framework_revision != contract.recorded_framework_revision and
            context.tests == context.connector / FRAMEWORK_MOUNT):
        expected = (" M " + FRAMEWORK_MOUNT + "\n").encode()
    if product_status != expected:
        raise ProductContractError("product checkout has changes outside its exact authenticated combination")
