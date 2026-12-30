"""Review Framework source digests and explicitly derive Rust source membership.

Run with explicit TEST_ROOT and the Framework package on PYTHONPATH. The default
is --check; --apply is an explicit local maintenance write, never activation.
--inventory selects only canonical legacy or Rust metadata, never execution.
Normal maintenance refreshes only existing digest slots. The Rust-only opt-in
--refresh-rust-membership derives product paths and complete row ordinals from
its canonical reviewed registry, without reading or activating a product tree.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import uuid

from modsecurity_test_framework.connector_context import test_root
from modsecurity_connector_ci.lib import active_test_inventory as inventory

INVENTORY = "connector_suite/config/testing/active-cases.json"
AUTHORING_INVENTORIES = (INVENTORY, inventory.products.RUST_INVENTORY_PATH)
SOURCE_MAP = "connector_suite/source-map.json"
LIMIT = 2 * 1024 * 1024
PREFIX = "modules/ModSecurity-test-Framework/"


def decode(raw):
    if len(raw) > LIMIT:
        raise ValueError("inventory maintenance JSON exceeds 2 MiB")
    return json.loads(raw, object_pairs_hook=inventory._unique_object)


def _inventory_product_contract(inventory_path):
    if type(inventory_path) is not str or inventory_path not in AUTHORING_INVENTORIES:
        raise ValueError("maintenance accepts only the two canonical inventory paths")
    return (inventory.products.LEGACY_CONTRACT if inventory_path == INVENTORY
            else inventory.products.RUST_CONTRACT)


def _validate_rust_partition(core, exceptions):
    inventory._validate_rust_contract_executions(core, exceptions)
    for rows, expected in ((core, inventory.products.CORE_CASES),
                           (exceptions, inventory.products.SPECIALIST_CASES)):
        if tuple(case["id"] for row in rows for case in row["cases"]) != expected:
            raise ValueError("Rust maintenance requires its exact core and specialist partitions")


def _validate_maintenance_executions(value, bindings, products, product_contract_id):
    rows = value["executions"]
    exceptions = value["offline_unit_exceptions"]
    if not isinstance(rows, list) or not rows or not isinstance(exceptions, list):
        raise ValueError("invalid execution arrays")
    all_bindings = {**bindings, **{path: "0" * 64 for path in products}}
    used = set()
    expanded = copy.deepcopy(rows + exceptions)
    inventory._expand_indexed_sources(value, expanded)
    for row in expanded:
        refs = inventory._shared_source_references(row, all_bindings)
        used.update(refs)
        row["sources"] = [{"path": path, "sha256": all_bindings[path]} for path in row["sources"]]
        inventory._validate_execution(row, product_contract_id)
    if used != set(all_bindings):
        raise ValueError("unused source bindings")
    inventory._validate_offline_exceptions(expanded[len(rows):], product_contract_id)
    if product_contract_id == inventory.products.RUST_CONTRACT:
        _validate_rust_partition(expanded[:len(rows)], expanded[len(rows):])
    if sum(len(row["cases"]) for row in rows) > inventory.HARD_CASE_LIMIT:
        raise ValueError("default case limit exceeded")
    for values in ([row["id"] for row in expanded],
                   [json.dumps(row["selector"], sort_keys=True) for row in expanded],
                   [case["id"] for row in expanded for case in row["cases"]]):
        if len(values) != len(set(values)):
            raise ValueError("duplicate execution, selector or case")


def _validate_maintenance_inventory(value, product_contract_id):
    inventory._keys(value, {"schema_version", "executions", "offline_unit_exceptions",
                            "source_bindings", "connector_source_paths"}, "inventory")
    if type(value["schema_version"]) is not int or value["schema_version"] not in {4, 5}:
        raise ValueError("maintenance requires schema 4 or 5")
    if product_contract_id == inventory.products.RUST_CONTRACT and value["schema_version"] != 5:
        raise ValueError("Rust metadata maintenance requires schema 5")
    pool = value["source_bindings"]
    if not isinstance(pool, list) or not pool:
        raise ValueError("source bindings must be a nonempty array")
    bindings = inventory._source_bindings(pool)
    products = value["connector_source_paths"]
    if not isinstance(products, list) or not products:
        raise ValueError("product snapshots must be an explicit nonempty list")
    for path in products:
        inventory._relative_path(path)
    if len(set(products)) != len(products) or set(products) & bindings.keys():
        raise ValueError("duplicate or conflicting source ownership")
    _validate_maintenance_executions(value, bindings, products, product_contract_id)
    return pool


def _maintenance_source_map(root):
    mapping = decode(inventory._read_regular_source(root, SOURCE_MAP))
    inventory._keys(mapping, {"schema_version", "paths", "connector_paths"}, "source map")
    if type(mapping["schema_version"]) is not int or mapping["schema_version"] != 1:
        raise ValueError("unsupported source map")
    if not isinstance(mapping["paths"], dict) or not isinstance(mapping["connector_paths"], dict):
        raise ValueError("invalid source map paths")
    for key, destination in mapping["paths"].items():
        inventory._relative_path(key)
        inventory._relative_path(destination)
    return mapping


def _refresh_inventory_bindings(root, pool, mapping):
    changes = []
    for source in pool:
        logical = source["path"]
        if logical in mapping["paths"]:
            relative = mapping["paths"][logical]
        elif logical.startswith(PREFIX):
            relative = logical[len(PREFIX):]
        else:
            raise ValueError("binding has no exact Framework mapping: " + logical)
        inventory._relative_path(relative)
        digest = hashlib.sha256(inventory._read_regular_source(root, relative)).hexdigest()
        if digest != source["sha256"]:
            changes.append(logical)
            source["sha256"] = digest
    return changes


def _rust_membership_paths(root):
    products = inventory.products
    registry = products._json(inventory._read_regular_source(root, products.CONTRACT_PATH))
    products._keys(registry, {"schema_version", "product_contract_id", "inventory_path",
                              "source_policy", "required_core_case_ids",
                              "allowed_specialist_case_ids", "original_vector"}, "product contract")
    if (type(registry["schema_version"]) is not int or registry["schema_version"] != 1
            or registry["product_contract_id"] != products.RUST_CONTRACT
            or registry["inventory_path"] != products.RUST_INVENTORY_PATH):
        raise ValueError("membership requires the canonical Rust product registry")
    policy = registry["source_policy"]
    products._keys(policy, {"scopes", "required_files", "workspace_members",
                            "expected_absent", "paths"}, "source policy")
    for key, approved in (("scopes", products.PRODUCT_SCOPES),
                          ("required_files", products.REQUIRED_FILES),
                          ("workspace_members", products.WORKSPACE_MEMBERS),
                          ("expected_absent", products.ABSENT_CARGO_CONFIGS)):
        if products._paths(policy[key], key) != approved:
            raise ValueError("membership differs from the closed Rust source policy: " + key)
    names = products._paths(policy["paths"], "product sources")
    if (set(products.REQUIRED_FILES) - set(names)
            or any(sum(products._under(name, scope) for scope in products.PRODUCT_SCOPES)
                   + (name in products.REQUIRED_FILES) != 1 for name in names)):
        raise ValueError("membership source ownership is missing, ambiguous or outside approved scopes")
    if (registry["required_core_case_ids"] != list(products.CORE_CASES)
            or registry["allowed_specialist_case_ids"] != list(products.SPECIALIST_CASES)
            or registry["original_vector"] != {"path": products.VECTOR_PATH,
                                               "sha256": products.VECTOR_SHA256}):
        raise ValueError("membership requires the unchanged closed Rust cases and original vector")
    return list(names)


def _refresh_rust_membership(root, value):
    count = len(value["source_bindings"]) + len(value["connector_source_paths"])
    complete = set(range(count))
    rows = value["executions"] + value["offline_unit_exceptions"]
    if any(set(row["sources"]) != complete for row in rows):
        raise ValueError("membership refresh requires every existing row's complete source union")
    names = _rust_membership_paths(root)
    if names == value["connector_source_paths"]:
        return False
    value["connector_source_paths"] = names
    references = list(range(len(value["source_bindings"]) + len(names)))
    for row in rows:
        row["sources"] = list(references)
    _validate_maintenance_inventory(value, inventory.products.RUST_CONTRACT)
    return True


def planned(root: Path, *, inventory_path=INVENTORY, refresh_rust_membership=False):
    product_contract_id = _inventory_product_contract(inventory_path)
    if refresh_rust_membership and product_contract_id != inventory.products.RUST_CONTRACT:
        raise ValueError("membership refresh requires the explicitly selected canonical Rust inventory")
    original = inventory._read_regular_source(root, inventory_path)
    value = decode(original)
    pool = _validate_maintenance_inventory(value, product_contract_id)
    membership_changed = refresh_rust_membership and _refresh_rust_membership(root, value)
    mapping = _maintenance_source_map(root)
    changes = _refresh_inventory_bindings(root, pool, mapping)
    updated = (json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    if len(updated) > LIMIT:
        raise ValueError("updated inventory exceeds 2 MiB")
    return original, updated if changes or membership_changed else original, changes


def atomic_write(root: Path, original: bytes, updated: bytes, *, inventory_path=INVENTORY):
    _inventory_product_contract(inventory_path)
    if len(original) > LIMIT or len(updated) > LIMIT:
        raise ValueError("inventory replacement exceeds 2 MiB")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = inventory_path.split("/")[-1]
    temporary = "." + name + "." + uuid.uuid4().hex
    created = False
    try:
        for part in inventory_path.split("/")[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_nlink != 1):
            raise ValueError("destination must be an owned single-link regular file")
        if inventory._read_regular_source(root, inventory_path) != original:
            raise ValueError("inventory changed during maintenance")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             stat.S_IMODE(before.st_mode), dir_fd=directory)
        created = True
        with os.fdopen(descriptor, "wb") as output:
            os.fchmod(output.fileno(), stat.S_IMODE(before.st_mode))
            output.write(updated)
            output.flush()
            os.fsync(output.fileno())
        now = os.stat(name, dir_fd=directory, follow_symlinks=False)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        if (any(getattr(now, key) != getattr(before, key) for key in fields)
                or inventory._read_regular_source(root, inventory_path) != original):
            raise ValueError("inventory changed before replacement")
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        created = False
        os.fsync(directory)
    finally:
        if created:
            os.unlink(temporary, dir_fd=directory)
        os.close(directory)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--inventory", choices=AUTHORING_INVENTORIES, default=INVENTORY,
                        help="canonical metadata file to maintain; legacy is the default")
    parser.add_argument("--refresh-rust-membership", action="store_true",
                        help="derive complete Rust source rows from its canonical registry; Rust only")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    try:
        root = test_root()
        original, updated, changes = planned(
            root, inventory_path=args.inventory, refresh_rust_membership=args.refresh_rust_membership
        )
        if (args.refresh_rust_membership and decode(original)["connector_source_paths"]
                != decode(updated)["connector_source_paths"]):
            print("SOURCE_MEMBERSHIP_DRIFT " + inventory.products.CONTRACT_PATH)
        for path in changes:
            print("SOURCE_DIGEST_DRIFT " + path)
        drift = updated != original
        if drift and args.apply:
            atomic_write(root, original, updated, inventory_path=args.inventory)
        if drift and args.apply:
            status = "UPDATED"
        elif drift:
            status = "DRIFT"
        else:
            status = "VERIFIED"
        print("INVENTORY_BINDINGS_" + status)
        return 1 if drift and not args.apply else 0
    except (OSError, ValueError) as error:
        print("INVENTORY_BINDINGS_REJECTED: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
