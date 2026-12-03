#!/usr/bin/env python3
"""Validate Stock artifacts and export review material for an independent operator."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess

from modsecurity_test_framework.connector_context import connector_root, framework_revision, test_root
from connector_suite.adapters.lighttpd.build.build_runtime_begin_smoke import product_source_digest
from connector_suite.adapters.lighttpd.harness import run_stock_sidecar_real_backend as stock


def review_file_sha256(path: Path, label: str) -> str:
    """Keep the review's explicit artifact names free of hardlink aliases."""
    stock.verify_artifact_path_chain(path, label)
    if path.lstat().st_nlink != 1:
        raise RuntimeError(f"{label} must not have hardlink aliases")
    digest = stock.file_sha256(path, label)
    if path.lstat().st_nlink != 1:
        raise RuntimeError(f"{label} acquired a hardlink alias during review")
    return digest


def git_output(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments], capture_output=True, text=True,
        check=False, timeout=5,
    )
    if completed.returncode:
        raise RuntimeError("cannot verify the selected source checkout")
    return completed.stdout.strip()


def verify_clean_pair() -> tuple[str, str]:
    parent, framework = connector_root(), test_root()
    revision, state = stock.repository_revision()
    selected_framework = framework_revision()
    if state != "clean" or git_output(parent, "status", "--porcelain", "--untracked-files=normal"):
        raise RuntimeError("Stock review requires a clean Parent checkout")
    if git_output(framework, "status", "--porcelain", "--untracked-files=normal"):
        raise RuntimeError("Stock review requires a clean Framework checkout")
    if git_output(parent, "rev-parse", "HEAD:modules/ModSecurity-test-Framework") != selected_framework:
        raise RuntimeError("Stock review Framework revision does not match the Parent gitlink")
    return revision, selected_framework


def expected_operator_fields(host: dict[str, str], sidecar: dict[str, str], revision: str) -> dict[str, str]:
    """Describe the existing attestation contract without issuing an attestation."""
    return {
        "schema_version": "1", "attestation_kind": "operator_expected_artifact_tuple",
        "connector_id": "lighttpd", "integration_mode": "stock-lighttpd-sidecar",
        "parent_commit_sha": revision, "parent_source_tree_state": "clean",
        "lighttpd_version": host["LIGHTTPD_VERSION"],
        "lighttpd_source_sha256": host["LIGHTTPD_SHA256"],
        "stock_lighttpd_binary_sha256": host["stock_lighttpd_binary_sha256"],
        "stock_lighttpd_mod_accesslog_sha256": host["stock_lighttpd_mod_accesslog_sha256"],
        "stock_lighttpd_staticfile_linkage": host["stock_lighttpd_staticfile_linkage"],
        "sidecar_binary_sha256": sidecar["sidecar_binary_sha256"],
        "sidecar_source_inputs_sha256": sidecar["sidecar_source_inputs_sha256"],
        "sidecar_modsecurity_library_sha256": sidecar["modsecurity_library_sha256"],
        "sidecar_c_standard": sidecar["c_standard"],
    }


def collect_review(sidecar_binary: Path, stock_binary: Path, stock_module_dir: Path,
                   test_manifest: Path, sdk_library: Path) -> dict[str, object]:
    revision, selected_framework = verify_clean_pair()
    host = stock.verify_stock_host_provenance(
        stock_binary, stock_module_dir, stock.file_sha256(stock_binary, "Stock host"))
    sidecar = stock.verify_sidecar_build_manifest(
        sidecar_binary, stock.file_sha256(sidecar_binary, "Stock Sidecar"),
        revision, "clean", test_manifest=test_manifest)
    if product_source_digest(connector_root()) != sidecar["sidecar_source_inputs_sha256"]:
        raise RuntimeError("Stock Sidecar source digest does not match the selected checkout")
    if stock.file_sha256(sdk_library, "selected SDK library") != sidecar["modsecurity_library_sha256"]:
        raise RuntimeError("Stock Sidecar SDK digest does not match the selected library")
    stock.verify_stock_launch_artifacts(stock_binary, stock_module_dir, host)
    files = {
        "stock_binary": stock_binary,
        "stock_accesslog_module": stock_module_dir / "mod_accesslog.so",
        "stock_binary_provenance": stock_binary.parent.parent / ".lighttpd-binary.provenance",
        "stock_source_provenance": stock_binary.parent.parent / "src" /
            f"lighttpd-{host['LIGHTTPD_VERSION']}" / ".lighttpd-source-provenance",
        "sidecar_binary": sidecar_binary,
        "product_manifest": sidecar_binary.parent / "stock-sidecar-artifact.manifest",
        "test_manifest": test_manifest,
        "runtime_begin_smoke": Path(sidecar["runtime_begin_smoke_path"]),
        "sdk_library": sdk_library,
    }
    checksums = {label: {"path": str(path), "sha256": review_file_sha256(path, label)}
                 for label, path in files.items()}
    stock.verify_stock_launch_artifacts(stock_binary, stock_module_dir, host)
    stock.verify_sidecar_build_manifest(
        sidecar_binary, stock.file_sha256(sidecar_binary, "Stock Sidecar"),
        revision, "clean", test_manifest=test_manifest)
    if product_source_digest(connector_root()) != sidecar["sidecar_source_inputs_sha256"] or \
            stock.file_sha256(sdk_library, "selected SDK library") != sidecar["modsecurity_library_sha256"]:
        raise RuntimeError("Stock source or SDK changed during artifact review")
    if verify_clean_pair() != (revision, selected_framework):
        raise RuntimeError("selected source pair changed during Stock review")
    return {
        "schema_version": 1, "document_kind": "stock_artifact_review_material",
        "canonical_qualification": False, "operator_attestation_supplied": False,
        "host_started": False, "official_runner_invoked": False,
        "parent_revision": revision, "framework_revision": selected_framework,
        "expected_fields_after_independent_operator_review": expected_operator_fields(host, sidecar, revision),
        "checksums": checksums,
        "limitations": ["Artifact validation does not qualify host runtime.",
                        "No operator attestation has been issued.",
                        "Same-UID artifact replacement remains outside the operator trust boundary."],
    }


def write_document(path: Path, content: str) -> None:
    """Write and sync one exclusive document before the completion marker."""
    with path.open("x", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o400)


def verify_review_package(output: Path) -> dict[str, object]:
    """Reject interrupted or altered exports before treating a package as ready."""
    stock.private_directory(output, "Stock review package")
    marker = output / "complete.json"
    if not marker.exists():
        raise RuntimeError("Stock review package is incomplete: completion marker missing")
    documents = {}
    for name in ("complete.json", "review.json", "checksums.json"):
        path = output / name
        review_file_sha256(path, name)
        if path.stat().st_size > 256 * 1024:
            raise RuntimeError("Stock review package document is too large")
        try:
            documents[name] = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeError) as error:
            raise RuntimeError("Stock review package contains an incomplete JSON document") from error
    completed = documents["complete.json"]
    required = {"review.json", "checksums.json", "README.md"}
    if not isinstance(completed, dict) or set(completed) != {
            "schema_version", "review_package_complete", "canonical_qualification", "document_sha256"} or \
            completed["schema_version"] != 1 or completed["review_package_complete"] is not True or \
            completed["canonical_qualification"] is not False or \
            not isinstance(completed["document_sha256"], dict) or \
            set(completed["document_sha256"]) != required:
        raise RuntimeError("Stock review completion marker is invalid")
    if set(path.name for path in output.iterdir()) != required | {"complete.json"}:
        raise RuntimeError("Stock review package contains unexpected files")
    for name, digest in completed["document_sha256"].items():
        if review_file_sha256(output / name, name) != digest:
            raise RuntimeError("Stock review package document digest mismatch")
    selected = documents["review.json"]
    if not isinstance(selected, dict) or selected.get("document_kind") != "stock_artifact_review_material" or \
            any(selected.get(key) is not False for key in (
                "canonical_qualification", "operator_attestation_supplied", "host_started", "official_runner_invoked")) or \
            selected.get("checksums") != documents["checksums.json"]:
        raise RuntimeError("Stock review package claims or checksums are inconsistent")
    return selected


def write_review(output: Path, review: dict[str, object]) -> None:
    if not output.is_absolute() or output.exists() or output.is_symlink():
        raise RuntimeError("review output must be a new absolute directory")
    stock.private_directory(output.parent, "Stock review output parent")
    checksums = review["checksums"]
    artifact_roots = (Path(checksums["stock_binary"]["path"]).parent.parent,
                      Path(checksums["sidecar_binary"]["path"]).parent,
                      Path(checksums["test_manifest"]["path"]).parent,
                      Path(checksums["sdk_library"]["path"]).parent)
    for path in (connector_root(), test_root(), *artifact_roots):
        if output == path or path in output.parents or output in path.parents:
            raise RuntimeError("Stock review output must stay outside source and artifact roots")
    output.mkdir(mode=0o700)
    documents = {
        "review.json": json.dumps(review, indent=2, sort_keys=True) + "\n",
        "checksums.json": json.dumps(review["checksums"], indent=2, sort_keys=True) + "\n",
        "README.md": (
            "# Stock artifact review material\n\n"
            "An independent operator must examine the selected sources, SDK, manifests and artifacts, "
            "then provide their own external attestation with the fifteen fields described in review.json. "
            "This JSON is review material and cannot be passed to the official runner as an attestation.\n\n"
            "Keep the operator-issued file outside the Stock host, Sidecar and runtime roots. "
            "No host was started and no canonical qualification was performed. "
            "Rebuild/review if the selected revision, source digest or artifact changes.\n\n"
            "The package is ready only when complete.json exists and verify_review_package() "
            "validates its document digests. A missing or invalid marker means an interrupted export; "
            "discard that incomplete package and export into a new directory.\n"
        ),
    }
    for name, content in documents.items():
        write_document(output / name, content)
    marker = {"schema_version": 1, "review_package_complete": True,
              "canonical_qualification": False,
              "document_sha256": {name: review_file_sha256(output / name, name) for name in documents}}
    write_document(output / "complete.json", json.dumps(marker, indent=2, sort_keys=True) + "\n")
    directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    verify_review_package(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("sidecar-binary", "stock-binary", "stock-module-dir", "test-manifest", "sdk-library", "output-root"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    if os.environ.get("ON_DEMAND_TESTS") != "1":
        parser.error("this specialist review export requires explicit ON_DEMAND_TESTS=1")
    review = collect_review(args.sidecar_binary, args.stock_binary, args.stock_module_dir,
                            args.test_manifest, args.sdk_library)
    write_review(args.output_root, review)
    print(args.output_root / "review.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
