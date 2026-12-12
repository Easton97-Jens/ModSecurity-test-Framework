"""Inventory and run Framework cases against a standalone OWASP NGINX build.

This is a source-checkout entry point. The existing Parent connector CLI,
canonical active inventory, and contract-only wheel remain unchanged.
"""

from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any

from modsecurity_test_framework.runners import runner_core
from modsecurity_test_framework.support.runtime_path_safety import private_runtime_root
from modsecurity_test_framework.upstream_nginx_inventory import build_inventory, load_configuration
from modsecurity_test_framework.upstream_nginx_runtime import NginxRuntime, RuntimeConfig


FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent
COMMIT = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
RESULT_STATUSES = frozenset({"pass", "fail", "blocked", "not_executable", "not_applicable", "skipped"})


def _yaml_version() -> str | None:
    # The minimal metadata reader does not preserve every YAML request-body
    # scalar. It is sufficient for inventory, never for a live HTTP fixture.
    try:
        import yaml
    except ImportError:
        return None
    return str(yaml.__version__)


def _git(root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *arguments], check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10,
        env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"},
    )


def validate_connector(root: Path, revision: str) -> dict[str, Any]:
    """Validate the standalone source layout, exact HEAD and tracked contents."""
    if not root.is_absolute() or ".." in root.parts or not COMMIT.fullmatch(revision):
        raise ValueError("connector root must be absolute and revision must be an exact Git object ID")
    root = root.resolve(strict=True)
    identity = _git(root, "rev-parse", "--show-toplevel", "HEAD")
    if identity.returncode or identity.stdout.splitlines() != [str(root), revision]:
        raise ValueError("connector checkout does not match the requested root and revision")
    required = (
        "config", "src/ngx_http_modsecurity_module.c", "src/ngx_http_modsecurity_access.c",
        "src/ngx_http_modsecurity_header_filter.c", "src/ngx_http_modsecurity_body_filter.c",
        "src/ngx_http_modsecurity_log.c", "src/ngx_http_modsecurity_common.h",
    )
    if not (root / "tests").is_dir() or any(not (root / name).is_file() or (root / name).is_symlink() for name in required):
        raise ValueError("connector root is not the standalone ModSecurity-nginx source layout")
    if _git(root, "diff", "--quiet", "HEAD", "--").returncode:
        raise ValueError("tracked connector sources differ from the selected commit")
    return {"connector_revision": revision, "source_layout": "owasp-modsecurity-nginx", "tracked_sources_clean": True}


def prepare_output_root(path: Path, source_roots: tuple[Path, ...]) -> Path:
    """Create a fresh private run below an existing external private parent."""
    selected = private_runtime_root(path, "upstream NGINX output parent")
    if not selected.is_dir():
        raise ValueError("output parent must already exist")
    info = selected.stat()
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("output parent must be private (mode 0700)")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise ValueError("output parent must be owned by the caller")
    for source in source_roots:
        source = source.resolve(strict=True)
        if selected == source or selected.is_relative_to(source):
            raise ValueError("output parent must be outside source checkouts")
    return Path(tempfile.mkdtemp(prefix="run-", dir=selected))


def _selected_cases(inventory: dict[str, Any], suite: str,
                    selected_ids: list[str] | None = None) -> list[dict[str, Any]]:
    if suite not in {"all", "http"}:
        raise ValueError("unknown upstream suite")
    rows = inventory["cases"]
    by_id = {row["id"]: row for row in rows}
    if len(by_id) != len(rows):
        raise ValueError("duplicate inventory identity")
    if selected_ids is not None:
        if not selected_ids or len(set(selected_ids)) != len(selected_ids) or not set(selected_ids).issubset(by_id):
            raise ValueError("explicit case selection must contain unique known IDs")
        selected = [by_id[identifier] for identifier in selected_ids]
        if any(not row["required"] for row in selected):
            raise ValueError("explicit selection contains an inapplicable case")
        if suite == "http" and any(row["kind"] != "http" or row["status"] != "ready" for row in selected):
            raise ValueError("HTTP scope selects only admitted portable HTTP cases")
        return selected
    if suite == "http":
        return [row for row in rows if row["kind"] == "http" and row["status"] == "ready"]
    return [row for row in rows if row["required"]]


def summarize_results(inventory: dict[str, Any], results: list[dict[str, Any]], suite: str,
                      selected_ids: list[str] | None = None) -> dict[str, Any]:
    """Account for every selected obligation; missing and blocked are not PASS."""
    selected = _selected_cases(inventory, suite, selected_ids)
    selected_set = {row["id"] for row in selected}
    observed: dict[str, dict[str, Any]] = {}
    for result in results:
        identifier = result.get("id")
        if identifier in observed or identifier not in selected_set or result.get("status") not in RESULT_STATUSES:
            raise ValueError("duplicate, foreign or invalid test result")
        observed[identifier] = copy.deepcopy(result)
    complete_results = []
    for row in selected:
        result = observed.get(row["id"])
        if result is None:
            result = {
                "id": row["id"],
                "status": "not_executable" if row["status"] == "not_executable" else "blocked",
                "errors": [row.get("reason_code", "missing_executor")
                           if row["status"] != "ready" else "selected_case_not_executed"],
                "observations": {},
            }
        complete_results.append(result)
    counts = dict(Counter(result["status"] for result in complete_results))
    execution_complete = bool(selected) and all(result["status"] in {"pass", "fail"} for result in complete_results)
    failed = counts.get("fail", 0) > 0
    status = "fail" if failed else ("pass" if execution_complete else "blocked")
    whole_profile = suite == "all" and selected_ids is None
    return {
        "schema_version": 1,
        "profile": "nginx-upstream",
        "suite": suite,
        "selection_scope": "explicit" if selected_ids is not None else suite,
        "status": status,
        "execution_complete": execution_complete,
        "full_profile_complete": whole_profile and execution_complete,
        "scoped_success": status == "pass" and not whole_profile,
        "corpus": copy.deepcopy(inventory.get("corpus", {})),
        "inventory_status_counts": copy.deepcopy(inventory.get("status_counts", {})),
        "selected_count": len(selected),
        "result_counts": counts,
        "results": complete_results,
        "promotion_allowed": False,
    }


def exit_code(summary: dict[str, Any]) -> int:
    if summary.get("status") == "pass" and summary.get("execution_complete"):
        return 0
    if summary.get("status") == "fail":
        return 1
    return 3


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)


def _write_summary(path: Path, summary: dict[str, Any]) -> None:
    lines = ["# Upstream NGINX Framework results", "", f"Status: **{summary['status']}**", "",
             f"Suite: `{summary['suite']}`; selection: `{summary['selection_scope']}`.", "",
             f"Selected cases: {summary['selected_count']}.", "",
             f"Full profile executed: {'yes' if summary['full_profile_complete'] else 'no'}.", "",
             "A scoped result does not establish full Framework or connector lifecycle coverage.", "",
             "| Case | Status | Reason |", "| --- | --- | --- |"]
    for result in summary["results"]:
        reason = ", ".join(result.get("errors", [])).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{result['id']}` | {result['status']} | {reason} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o600)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inventory", help="account for the entire canonical case corpus; execute nothing")
    inventory.add_argument("--output-root", type=Path)
    run = commands.add_parser("run", help="execute applicable cases against the supplied local NGINX build")
    run.add_argument("--connector-root", type=Path, required=True)
    run.add_argument("--connector-revision", required=True)
    run.add_argument("--nginx-binary", type=Path, required=True)
    run.add_argument("--module-mode", choices=("builtin", "dynamic"), default="builtin")
    run.add_argument("--module-path", type=Path)
    run.add_argument("--output-root", type=Path, required=True)
    run.add_argument("--suite", choices=("all", "http"), default="all")
    run.add_argument("--case", action="append", dest="cases")
    run.add_argument("--timeout", type=float, default=10.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        inventory = build_inventory(FRAMEWORK_ROOT)
        if arguments.command == "inventory":
            if arguments.output_root is not None:
                directory = prepare_output_root(arguments.output_root, (FRAMEWORK_ROOT,))
                _write_json(directory / "inventory.json", inventory)
                print(f"Inventory directory: {directory}", file=sys.stderr)
            print(json.dumps(inventory, indent=2, sort_keys=True))
            return 0
        provenance = validate_connector(arguments.connector_root, arguments.connector_revision)
        if not arguments.nginx_binary.is_absolute():
            raise ValueError("NGINX binary path must be absolute")
        if arguments.module_mode == "dynamic" and arguments.module_path is None:
            raise ValueError("dynamic mode requires an explicit module path")
        if arguments.module_mode == "builtin" and arguments.module_path is not None:
            raise ValueError("builtin mode does not accept a module path")
        binary_before = _sha256(arguments.nginx_binary) if arguments.nginx_binary.is_file() else None
        module_before = (_sha256(arguments.module_path)
                         if arguments.module_path is not None and arguments.module_path.is_file() else None)
        selected = _selected_cases(inventory, arguments.suite, arguments.cases)
        directory = prepare_output_root(arguments.output_root, (FRAMEWORK_ROOT, arguments.connector_root))
        _write_json(directory / "inventory.json", inventory)
        runtime = NginxRuntime(RuntimeConfig(
            binary=arguments.nginx_binary, output_root=directory, framework_root=FRAMEWORK_ROOT,
            module_mode=arguments.module_mode, module_path=arguments.module_path, timeout=arguments.timeout,
        ))
        results = []
        yaml_version = _yaml_version()
        for row in selected:
            if row["status"] != "ready":
                continue
            if row["kind"] == "configuration":
                descriptor = load_configuration(FRAMEWORK_ROOT, row["id"])
                result = runtime.run_configuration(descriptor, row["id"])
            elif row["kind"] == "http":
                if yaml_version is None:
                    result = {"id": row["id"], "status": "blocked", "errors": ["pyyaml_required_for_http_execution"], "observations": {}}
                else:
                    source = FRAMEWORK_ROOT / row["source"]
                    if source.is_symlink() or not source.resolve(strict=True).is_relative_to(FRAMEWORK_ROOT):
                        raise ValueError("case source must remain in the Framework checkout")
                    result = runtime.run_case(runner_core.load_case(source), row["id"])
            else:
                result = {"id": row["id"], "status": "not_executable", "errors": ["missing_executor"], "observations": {}}
            results.append(result)
        # A caller cannot change the selected connector source during the run
        # and retain a report bound to the earlier clean source identity.
        validate_connector(arguments.connector_root, arguments.connector_revision)
        summary = summarize_results(inventory, results, arguments.suite, arguments.cases)
        framework_identity = _git(FRAMEWORK_ROOT, "rev-parse", "HEAD")
        framework_status = _git(FRAMEWORK_ROOT, "status", "--porcelain", "--untracked-files=normal")
        binary_after = _sha256(arguments.nginx_binary) if arguments.nginx_binary.is_file() else None
        module_after = (_sha256(arguments.module_path)
                        if arguments.module_path is not None and arguments.module_path.is_file() else None)
        if binary_before != binary_after or module_before != module_after:
            summary.update(status="fail", execution_complete=False, full_profile_complete=False, scoped_success=False)
            summary["run_errors"] = ["build_artifact_changed_during_run"]
        provenance.update(
            framework_revision=framework_identity.stdout.strip() if framework_identity.returncode == 0 else "unavailable",
            framework_worktree_clean=framework_status.returncode == 0 and not framework_status.stdout,
            module_mode=arguments.module_mode,
            yaml_parser_version=yaml_version,
            binary_sha256=binary_before,
            build_source_binding="caller_supplied_build",
        )
        if module_before is not None:
            provenance["module_sha256"] = module_before
        summary["provenance"] = provenance
        summary["report_directory"] = str(directory)
        _write_json(directory / "summary.json", summary)
        _write_summary(directory / "summary.md", summary)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return exit_code(summary)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "error", "error": type(error).__name__, "message": str(error)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
