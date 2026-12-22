"""Validate actual nextest inventories/events and stable rustdoc harness output.

Nextest's libtest compatibility suites may be flushed in several chunks. Their
summary counters are not additive. Bind unique test start/terminal events to the
separate complete nextest inventory instead of inventing Cargo test events.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any


class RustReceiptError(ValueError):
    """Observed child output cannot establish the requested test result."""


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RustReceiptError("duplicate JSON object key")
        result[key] = value
    return result


def _json(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text, object_pairs_hook=_object)
    except (json.JSONDecodeError, RecursionError) as error:
        raise RustReceiptError("invalid JSON output") from error
    if not isinstance(value, dict):
        raise RustReceiptError("JSON output must be an object")
    return value


def _count(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise RustReceiptError("test counts must be nonnegative integers")
    return value


def _name(value: Any) -> str:
    if not isinstance(value, str) or not value or any(ord(char) < 32 for char in value):
        raise RustReceiptError("invalid test or binary identity")
    return value


def nextest_inventory(text: str) -> dict[str, Any]:
    value = _json(text)
    suites = value.get("rust-suites")
    if not isinstance(suites, dict):
        raise RustReceiptError("nextest inventory lacks Rust suites")
    tests, binaries = {}, {}
    for identifier, suite in suites.items():
        identifier = _name(identifier)
        if not isinstance(suite, dict) or suite.get("status") != "listed":
            raise RustReceiptError("nextest did not list a workspace binary")
        package, binary, kind = (_name(suite.get(key))
                                 for key in ("package-name", "binary-name", "kind"))
        identity = (package, binary, kind)
        if identity in binaries:
            raise RustReceiptError("duplicate nextest binary identity")
        cases = suite.get("testcases")
        if not isinstance(cases, dict):
            raise RustReceiptError("nextest inventory lacks test cases")
        binaries[identity] = len(cases)
        for name, case in cases.items():
            name = _name(name)
            if not isinstance(case, dict) or type(case.get("ignored")) is not bool:
                raise RustReceiptError("invalid nextest test inventory entry")
            match = case.get("filter-match")
            if not isinstance(match, dict) or match.get("status") not in {"matches", "mismatch"}:
                raise RustReceiptError("invalid nextest selection status")
            qualified = f"{package}::{binary}${name}"
            if qualified in tests:
                raise RustReceiptError("ambiguous libtest JSON test identity")
            tests[qualified] = {"binary_id": identifier, "name": name,
                                "ignored": case["ignored"],
                                "selected": match["status"] == "matches"}
    if _count(value.get("test-count")) != len(tests):
        raise RustReceiptError("nextest inventory count differs from its test cases")
    if not tests:
        raise RustReceiptError("nextest workspace contains no tests")
    return {"tests": tests, "binaries": binaries}


def _build_result(events: list[dict[str, Any]]) -> bool:
    builds = [event for event in events if event.get("reason") == "build-finished"]
    if len(builds) != 1 or type(builds[0].get("success")) is not bool:
        raise RustReceiptError("Cargo must emit exactly one build-finished status")
    return builds[0]["success"]


def _suite_event(event, binaries, balance):
    metadata = event.get("nextest")
    if not isinstance(metadata, dict):
        raise RustReceiptError("nextest suite has no binary metadata")
    identity = tuple(_name(metadata.get(key)) for key in ("crate", "test_binary", "kind"))
    if identity not in binaries:
        raise RustReceiptError("nextest suite is absent from the inventory")
    outcome = event.get("event")
    if outcome == "started":
        if _count(event.get("test_count")) != binaries[identity] or balance.get(identity, 0):
            raise RustReceiptError("invalid nextest suite start")
        balance[identity] = 1
    elif outcome in {"ok", "failed"}:
        if balance.get(identity) != 1:
            raise RustReceiptError("nextest suite terminal has no matching start")
        for key in ("passed", "failed", "ignored", "measured", "filtered_out"):
            _count(event.get(key))
        balance[identity] = 0
    else:
        raise RustReceiptError("unsupported nextest suite outcome")


def nextest_result(text: str, inventory: dict[str, Any]) -> dict[str, Any]:
    events = [_json(line) for line in text.splitlines() if line.strip()]
    build_success = _build_result(events)
    expected, starts, terminal, balance = inventory["tests"], set(), {}, {}
    for event in events:
        if "reason" in event:
            if event["reason"] == "test":
                raise RustReceiptError("Cargo build JSON is not a test result")
            continue
        if event.get("type") == "suite":
            _suite_event(event, inventory["binaries"], balance)
            continue
        if event.get("type") != "test":
            raise RustReceiptError("unsupported nextest event type")
        name, outcome = _name(event.get("name")), event.get("event")
        if name not in expected:
            raise RustReceiptError("nextest test is absent from the inventory")
        if outcome == "started":
            if name in starts:
                raise RustReceiptError("duplicate nextest test start")
            starts.add(name)
        elif outcome in {"ok", "failed", "ignored"}:
            if name not in starts or name in terminal:
                raise RustReceiptError("nextest terminal lacks a unique matching start")
            planned = expected[name]
            if outcome != "ignored" and (planned["ignored"] or not planned["selected"]):
                raise RustReceiptError("nextest executed a nonselected inventory case")
            terminal[name] = ("filtered_out" if outcome == "ignored" and not planned["ignored"]
                              else outcome)
        else:
            raise RustReceiptError("unsupported nextest test outcome")
    if any(balance.values()):
        raise RustReceiptError("nextest suite start has no terminal event")
    required = {identity for identity, count in inventory["binaries"].items() if count}
    if build_success and not required.issubset(balance):
        raise RustReceiptError("nextest inventory has missing binary outcomes")
    if starts != set(terminal) or (build_success and set(terminal) != set(expected)):
        raise RustReceiptError("nextest inventory has missing test outcomes")
    if not build_success and terminal:
        raise RustReceiptError("failed Cargo build unexpectedly reports test outcomes")
    counts = {"listed": len(expected), "event_starts": len(starts),
              "passed": sum(value == "ok" for value in terminal.values()),
              "failed": sum(value == "failed" for value in terminal.values()),
              "ignored": sum(value == "ignored" for value in terminal.values()),
              "filtered_out": sum(value == "filtered_out" for value in terminal.values())}
    return {"format": "nextest-libtest-json-plus-0.1", "build_success": build_success,
            "counts": counts,
            "tests": [{**expected[name], "qualified_name": name, "status": terminal[name]}
                      for name in sorted(terminal)]}


def doc_packages(text: str, workspace: Path) -> list[str]:
    value = _json(text)
    if (type(value.get("version")) is not int or value["version"] != 1
            or value.get("workspace_root") != str(workspace)):
        raise RustReceiptError("Cargo metadata does not identify the selected workspace")
    members, packages = value.get("workspace_members"), value.get("packages")
    if (not isinstance(members, list) or not isinstance(packages, list)
            or any(not isinstance(member, str) for member in members)
            or len(set(members)) != len(members)):
        raise RustReceiptError("invalid Cargo workspace membership")
    rows = {}
    names = set()
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("id"), str):
            raise RustReceiptError("invalid Cargo package metadata")
        if package["id"] in rows:
            raise RustReceiptError("duplicate Cargo package identity")
        rows[package["id"]] = package
    selected = []
    for member in members:
        package = rows.get(member)
        if package is None:
            raise RustReceiptError("Cargo workspace member has no package metadata")
        name = _name(package.get("name"))
        if name in names:
            raise RustReceiptError("Cargo workspace package names are ambiguous")
        names.add(name)
        targets = package.get("targets")
        if not isinstance(targets, list) or any(not isinstance(target, dict) for target in targets):
            raise RustReceiptError("invalid Cargo target metadata")
        if any(type(target.get("doctest")) is not bool for target in targets):
            raise RustReceiptError("Cargo target metadata lacks explicit doctest selection")
        if any(target.get("doctest") is True for target in targets):
            selected.append(name)
    return sorted(selected)


def _doc_output(text: str):
    cargo, lines = [], []
    for line in text.splitlines():
        if line.startswith("{"):
            cargo.append(_json(line))
        elif line.strip():
            lines.append(line)
    return _build_result(cargo), lines


def doctest_inventory(text: str) -> dict[str, Any]:
    success, lines = _doc_output(text)
    tests, summaries = [], []
    for line in lines:
        if line.endswith(": test"):
            tests.append(_name(line.removesuffix(": test")))
        else:
            match = re.fullmatch(r"(\d+) tests?, (\d+) benchmarks?", line)
            if not match:
                raise RustReceiptError("unrecognized rustdoc listing output")
            summaries.append(tuple(map(int, match.groups())))
    if not success or summaries != [(len(tests), 0)] or len(set(tests)) != len(tests):
        raise RustReceiptError("rustdoc inventory is incomplete or ambiguous")
    return {"tests": tests}


def doctest_result(text: str, inventory: dict[str, Any]) -> dict[str, Any]:
    success, lines = _doc_output(text)
    expected, terminal, announced, summary = set(inventory["tests"]), {}, None, None
    annotations = {}
    for line in lines:
        start = re.fullmatch(r"running (\d+) tests?", line)
        result = re.fullmatch(r"test (.+) \.\.\. (ok|FAILED|ignored(?:, .*)?)", line)
        end = re.fullmatch(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; "
                           r"(\d+) ignored; (\d+) measured; (\d+) filtered out; finished in .+", line)
        if start:
            if announced is not None or summary is not None:
                raise RustReceiptError("duplicate rustdoc suite start")
            announced = int(start.group(1))
        elif result and summary is None:
            name, outcome = result.groups()
            # Rustdoc's --list omits the outcome-kind annotation printed by
            # --format=pretty for compile_fail / should_panic examples. Resolve
            # only these exact suffixes to an existing inventory identity.
            if name not in expected:
                for suffix, kind in ((" - compile fail", "compile_fail"),
                                     (" - should panic", "should_panic")):
                    if name.endswith(suffix) and name.removesuffix(suffix) in expected:
                        name = name.removesuffix(suffix)
                        annotations[name] = kind
                        break
            if announced is None or name not in expected or name in terminal:
                raise RustReceiptError("rustdoc terminal is absent or duplicated in its inventory")
            terminal[name] = "ignored" if outcome.startswith("ignored") else outcome
        elif end:
            if summary is not None:
                raise RustReceiptError("duplicate rustdoc suite summary")
            summary = end.groups()
    counts = {"listed": len(expected), "passed": sum(value == "ok" for value in terminal.values()),
              "failed": sum(value == "FAILED" for value in terminal.values()),
              "ignored": sum(value == "ignored" for value in terminal.values()), "filtered_out": 0}
    reported = tuple(map(int, summary[1:])) if summary else None
    actual = (counts["passed"], counts["failed"], counts["ignored"], 0, 0)
    if (not success or announced != len(expected) or set(terminal) != expected or reported != actual
            or summary[0] != ("FAILED" if counts["failed"] else "ok")):
        raise RustReceiptError("rustdoc suite does not match its inventory and terminal results")
    return {"format": "rustdoc-pretty-inventory-bound", "build_success": success, "counts": counts,
            "tests": [{"name": name, "status": terminal[name],
                       **({"kind": annotations[name]} if name in annotations else {})}
                      for name in sorted(terminal)]}
