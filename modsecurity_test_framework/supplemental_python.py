"""Explicit supplemental Python discovery with observed leaf outcomes.

This specialist runner executes selected Framework test modules. Its result
describes Python assertions and fixture execution. Connector host evidence is
produced by the connector runners.
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import sys
import types
import unittest
from typing import Any


SUPPLEMENTAL_CONNECTOR_SOURCES = frozenset({
    "connector_suite/modsecurity_connector_tests/test_haproxy_spop_request_target.py",
    "connector_suite/modsecurity_connector_tests/test_haproxy_transaction_contract_binding.py",
    "connector_suite/modsecurity_connector_tests/test_request_body_none_phase2.py",
})


class DiscoveryError(ValueError):
    """A selected source cannot produce an unambiguous supported suite."""


def _leaves(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _leaves(item)
        else:
            yield item


def discover_module(module: types.ModuleType) -> unittest.TestSuite:
    """Preserve unittest hooks and append simple module-local test functions."""
    if getattr(module, "pytestmark", None):
        raise DiscoveryError("module-level pytest marks require their declared runner")
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    functions = [
        (name, value) for name, value in sorted(vars(module).items())
        if name.startswith("test_") and inspect.isfunction(value)
        and value.__module__ == module.__name__
    ]
    unsupported = [
        name for name, function in functions
        if inspect.signature(function).parameters
        or inspect.iscoroutinefunction(function)
        or getattr(function, "pytestmark", None)
    ]
    if unsupported:
        raise DiscoveryError("unsupported function fixtures or parametrization: " + ", ".join(unsupported))

    # unittest dispatches setUpModule/tearDownModule through the case class's
    # module. A FunctionTestCase from unittest.case would lose that association.
    function_case = type(
        "SupplementalFunctions", (unittest.TestCase,),
        {"__module__": module.__name__, "id": lambda self: self._function_id},
    )
    for name, function in functions:
        def invoke(self, selected=function):
            selected()

        case = function_case("runTest")
        case.runTest = types.MethodType(invoke, case)
        case._function_id = module.__name__ + "." + name
        suite.addTest(case)

    identifiers = [test.id() for test in _leaves(suite)]
    if any(type(test).__module__ == "unittest.loader" and type(test).__name__ == "_FailedTest"
           for test in _leaves(suite)):
        raise DiscoveryError("selected module has a unittest import or discovery error")
    if not identifiers:
        raise DiscoveryError("selected module discovered no leaf tests")
    if len(set(identifiers)) != len(identifiers):
        raise DiscoveryError("selected module discovered duplicate leaf IDs")
    return suite


class ObservedResult(unittest.TextTestResult):
    """Retain reached methods and fixture failures independently."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.leaf_results: dict[str, dict[str, Any]] = {}
        self.fixture_errors: list[dict[str, str]] = []

    def startTest(self, test):
        super().startTest(test)
        self.leaf_results[test.id()] = {
            "id": test.id(), "status": "started", "subtests": [],
        }

    def _terminal(self, test, status):
        record = self.leaf_results.get(test.id())
        if record is not None:
            record["status"] = status

    def addSuccess(self, test):
        super().addSuccess(test)
        if self.leaf_results[test.id()]["status"] == "started":
            self._terminal(test, "passed")

    def addFailure(self, test, error):
        super().addFailure(test, error)
        self._terminal(test, "failed")

    def addError(self, test, error):
        super().addError(test, error)
        if test.id() in self.leaf_results:
            self._terminal(test, "error")
        else:
            self.fixture_errors.append({
                "id": test.id(), "error_type": error[0].__name__,
                "message": str(error[1]),
            })

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        parent = getattr(test, "test_case", None)
        if parent is not None and parent.id() in self.leaf_results:
            self.leaf_results[parent.id()]["subtests"].append({
                "id": test.id(), "status": "skipped",
            })
            self._terminal(parent, "skipped")
            return
        if test.id() in self.leaf_results:
            self._terminal(test, "skipped")
        else:
            self.fixture_errors.append({
                "id": test.id(), "error_type": "SkipTest", "message": reason,
            })

    def addExpectedFailure(self, test, error):
        super().addExpectedFailure(test, error)
        self._terminal(test, "expected_failure")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._terminal(test, "unexpected_success")

    def addSubTest(self, test, subtest, error):
        super().addSubTest(test, subtest, error)
        record = self.leaf_results[test.id()]
        record["subtests"].append({
            "id": subtest.id(), "status": "passed" if error is None else "failed",
        })
        if error is not None:
            self._terminal(test, "failed")


def run_module(module: types.ModuleType, *, stream=None) -> dict[str, Any]:
    """Run a supported module and account for every discovered leaf."""
    report: dict[str, Any] = {
        "module": module.__name__, "status": "discovery_error",
        "discovered_leaf_count": 0, "attempted_leaf_count": 0,
        "started_leaf_count": 0, "leaves": [],
        "fixture_errors": [],
    }
    try:
        suite = discover_module(module)
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["message"] = str(error)
        return report

    identifiers = [test.id() for test in _leaves(suite)]
    report["discovered_leaf_count"] = len(identifiers)
    reached = set()
    replacements = []
    for test in _leaves(suite):
        name = "_callTestMethod"
        original = getattr(test, name)
        local = name in vars(test)

        def observed_method(method, selected=original, identifier=test.id()):
            reached.add(identifier)
            return selected(method)

        replacements.append((test, name, original, local))
        setattr(test, name, observed_method)
    try:
        result = unittest.TextTestRunner(
            stream=stream if stream is not None else sys.stderr,
            verbosity=2, resultclass=ObservedResult,
        ).run(suite)
    finally:
        for test, name, original, local in replacements:
            if local:
                setattr(test, name, original)
            else:
                delattr(test, name)
    report["attempted_leaf_count"] = result.testsRun
    report["started_leaf_count"] = len(reached)
    report["fixture_errors"] = result.fixture_errors
    report["leaves"] = [
        result.leaf_results.get(identifier, {"id": identifier, "status": "setup_not_run", "subtests": []})
        for identifier in identifiers
    ]
    for leaf in report["leaves"]:
        leaf["method_started"] = leaf["id"] in reached
        if leaf["status"] == "error" and not leaf["method_started"]:
            leaf["status"] = "setup_error"
    report["status"] = (
        "passed" if result.wasSuccessful() and not result.fixture_errors
        and all(leaf["status"] == "passed" for leaf in report["leaves"])
        else "failed"
    )
    return report


def load_selected_module(relative: str, root: Path) -> types.ModuleType:
    """Import only an explicit Python test source inside Framework namespaces."""
    path = PurePosixPath(relative)
    allowed = (
        path.parts[:1] == ("tests",)
        or path.parts[:2] == ("connector_suite", "modsecurity_connector_tests")
    )
    if (not allowed or path.suffix != ".py" or not path.name.startswith("test_")
            or any(part in ("", ".", "..") for part in path.parts)
            or not all(part.isidentifier() for part in path.with_suffix("").parts)):
        raise DiscoveryError("module must name a Framework-relative test source")
    source = root.joinpath(*path.parts)
    if source.resolve(strict=True) != source or not source.is_file():
        raise DiscoveryError("selected test source must be a regular unsymlinked Framework file")
    connector_source = path.parts[:2] == ("connector_suite", "modsecurity_connector_tests")
    if connector_source and relative not in SUPPLEMENTAL_CONNECTOR_SOURCES:
        raise DiscoveryError("connector source requires its canonical guarded runner")
    if connector_source and os.environ.get("ON_DEMAND_TESTS") != "1":
        raise DiscoveryError("supplemental connector modules require ON_DEMAND_TESTS=1")
    parts = path.with_suffix("").parts
    name = ".".join(parts[1:] if connector_source else parts)
    spec = importlib.util.find_spec(name)
    if spec is None or spec.origin is None or Path(spec.origin).resolve() != source:
        raise DiscoveryError("selected module import does not resolve to its Framework source")
    module = importlib.import_module(name)
    if Path(module.__file__).resolve() != source:
        raise DiscoveryError("loaded module differs from the selected Framework source")
    return module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", action="append", required=True,
                        help="explicit Framework-relative test_*.py path")
    arguments = parser.parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    reports = []
    modules = [PurePosixPath(value).as_posix() for value in arguments.module]
    if len(set(modules)) != len(modules):
        parser.error("duplicate module selection")
    for relative in modules:
        try:
            module = load_selected_module(relative, root)
            reports.append(run_module(module))
        except (Exception, SystemExit) as error:
            reports.append({
                "module": relative, "status": "setup_error",
                "discovered_leaf_count": 0, "attempted_leaf_count": 0,
                "started_leaf_count": 0, "leaves": [],
                "fixture_errors": [], "error_type": type(error).__name__,
                "message": str(error),
            })
    print(json.dumps({"schema_version": 1, "selection": "explicit_supplemental",
                      "modules": reports}, indent=2, sort_keys=True))
    return 0 if all(report["status"] == "passed" for report in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
