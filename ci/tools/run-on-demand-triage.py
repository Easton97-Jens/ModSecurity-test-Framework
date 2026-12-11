#!/usr/bin/env python3
"""Run every on-demand test module and sort the outcome by cause.

The automatic suite executes only the admitted 100-case inventory. Every other
``test_*.py`` module that carries the ``ON_DEMAND_TESTS`` inventory gate runs
only on request, so it can break unnoticed. This tool runs each such module in
its own child process with ``ON_DEMAND_TESTS=1`` and a per-module timeout, and
classifies every test:

``passed``
    The test succeeded (or failed as expected).
``environment_missing``
    The test was skipped, reported ``BLOCKED``/``NOT_EXECUTABLE``, or needs a
    tool, privilege or path outside both checkouts that this host lacks.
``stale``
    The test no longer matches the source: an import, a name or a file under
    one of the two checkouts is gone.
``failed``
    Any other error or assertion failure, a timeout or a crashed child.

A run is a triage aid, not evidence: ``passed`` proves only that the module ran
on this host against the given revisions. Exit status is 1 when a category
listed in ``--fail-on`` is not empty.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import traceback
from typing import Any
import unittest


FRAMEWORK = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1
# The parent names the child's result file here, not on the command line.
RESULT_VARIABLE = "ON_DEMAND_TRIAGE_RESULT"
GATE_MARKER = 'environ.get("ON_DEMAND_TESTS") != "1"'
LOAD_TESTS_MARKER = "def load_tests("
CATEGORIES = ("passed", "environment_missing", "stale", "failed")
SEVERITY = {name: index for index, name in enumerate(CATEGORIES)}
ENVIRONMENT_MARKERS = ("BLOCKED", "NOT_EXECUTABLE")
STALE_EXCEPTIONS = frozenset({
    "ImportError", "ModuleNotFoundError", "NameError", "UnboundLocalError", "SyntaxError",
})
ENVIRONMENT_EXCEPTIONS = frozenset({"PermissionError", "SkipTest"})
# ``str.index`` on a source text: the expected code no longer exists.
STALE_MESSAGES = ("substring not found",)
# Historical I12 evidence and private storage exist only on hosts that produced
# them; without them a test cannot run, which is not a defect of the test.
ENVIRONMENT_PATTERNS = (
    re.compile(r"CODEX_PROJECT_STATE must (?:be configured|name the configured evidence root)"),
    re.compile(r"configured external evidence storage is required"),
    re.compile(r"Evidence is not a physical absolute regular file"),
    re.compile(r"outside approved (?:storage|evidence|runtime)\S* roots"),
    re.compile(r"Set I12_TEST_ROOT to an existing private evidence directory"),
    re.compile(r"AF_UNIX path too long"),
)
MESSAGE_LIMIT = 240
EXCLUDED_PREFIXES = ("tools/MRTS/",)
# Package roots that the default PYTHONPATH (TEST_ROOT:TEST_ROOT/connector_suite)
# imports without the connector_suite prefix.
SHORT_PACKAGES = ("connector_suite/modsecurity_connector_tests/",
                  "connector_suite/modsecurity_connector_ci/")


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def module_name(relative: str) -> str:
    """Return the import name the documented PYTHONPATH resolves for a module."""
    if not relative.endswith(".py"):
        raise ValueError(f"not a Python module: {relative}")
    stem = relative[:-3]
    if relative.startswith(SHORT_PACKAGES):
        stem = stem.removeprefix("connector_suite/")
    return stem.replace("/", ".")


def is_on_demand_module(text: str) -> bool:
    return GATE_MARKER in text and LOAD_TESTS_MARKER in text


def tracked_test_files(root: Path) -> list[str]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--", "*test_*.py"],
            capture_output=True, check=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot list the tracked test files of {root}: {error}") from error
    names = [item.decode() for item in completed.stdout.split(b"\0") if item]
    return sorted(name for name in names
                  if Path(name).name.startswith("test_")
                  and not name.startswith(EXCLUDED_PREFIXES))


def discover(root: Path) -> list[str]:
    """Return the relative paths of every tracked, gated test module."""
    modules = []
    for relative in tracked_test_files(root):
        try:
            text = (root / relative).read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            raise SystemExit(f"cannot read {relative}: {error}") from error
        if is_on_demand_module(text):
            modules.append(relative)
    return modules


def import_module(relative: str) -> Any:
    """Import a module by its documented name, or by path for non-identifier folders."""
    name = module_name(relative)
    if all(part.isidentifier() for part in name.split(".")):
        return importlib.import_module(name)
    root = Path(os.environ["TEST_ROOT"]).resolve(strict=True)
    synthetic = "on_demand_" + re.sub(r"\W", "_", name)
    spec = importlib.util.spec_from_file_location(synthetic, root / relative)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {relative}")
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[synthetic] = loaded
    spec.loader.exec_module(loaded)
    return loaded


def first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:MESSAGE_LIMIT]
    return ""


def relative_path(value: str, roots: dict[str, Path]) -> tuple[str, str] | None:
    """Return (root label, relative path) when value lies under a checkout."""
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        return None
    for label, root in roots.items():
        try:
            return label, path.resolve(strict=False).relative_to(root).as_posix()
        except ValueError:
            continue
    return None


def classify(outcome: str, exception: str, message: str, missing_path: str | None) -> str:
    """Map one recorded test outcome to a triage category."""
    if outcome in {"success", "expected_failure"}:
        return "passed"
    if outcome == "skip":
        return "environment_missing"
    if any(message.startswith(marker) or f": {marker}" in message
           for marker in ENVIRONMENT_MARKERS):
        return "environment_missing"
    if exception in ENVIRONMENT_EXCEPTIONS or any(pattern.search(message)
                                                  for pattern in ENVIRONMENT_PATTERNS):
        return "environment_missing"
    if exception in STALE_EXCEPTIONS or (exception == "ValueError" and message in STALE_MESSAGES):
        return "stale"
    if exception == "FileNotFoundError":
        return "stale" if missing_path else "environment_missing"
    return "failed"


class RecordingResult(unittest.TestResult):
    """Record every test (and subtest) outcome without raw output."""

    def __init__(self, roots: dict[str, Path]):
        super().__init__()
        self.roots = roots
        self.records: dict[str, dict[str, Any]] = {}

    def _store(self, test: Any, outcome: str, err: Any = None, reason: str = "") -> None:
        identifier = test.id()
        exception, message, missing = "", reason, None
        if err is not None:
            kind, value, _ = err
            exception = kind.__name__
            message = first_line(str(value)) or exception
            filename = getattr(value, "filename", None)
            if isinstance(filename, str):
                located = relative_path(filename, self.roots)
                if located:
                    missing = f"{located[0]}:{located[1]}"
        record = {
            "id": identifier,
            "outcome": outcome,
            "exception": exception,
            "message": first_line(message),
            "missing_path": missing,
        }
        record["category"] = classify(outcome, exception, record["message"], missing)
        previous = self.records.get(identifier)
        if previous is None or SEVERITY[record["category"]] > SEVERITY[previous["category"]]:
            self.records[identifier] = record

    def addSuccess(self, test: Any) -> None:
        super().addSuccess(test)
        self._store(test, "success")

    def addError(self, test: Any, err: Any) -> None:
        super().addError(test, err)
        self._store(test, "error", err)

    def addFailure(self, test: Any, err: Any) -> None:
        super().addFailure(test, err)
        self._store(test, "failure", err)

    def addSkip(self, test: Any, reason: str) -> None:
        super().addSkip(test, reason)
        self._store(test, "skip", reason=reason)

    def addExpectedFailure(self, test: Any, err: Any) -> None:
        super().addExpectedFailure(test, err)
        self._store(test, "expected_failure")

    def addUnexpectedSuccess(self, test: Any) -> None:
        super().addUnexpectedSuccess(test)
        self._store(test, "unexpected_success")

    def addSubTest(self, test: Any, subtest: Any, err: Any) -> None:
        super().addSubTest(test, subtest, err)
        if err is not None:
            outcome = "failure" if issubclass(err[0], test.failureException) else "error"
            self._store(test, outcome, err)


def checkout_roots() -> dict[str, Path]:
    roots = {}
    for label, variable in (("framework", "TEST_ROOT"), ("connector", "CONNECTOR_ROOT")):
        value = os.environ.get(variable, "")
        if value:
            roots[label] = Path(value).resolve(strict=False)
    return roots


def run_child(relative: str) -> int:
    """Import one module, run its tests and write the record list as JSON."""
    value = os.environ.get(RESULT_VARIABLE, "")
    if not value or not Path(value).is_absolute():
        raise SystemExit(f"{RESULT_VARIABLE} must name an absolute result file")
    result_file = Path(value)
    roots = checkout_roots()
    module = module_name(relative)
    payload: dict[str, Any] = {"module": module, "records": []}
    try:
        loaded = import_module(relative)
    except BaseException as error:  # noqa: BLE001 - every import failure is a result
        if isinstance(error, KeyboardInterrupt):
            raise
        recorder = RecordingResult(roots)
        holder = unittest.FunctionTestCase(lambda: None, description=module)
        holder.id = lambda: f"{module} (import)"  # type: ignore[method-assign]
        recorder._store(holder, "skip" if isinstance(error, unittest.SkipTest) else "error",
                        None if isinstance(error, unittest.SkipTest)
                        else (type(error), error, error.__traceback__),
                        reason=str(error))
        payload["records"] = list(recorder.records.values())
        payload["import_error"] = first_line("".join(traceback.format_exception_only(error)))
    else:
        suite = unittest.defaultTestLoader.loadTestsFromModule(loaded)
        recorder = RecordingResult(roots)
        suite.run(recorder)
        payload["records"] = list(recorder.records.values())
    try:
        result_file.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
    except OSError as error:
        print(f"cannot write the child result {result_file}: {error}", file=sys.stderr)
        return 2
    return 0


def safe_leaf(module: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", module)[:180]


def shared_storage_root(output: Path) -> Path:
    """Return the validated storage root that every child shares.

    Children keep the storage root a run outside the triage would use instead
    of a longer per-child one: tests bind Unix sockets below it, and the
    socket path limit leaves no room for a longer root. ``output`` must lie
    inside the root so that each child's private ``TMPDIR`` does too.
    """
    path = FRAMEWORK / "modsecurity_test_framework" / "storage.py"
    spec = importlib.util.spec_from_file_location("_on_demand_triage_storage", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {path}")
    storage = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(storage)
        selected = storage.storage_root().resolve(strict=True)
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot select the storage root: {error}") from error
    if output != selected and selected not in output.parents:
        raise SystemExit(f"--output must lie inside the storage root {selected}")
    return selected


def run_module(index: int, relative: str, output: Path, timeout: int,
               python: str, storage: Path) -> dict[str, Any]:
    module = module_name(relative)
    work = output / "modules" / safe_leaf(module)
    work.mkdir(parents=True, exist_ok=True)
    # Each child gets its own TMPDIR and RUNNER_TEMP inside the shared storage
    # root, as tools that accept only outputs below TEST_STORAGE_ROOT expect
    # for temporary test directories.
    scratch = output / "t" / str(index)
    for name in ("tmp", "run"):
        (scratch / name).mkdir(parents=True, exist_ok=True)
    result_file = work / "result.json"
    result_file.unlink(missing_ok=True)
    log_file = work / "output.log"
    env = dict(os.environ)
    env.update({
        "ON_DEMAND_TESTS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TEST_STORAGE_ROOT": str(storage),
        "TMPDIR": str(scratch / "tmp"),
        "RUNNER_TEMP": str(scratch / "run"),
        RESULT_VARIABLE: str(result_file),
    })
    command = [python, "-P", str(Path(__file__).resolve()), "--child", relative]
    started = time.monotonic()
    status = "completed"
    with log_file.open("wb") as log:
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, env=env, start_new_session=True)
        try:
            returncode = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            status = "timeout"
            returncode = None
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
    duration = round(time.monotonic() - started, 2)
    records: list[dict[str, Any]] = []
    if status == "completed":
        records = read_child_records(result_file)
        if records is None:
            status = "crashed"
            records = []
    if status != "completed":
        records.append({
            "id": f"{module} ({status})", "outcome": status, "exception": "",
            "message": f"child {status} after {duration}s (exit {returncode})",
            "missing_path": None, "category": "failed",
        })
    category = max((record["category"] for record in records), key=SEVERITY.__getitem__,
                   default="environment_missing")
    return {"module": module, "path": relative, "status": status, "returncode": returncode,
            "duration_seconds": duration, "category": category, "records": records,
            "log": str(log_file.relative_to(output))}


def read_child_records(result_file: Path) -> list[dict[str, Any]] | None:
    """Return the child's records, or None when the file is missing or malformed."""
    try:
        records = json.loads(result_file.read_text(encoding="utf-8"))["records"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(records, list) or not all(
            isinstance(record, dict) and record.get("category") in SEVERITY for record in records):
        return None
    return records


def git_revision(root: str) -> str:
    if not root:
        return ""
    completed = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"],
                               capture_output=True, text=True, check=False)
    return completed.stdout.strip()


def summarize(modules: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    tests = dict.fromkeys(CATEGORIES, 0)
    per_module = dict.fromkeys(CATEGORIES, 0)
    for item in modules:
        per_module[item["category"]] += 1
        for record in item["records"]:
            tests[record["category"]] += 1
    return {"schema_version": SCHEMA_VERSION, **meta,
            "totals": {"modules": len(modules), "module_categories": per_module,
                       "tests": sum(tests.values()), "test_categories": tests},
            "modules": sorted(modules, key=lambda item: item["module"])}


def render_markdown(summary: dict[str, Any]) -> str:
    totals = summary["totals"]
    lines = [
        "# On-demand test triage", "",
        f"- Started: {summary['started']}; finished: {summary['finished']}",
        f"- Framework revision: `{summary['framework_revision']}`",
        f"- Connector revision: `{summary['connector_revision']}`",
        f"- Modules: {totals['modules']}; tests: {totals['tests']}", "",
        "| Category | Modules | Tests |", "| --- | ---: | ---: |",
    ]
    for name in CATEGORIES:
        lines.append(f"| {name} | {totals['module_categories'][name]} | "
                     f"{totals['test_categories'][name]} |")
    for name in ("stale", "failed", "environment_missing"):
        affected = [(item["module"], record) for item in summary["modules"]
                    for record in item["records"] if record["category"] == name]
        if not affected:
            continue
        lines += ["", f"## {name} ({len(affected)})", ""]
        for _, record in affected[:400]:
            detail = record["missing_path"] or record["message"]
            exception = f"{record['exception']}: " if record["exception"] else ""
            lines.append(f"- `{record['id']}`: {exception}{detail}".replace("\n", " "))
        if len(affected) > 400:
            lines.append(f"- ... {len(affected) - 400} more in summary.json")
    return "\n".join(lines) + "\n"


def checked_output(value: str) -> Path:
    output = Path(value)
    if not output.is_absolute() or ".." in output.parts:
        raise SystemExit("--output must be an absolute path")
    output = output.resolve(strict=False)
    for label, root in checkout_roots().items():
        if output == root or root in output.parents:
            raise SystemExit(f"--output must be outside the {label} checkout")
    try:
        output.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise SystemExit(f"cannot create --output {output}: {error}") from error
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--child", metavar="PATH", help=argparse.SUPPRESS)
    parser.add_argument("--output", help="external directory for logs and the summary")
    parser.add_argument("--module", action="append", default=[], metavar="PATH",
                        help="run only this module, as a path relative to TEST_ROOT "
                             "(repeatable); default: every gated module")
    parser.add_argument("--list", action="store_true", help="print the discovered modules")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--timeout", type=int, default=600, help="seconds per module")
    parser.add_argument("--fail-on", default="stale,failed",
                        help="comma-separated categories that make the exit status 1")
    arguments = parser.parse_args(argv)

    if arguments.child:
        return run_child(arguments.child)

    root_value = os.environ.get("TEST_ROOT", "")
    if not root_value:
        raise SystemExit("TEST_ROOT must name the Framework checkout")
    root = Path(root_value).resolve(strict=True)
    modules = arguments.module or discover(root)
    if arguments.list:
        print("\n".join(modules))
        return 0
    if not arguments.output:
        raise SystemExit("--output is required")
    fail_on = {name for name in arguments.fail_on.split(",") if name}
    if not fail_on <= set(CATEGORIES):
        raise SystemExit(f"--fail-on accepts only {', '.join(CATEGORIES)}")
    output = checked_output(arguments.output)
    storage = shared_storage_root(output)
    meta = {"started": utc_now(),
            "framework_revision": git_revision(str(root)),
            "connector_revision": git_revision(os.environ.get("CONNECTOR_ROOT", ""))}
    try:
        with ThreadPoolExecutor(max_workers=max(1, arguments.jobs)) as pool:
            results = list(pool.map(
                lambda item: run_module(item[0], item[1], output, arguments.timeout,
                                        sys.executable, storage),
                enumerate(modules)))
    except OSError as error:
        print(f"cannot prepare or read a child's output: {error}", file=sys.stderr)
        return 2
    meta["finished"] = utc_now()
    summary = summarize(results, meta)
    markdown = render_markdown(summary)
    try:
        (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")
        (output / "summary.md").write_text(markdown, encoding="utf-8")
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as stream:
                stream.write(markdown)
    except OSError as error:
        print(f"cannot write the triage summary: {error}", file=sys.stderr)
        return 2
    counts = summary["totals"]["test_categories"]
    print(" ".join(f"{name}={counts[name]}" for name in CATEGORIES))
    return 1 if any(counts[name] for name in fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
